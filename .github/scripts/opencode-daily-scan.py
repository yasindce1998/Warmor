"""Validate OpenCode review output and publish deduplicated repository issues."""

import hashlib
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys


MAX_ISSUES = 5
MAX_TEXT_LENGTH = 2000
IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
MARKER = re.compile(r"(?m)^<!-- warmor-opencode-scan:([a-f0-9]{64}) -->$")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
FIELDS = {"title", "path", "line", "summary", "evidence", "recommendation"}
SOURCE_SUFFIXES = (
    ".go", ".rs", ".c", ".h", ".py", ".yaml", ".yml", ".sh", ".toml", ".json", ".mod", ".sum",
)


def is_path(value):
    return (isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None
            and not {".", ".."}.intersection(value.split("/")))


def text_field(value, name, limit=MAX_TEXT_LENGTH, single_line=False):
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    value = value.strip()
    if not value or len(value) > limit or CONTROL.search(value):
        raise ValueError(f"{name} is empty, too long, or contains control characters")
    if single_line and ("\n" in value or "\r" in value):
        raise ValueError(f"{name} must be a single line")
    return value


def validate_findings(findings, root):
    if not isinstance(findings, list) or len(findings) > MAX_ISSUES:
        raise ValueError(f"findings must be a list of at most {MAX_ISSUES} entries")

    root = root.resolve()
    validated = []
    seen = set()
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != FIELDS:
            raise ValueError("Each finding must have exactly the required fields")

        title = text_field(finding["title"], "title", 180, single_line=True)
        path = finding["path"]
        line = finding["line"]
        if not is_path(path):
            raise ValueError("Finding path must be a repository-relative path")
        if not path.endswith(SOURCE_SUFFIXES) and Path(path).name not in {"Dockerfile", "Makefile"}:
            raise ValueError("Finding path must be a repository source or configuration file")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            raise ValueError("Finding line must be a positive integer")
        source = (root / path).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError("Finding path must resolve to a file in the repository")
        lines = source.read_text(encoding="utf-8").splitlines()
        if line > len(lines):
            raise ValueError("Finding line is outside the source file")

        summary = text_field(finding["summary"], "summary", single_line=True)
        evidence = text_field(finding["evidence"], "evidence", 500, single_line=True)
        recommendation = text_field(finding["recommendation"], "recommendation", single_line=True)
        if evidence not in lines[line - 1]:
            raise ValueError("Evidence must appear on the cited source line")

        identity = (path, evidence)
        if identity in seen:
            continue
        seen.add(identity)
        validated.append({
            "title": title,
            "path": path,
            "line": line,
            "summary": summary,
            "evidence": evidence,
            "recommendation": recommendation,
        })
    return sorted(validated, key=lambda finding: (finding["path"], finding["line"], finding["title"]))


def parse_events(events_path, output_path, root=None):
    texts = []
    with Path(events_path).open(encoding="utf-8") as events:
        for line in events:
            event = json.loads(line)
            if event.get("type") == "error":
                raise ValueError("OpenCode returned an error event")
            if event.get("type") == "text":
                value = event.get("part", {}).get("text")
                if not isinstance(value, str):
                    raise ValueError("OpenCode emitted a malformed text event")
                texts.append(value)
    if not texts:
        raise ValueError("OpenCode returned no text result")

    response = json.loads("".join(texts).strip())
    if not isinstance(response, dict) or set(response) != {"findings"}:
        raise ValueError("OpenCode response must contain only a findings array")
    findings = validate_findings(response["findings"], root or Path.cwd())
    Path(output_path).write_text(json.dumps({"findings": findings}, indent=2) + "\n", encoding="utf-8")


def gh_api(repo, endpoint, *args):
    result = subprocess.run(
        ["gh", "api", f"repos/{repo}/{endpoint}", *args],
        check=True, capture_output=True, text=True, timeout=45,
    )
    return result.stdout


def json_values(output):
    decoder = json.JSONDecoder()
    while output := output.lstrip():
        value, end = decoder.raw_decode(output)
        yield value
        output = output[end:]


def open_fingerprints(repo):
    pages = json_values(gh_api(
        repo, "issues?state=open&creator=github-actions%5Bbot%5D&per_page=100", "--paginate",
    ))
    return {
        match[1]
        for page in pages
        for issue in page
        if "pull_request" not in issue and issue["user"]["login"] == "github-actions[bot]"
        for match in MARKER.finditer(issue.get("body") or "")
    }


def fingerprint(finding):
    identity = json.dumps([finding["path"], finding["evidence"]], separators=(",", ":"))
    return hashlib.sha256(identity.encode()).hexdigest()


def safe_markdown(value):
    return (html.escape(value, quote=False).replace("@", "&#64;")
            .replace("`", "&#96;").replace("[", "&#91;").replace("]", "&#93;")
            .replace("(", "&#40;").replace(")", "&#41;"))


def report(output_dir):
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]
    server = os.environ["GITHUB_SERVER_URL"]
    run_url = f"{server}/{repo}/actions/runs/{run_id}"
    publish = os.environ["GITHUB_EVENT_NAME"] == "schedule"
    results = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    findings = validate_findings(results.get("findings"), Path.cwd())
    existing = open_fingerprints(repo) if findings else set()
    created = 0

    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        print(f"## OpenCode daily scan ({'scheduled' if publish else 'dry run'})\n", file=summary)
        print(f"{len(findings)} finding(s) on `{sha[:12]}`.\n", file=summary)
        for finding in findings:
            marker = fingerprint(finding)
            title = f"[OpenCode] {finding['title'].replace('@', '[at]')}"[:240]
            if marker in existing:
                print(f"- Already tracked: `{title}`", file=summary)
            elif created >= MAX_ISSUES:
                print(f"- Deferred (limit {MAX_ISSUES}): `{title}`", file=summary)
            elif publish:
                source_url = f"{server}/{repo}/blob/{sha}/{finding['path']}#L{finding['line']}"
                body = "\n\n".join([
                    f"OpenCode identified a potential actionable issue on `{sha}`.",
                    f"See the [workflow run]({run_url}) for scan context.",
                    f"**Summary:** {safe_markdown(finding['summary'])}",
                    f"**Evidence at {finding['path']}:{finding['line']}:**",
                    f"> {safe_markdown(finding['evidence'])}",
                    f"**Suggested next step:** {safe_markdown(finding['recommendation'])}",
                    f"[View cited source]({source_url})",
                    f"<!-- warmor-opencode-scan:{marker} -->",
                ])
                issue = json.loads(gh_api(
                    repo, "issues", "--method", "POST",
                    "-f", f"title={title}", "-f", f"body={body}",
                ))
                print(f"- [#{issue['number']}]({issue['html_url']}): `{title}`", file=summary)
                created += 1
            else:
                print(f"- Would open: `{title}`", file=summary)
                created += 1


if __name__ == "__main__":
    command = sys.argv[1]
    if command == "parse":
        parse_events(Path(sys.argv[2]), Path(sys.argv[3]))
    elif command == "report":
        report(Path(sys.argv[2]))
    else:
        raise ValueError(f"Unknown command: {command}")
