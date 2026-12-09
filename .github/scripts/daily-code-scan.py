"""Turn Go vet and test results into deduplicated repository issues."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


MODULE = "github.com/yasindce1998/warmor"
VET = ("go", "vet", "-json", "-mod=readonly", "./...")
TEST = ("go", "test", "-json", "-vet=off", "-mod=readonly", "-race", "-count=1", "./...")
MAX_ISSUES = 5
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
POSITION = re.compile(r"^([^\n]+?\.go):[0-9]+:[0-9]+(?::|$)")
MARKER = re.compile(r"(?m)^<!-- warmor-daily-scan:([a-f0-9]{64}) -->$")


def is_package(value):
    return (value == MODULE or value.startswith(MODULE + "/")) and is_path(value)


def is_path(value):
    return PATH.fullmatch(value) is not None and not {".", ".."}.intersection(value.split("/"))


def source_path(position, root):
    match = POSITION.match(position)
    if not match:
        return None
    path = (root / match[1]).resolve()
    if path.is_relative_to(root) and path.is_file():
        relative = path.relative_to(root).as_posix()
        if is_path(relative):
            return relative
    return None


def json_values(output):
    """Decode successive JSON values emitted by Go vet or paginated gh api."""
    decoder = json.JSONDecoder()
    while output := output.lstrip():
        value, end = decoder.raw_decode(output)
        yield value
        output = output[end:]


def vet_findings(output, root):
    findings = set()
    analysis_error = False
    for tree in json_values(output):
        for package, analyzers in tree.items():
            if not is_package(package.split(" [", 1)[0]):
                continue
            for analyzer, diagnostics in analyzers.items():
                if isinstance(diagnostics, dict) and "error" in diagnostics:
                    analysis_error = True
                    continue
                if not IDENTIFIER.fullmatch(analyzer) or not isinstance(diagnostics, list):
                    continue
                for diagnostic in diagnostics:
                    path = source_path(diagnostic.get("posn", ""), root)
                    if path:
                        findings.add(("vet", path, analyzer))
    return findings, analysis_error


def test_findings(lines, root):
    findings = set()
    build_diagnostics = set()
    build_failures = set()
    failed_packages = set()
    explained = set()
    blocked_by = {}
    for line in lines:
        event = json.loads(line)
        action = event.get("Action")
        package = event.get("Package", "")
        import_path = event.get("ImportPath", "").split(" [", 1)[0]
        if action == "build-output" and is_package(import_path):
            if source_path(event.get("Output", ""), root):
                build_diagnostics.add(import_path)
        if action == "build-fail" and is_package(import_path):
            build_failures.add(import_path)
        if action != "fail" or not is_package(package):
            continue
        test = event.get("Test", "").split("/", 1)[0]
        if IDENTIFIER.fullmatch(test):
            findings.add(("test", package, test))
            explained.add(package)
        elif not test:
            failed_packages.add(package)
            blocked_by[package] = event.get("FailedBuild", "").split(" [", 1)[0]
    source_failures = build_diagnostics & build_failures
    findings.update(("build", package, "") for package in source_failures)
    explained.update(source_failures)
    explained.update(package for package, dependency in blocked_by.items() if dependency in source_failures)
    return findings, failed_packages - explained


def run_check(command, name, output_dir):
    with (output_dir / f"{name}.stdout.log").open("w") as stdout, \
            (output_dir / f"{name}.stderr.log").open("w") as stderr:
        print(f"Running {' '.join(command)}", flush=True)
        result = subprocess.run(command, stdout=stdout, stderr=stderr, check=False)
    print(f"{name}: exit status {result.returncode}", flush=True)
    return result.returncode


def scan(output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    root = Path.cwd()
    findings, incomplete = set(), []
    vet_status = run_check(VET, "vet", output_dir)
    try:
        vet_issues, analysis_error = vet_findings((output_dir / "vet.stdout.log").read_text(), root)
        findings.update(vet_issues)
        if analysis_error:
            incomplete.append("A Go vet analyzer did not complete; see the scan logs.")
    except json.JSONDecodeError:
        incomplete.append("Go vet did not produce valid JSON.")
    if vet_status:
        incomplete.append(f"Go vet exited with status {vet_status}; see the scan logs.")

    test_status = run_check(TEST, "test", output_dir)
    try:
        with (output_dir / "test.stdout.log").open() as lines:
            test_issues, unexplained = test_findings(lines, root)
        findings.update(test_issues)
        has_stderr = (output_dir / "test.stderr.log").stat().st_size > 0
        if unexplained or (test_status and (not test_issues or has_stderr)):
            incomplete.append("Some Go test failures could not be attributed to a named test or source build error.")
    except json.JSONDecodeError:
        incomplete.append("Go test did not produce valid JSON.")
    (output_dir / "findings.json").write_text(json.dumps({"findings": sorted(findings), "incomplete": incomplete}))


def gh_api(repo, endpoint, *args):
    result = subprocess.run(["gh", "api", f"repos/{repo}/{endpoint}", *args],
                            check=True, capture_output=True, text=True, timeout=45)
    return result.stdout


def open_fingerprints(repo):
    pages = json_values(gh_api(repo, "issues?state=open&creator=github-actions%5Bbot%5D&per_page=100", "--paginate"))
    return {match[1] for page in pages for issue in page
            if "pull_request" not in issue and issue["user"]["login"] == "github-actions[bot]"
            for match in MARKER.finditer(issue.get("body") or "")}


def issue_details(finding):
    kind, target, name = finding
    if kind == "vet" and is_path(target) and target.endswith(".go") and IDENTIFIER.fullmatch(name):
        return f"Go vet: {name} in {target}", VET
    if kind == "test" and is_package(target) and IDENTIFIER.fullmatch(name):
        return f"Go test: {name} failed in {target}", TEST
    if kind == "build" and is_package(target) and not name:
        return f"Go build failed in {target}", TEST
    raise ValueError("Unexpected daily scan finding")


def report(output_dir):
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]
    run_url = f"{os.environ['GITHUB_SERVER_URL']}/{repo}/actions/runs/{run_id}"
    publish = os.environ["GITHUB_EVENT_NAME"] == "schedule"
    results = json.loads((output_dir / "findings.json").read_text())
    findings = sorted({tuple(finding) for finding in results["findings"]})
    verified = [(finding, *issue_details(finding)) for finding in findings]
    existing = open_fingerprints(repo) if verified else set()
    created = 0
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
        print(f"## Daily code scan ({'scheduled' if publish else 'dry run'})\n", file=summary)
        print(f"{len(findings)} finding(s) on `{sha[:12]}`.\n", file=summary)
        for finding, title, command in verified:
            fingerprint = hashlib.sha256(json.dumps(finding).encode()).hexdigest()
            if fingerprint in existing:
                print(f"- Already tracked: `{title}`", file=summary)
            elif created >= MAX_ISSUES:
                print(f"- Deferred (limit {MAX_ISSUES}): `{title}`", file=summary)
            else:
                if publish:
                    body = [f"The daily code scan reported `{title}` on `{sha}`.",
                            f"See the [workflow run and scan logs]({run_url}) for details.",
                            f"Check: `{' '.join(command)}`"]
                    if finding[0] == "vet":
                        path = finding[1]
                        body.append(f"Source: [`{path}`]({os.environ['GITHUB_SERVER_URL']}/{repo}/blob/{sha}/{path})")
                    body.append(f"<!-- warmor-daily-scan:{fingerprint} -->")
                    issue = json.loads(gh_api(repo, "issues", "--method", "POST", "-f", f"title={title[:240]}",
                                              "-f", "body=" + "\n\n".join(body)))
                    print(f"- [#{issue['number']}]({issue['html_url']}): `{title}`", file=summary)
                else:
                    print(f"- Would open: `{title}`", file=summary)
                created += 1
        for message in results["incomplete"]:
            print(f"\nScan incomplete: {message}", file=summary)
    if results["incomplete"]:
        sys.exit("Daily code scan was incomplete; see the run summary and scan logs.")


if __name__ == "__main__":
    {"scan": scan, "report": report}[sys.argv[1]](Path(sys.argv[2]))
