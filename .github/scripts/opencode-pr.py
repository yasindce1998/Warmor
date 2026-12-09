"""Handle trusted OpenCode workflow events without executing PR code."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


PILOT_BRANCH = re.compile(r"opencode/issue-[1-9][0-9]*")
SHA = re.compile(r"[0-9a-f]{40}")
FIX = re.compile(r"/oc fix[ \t]+(\S[^\r\n]*)", re.IGNORECASE)
FAILED = {"failure", "cancelled", "timed_out", "action_required", "startup_failure"}
RUST_SETUP = "Run dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8"
RUST_DNS = re.compile(
    r"(?m)^\S+Z error: could not download file from 'https://static\.rust-lang\.org/[^']+'"
    r"[^\n]*dns error: failed to lookup address information"
)


def api(endpoint, *, method="GET", fields=(), paginate=False, raw=False):
    args = ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}"]
    if method != "GET":
        args += ["--method", method]
    for field in fields:
        args += ["-f", field]
    if paginate:
        args.append("--paginate")
    response = subprocess.run(args, check=True, capture_output=True, text=True, timeout=45)
    if raw:
        return response.stdout
    if not paginate:
        return json.loads(response.stdout)
    pages = []
    rest = response.stdout.lstrip()
    decoder = json.JSONDecoder()
    while rest:
        page, end = decoder.raw_decode(rest)
        pages.append(page)
        rest = rest[end:].lstrip()
    return pages


def job_reason(job):
    failed_steps = [step["name"] for step in job["steps"] if step["conclusion"] == "failure"]
    if any("Gate fixable high/critical vulnerabilities" in step for step in failed_steps):
        return False, "Trivy blocked the image. Review the scan and update the affected dependencies."
    if job["conclusion"] == "cancelled" and not job["runner_name"] and not job["steps"]:
        try:
            annotations = api(f"check-runs/{job['id']}/annotations")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False, "Runner annotations were unavailable; manual review is needed."
        capacity_message = "The job was not acquired by Runner of type hosted even after multiple attempts"
        if any(row["annotation_level"] == "failure" and row["message"] == capacity_message
               for row in annotations):
            return True, "GitHub could not allocate a hosted runner."
    if failed_steps == [RUST_SETUP]:
        try:
            log = api(f"actions/jobs/{job['id']}/logs", raw=True)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False, "The setup log was unavailable; manual review is needed."
        if RUST_DNS.search(log):
            return True, "Rust toolchain setup failed with a DNS lookup error."
    return False, "No known transient failure matched; inspect the job log."


def eligible(pr, repo, default_branch):
    return (pr["state"] == "open" and pr["draft"] and not pr["merged"] and
            pr["user"]["login"] == "github-actions[bot]" and pr["head"]["repo"] is not None and
            pr["head"]["repo"]["full_name"] == repo and pr["base"]["ref"] == default_branch and
            PILOT_BRANCH.fullmatch(pr["head"]["ref"]) is not None)


def command_mode(body):
    body = body.strip()
    if body.lower() in {"/oc triage", "/oc fix", "/oc fix the pr"}:
        return "triage"
    if len(body) <= 2020 and FIX.fullmatch(body):
        return "fix"
    return ""


def command(event):
    mode = command_mode(event["comment"]["body"])
    if not mode:
        return
    pr = api(f"pulls/{event['issue']['number']}")
    head = pr["head"]["sha"]
    if pr["state"] != "open" or not SHA.fullmatch(head):
        return
    branch = ""
    if mode == "fix":
        if eligible(pr, event["repository"]["full_name"], event["repository"]["default_branch"]):
            branch = pr["head"]["ref"]
        else:
            mode = "ineligible"
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"mode={mode}\nhead={head}\nbranch={branch}\n")


def comment(pr_number, lines):
    api(f"issues/{pr_number}/comments", method="POST", fields=("body=" + "\n".join(lines),))


def job_line(job_name, url, reason):
    # Print link labels as plain text, including names supplied by a workflow.
    label = re.sub(r"[^\w /().:+-]", " ", job_name)[:180]
    return f"- [{label}]({url}): {reason}"


def triage(event):
    pr_number = event["issue"]["number"]
    if os.environ["MODE"] == "ineligible":
        comment(pr_number, ["`/oc fix <editorial request>` is available only on open, same-repository "
                            "draft PRs created by the documentation pilot. Use `/oc triage` to inspect CI."])
        return
    pr = api(f"pulls/{pr_number}")
    head = pr["head"]["sha"]
    if pr["state"] != "open" or head != os.environ["HEAD_SHA"]:
        return
    pages = api(f"commits/{head}/check-runs?filter=latest&per_page=100", paginate=True)
    checks = [check for page in pages for check in page["check_runs"]]
    repository_url = event["repository"]["html_url"]
    job_url = re.compile(re.escape(repository_url) + r"/actions/runs/[0-9]+/job/([0-9]+)")
    failures = [check for check in checks if check["conclusion"] in FAILED]
    pending = sum(check["status"] != "completed" for check in checks)
    lines = [f"**OpenCode CI triage** for `{head[:12]}`: "
             f"{len(failures)} failing, {pending} pending, {len(checks)} total checks.", ""]
    for check in failures[:12]:
        link = job_url.fullmatch(check["details_url"] or "")
        reason = check["conclusion"]
        url = f"{repository_url}/pull/{pr_number}/checks"
        if (check.get("app") or {}).get("slug") == "github-actions" and link and link[1] == str(check["id"]):
            url = link[0]
            try:
                retryable, reason = job_reason(api(f"actions/jobs/{check['id']}"))
                if retryable:
                    reason += " This is safe to retry."
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                reason = "Job details were unavailable; inspect the Checks tab."
        lines.append(job_line(check["name"], url, reason))
    if len(failures) > 12:
        lines.append(f"- {len(failures) - 12} more failing checks; see the Checks tab.")
    if not checks:
        lines.append("No check runs are visible yet. If GitHub requests workflow approval, approve them on the PR.")
    lines += ["", "Use `/oc fix <specific editorial request>` for a docs edit. Triage made no changes."]
    comment(pr_number, lines)


def run_target(run, repo):
    head_repo = run["head_repository"]
    if (run["event"] != "pull_request" or run["status"] != "completed" or
            run["conclusion"] not in FAILED or not head_repo or
            head_repo["full_name"] != repo or not PILOT_BRANCH.fullmatch(run["head_branch"] or "") or
            not SHA.fullmatch(run["head_sha"]) or len(run["pull_requests"] or []) != 1):
        return None
    return run["pull_requests"][0]["number"]


def handle_failed_run(event):
    # Only inspect GitHub's records and public runner logs. The trusted default
    # branch is the only code this privileged workflow checks out or executes.
    run = event["workflow_run"]
    repo = event["repository"]["full_name"]
    default_branch = event["repository"]["default_branch"]
    number = run_target(run, repo)
    if number is None:
        return

    def current_pr():
        pr = api(f"pulls/{number}")
        current = api(f"actions/runs/{run['id']}")
        if (eligible(pr, repo, default_branch) and pr["head"]["sha"] == run["head_sha"] and
                pr["head"]["ref"] == run["head_branch"] and current["status"] == "completed" and
                current["conclusion"] == run["conclusion"] and current["run_attempt"] == run["run_attempt"]):
            return pr
        return None

    pr = current_pr()
    if pr is None:
        return
    paths = api(f"pulls/{number}/files?per_page=100", paginate=True)
    files = [item for page in paths for item in page]
    if len(files) != pr["changed_files"] or not allowed_pr_files(files):
        return
    # On a partial rerun, include failures from jobs that were not retried.
    endpoint = f"actions/runs/{run['id']}/jobs?filter=latest&per_page=100"
    pages = api(endpoint, paginate=True)
    repository_url = event["repository"]["html_url"]
    run_url = f"{repository_url}/actions/runs/{run['id']}"
    lines = [f"**OpenCode CI triage:** [workflow run]({run_url}) for `{run['head_sha'][:12]}` "
             f"(attempt {run['run_attempt']}).", ""]
    retry_ids = []
    failed_jobs = (job for page in pages for job in page["jobs"] if job["conclusion"] in FAILED)
    for job in failed_jobs:
        retryable, reason = job_reason(job)
        if retryable:
            retry_ids.append(job["id"])
        lines.append(job_line(job["name"], f"{run_url}/job/{job['id']}", reason))
    if current_pr() is None:
        return
    if retry_ids and run["run_attempt"] == 1:
        try:
            # GitHub reruns one job (and its dependents) at a time for a run.
            api(f"actions/jobs/{retry_ids[0]}/rerun", method="POST", raw=True)
            lines += ["", "Requested one retry of the confirmed transient job and its dependents."]
            if len(retry_ids) > 1:
                lines.append("The other transient jobs need targeted retries by a maintainer.")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            lines += ["", "GitHub did not confirm the retry. Check the run before retrying manually."]
    elif retry_ids:
        lines += ["", "No automatic retry: this run has already been rerun."]
    else:
        lines += ["", "No confirmed transient job to retry. Review the failed checks above."]
    lines.append("The draft branch was not changed. Use `/oc fix <specific editorial request>` for docs edits.")
    comment(number, lines)


def allowed_pr_files(files):
    root_docs = {"README.md", "BUILD.md", "GETTING_STARTED.md"}
    if not files:
        return False
    for item in files:
        path = item["filename"]
        if item["status"] != "modified" or not item.get("patch"):
            return False
        if path in root_docs:
            continue
        if (not path.startswith("docs/") or not path.endswith(".md") or
                Path(path).name in {"AGENTS.md", "CLAUDE.md"}):
            return False
    return True


def verify_fix(event):
    pr = api(f"pulls/{event['issue']['number']}")
    if (command_mode(event["comment"]["body"]) != "fix" or
            not eligible(pr, event["repository"]["full_name"], event["repository"]["default_branch"]) or
            pr["head"]["sha"] != os.environ["PR_HEAD"] or pr["head"]["ref"] != os.environ["PR_BRANCH"]):
        sys.exit("The draft PR changed or is no longer eligible. Post a new command if needed.")
    base = pr["base"]["sha"]
    if not SHA.fullmatch(base):
        sys.exit("GitHub did not return a valid base revision.")
    print(base)


if __name__ == "__main__":
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    handlers = {"command": command, "triage": triage, "failed-run": handle_failed_run, "verify-fix": verify_fix}
    handlers[sys.argv[1]](event)
