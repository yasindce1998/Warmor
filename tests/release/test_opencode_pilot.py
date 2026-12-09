import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github/scripts"
spec = importlib.util.spec_from_file_location("opencode_pr", SCRIPTS / "opencode-pr.py")
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class OpenCodePilotTests(unittest.TestCase):
    def setUp(self):
        sha = "f" * 40
        self.repo = {"full_name": "owner/repo", "default_branch": "main", "html_url": "https://github.com/owner/repo"}
        self.pr = {
            "state": "open", "draft": True, "merged": False, "changed_files": 1,
            "user": {"login": "github-actions[bot]"}, "base": {"ref": "main"},
            "head": {"sha": sha, "ref": "opencode/issue-9", "repo": self.repo},
        }
        self.run = {
            "id": 42, "status": "completed", "conclusion": "failure", "event": "pull_request",
            "head_repository": self.repo, "head_branch": "opencode/issue-9", "head_sha": sha,
            "pull_requests": [{"number": 10}], "run_attempt": 1,
        }
        self.files = [{"filename": "docs/README.md", "status": "modified", "patch": "@@ example @@"}]

    def test_commands_are_anchored_and_require_a_specific_edit(self):
        self.assertEqual(pilot.command_mode("/oc triage"), "triage")
        self.assertEqual(pilot.command_mode("/oc fix the PR"), "triage")
        self.assertEqual(pilot.command_mode("/oc fix Rename the first heading"), "fix")
        for comment in ("Use `/oc triage`", "/oc fixture", "/oc fix first\nsecond", "/oc fix " + "x" * 2030):
            self.assertEqual(pilot.command_mode(comment), "")

    def test_fork_and_nonpilot_branch_are_not_eligible(self):
        self.assertTrue(pilot.eligible(self.pr, "owner/repo", "main"))
        self.pr["head"]["repo"] = {"full_name": "other/repo"}
        self.assertFalse(pilot.eligible(self.pr, "owner/repo", "main"))
        self.run["head_branch"] = "other-branch"
        self.assertIsNone(pilot.run_target(self.run, "owner/repo"))

    def test_retry_targets_only_confirmed_transient_job_on_first_attempt(self):
        for attempt in (1, 2):
            with self.subTest(attempt=attempt):
                self.run["run_attempt"] = attempt
                jobs = [{"id": 5, "name": "controller image", "conclusion": "failure",
                         "steps": [{"name": "Gate fixable high/critical vulnerabilities", "conclusion": "failure"}]},
                        {"id": 6, "name": "release binary", "conclusion": "failure",
                         "steps": [{"name": pilot.RUST_SETUP, "conclusion": "failure"}]}]
                responses = {
                    "pulls/10": self.pr,
                    "pulls/10/files?per_page=100": [self.files],
                    "actions/runs/42": self.run,
                    "actions/runs/42/jobs?filter=latest&per_page=100": [{"jobs": jobs}],
                    "actions/jobs/6/logs": "2026-12-09T11:38:07Z error: could not download file from "
                                          "'https://static.rust-lang.org/dist/toolchain': dns error: "
                                          "failed to lookup address information",
                    "actions/jobs/6/rerun": "",
                }
                with patch.object(pilot, "api", side_effect=lambda endpoint, **_: responses[endpoint]) as api, \
                        patch.object(pilot, "comment") as comment:
                    pilot.handle_failed_run({"workflow_run": self.run, "repository": self.repo})
                writes = [entry for entry in api.call_args_list if entry.kwargs.get("method") == "POST"]
                self.assertEqual(writes, [call("actions/jobs/6/rerun", method="POST", raw=True)] if attempt == 1 else [])
                self.assertIn("Trivy blocked the image", "\n".join(comment.call_args.args[1]))

    def test_changed_head_or_non_docs_diff_stops_before_any_write(self):
        for stale in (True, False):
            self.pr["head"]["sha"] = "e" * 40 if stale else self.run["head_sha"]
            self.files[0]["filename"] = ".github/workflows/ci.yml"
            responses = {"pulls/10": self.pr, "actions/runs/42": self.run,
                         "pulls/10/files?per_page=100": [self.files]}
            with patch.object(pilot, "api", side_effect=lambda endpoint, **_: responses[endpoint]) as api:
                pilot.handle_failed_run({"workflow_run": self.run, "repository": self.repo})
            self.assertFalse(any(entry.kwargs.get("method") == "POST" for entry in api.call_args_list))

    def test_patch_guard_rejects_agent_instructions_symlinks_and_new_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)

            def scope():
                return subprocess.run(["bash", SCRIPTS / "opencode-docs-scope.sh", "--cached"],
                                      cwd=root, capture_output=True).returncode

            git("init", "-q")
            (root / "docs").mkdir()
            (root / "docs/README.md").write_text("Old heading\n", encoding="utf-8")
            (root / "docs/AGENTS.md").write_text("Instructions\n", encoding="utf-8")
            (root / "docs/link.md").symlink_to("README.md")
            git("add", ".")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
            (root / "docs/README.md").write_text("New heading\n", encoding="utf-8")
            git("add", "docs/README.md")
            self.assertEqual(scope(), 0)
            (root / "docs/AGENTS.md").write_text("Other instructions\n", encoding="utf-8")
            git("add", "docs/AGENTS.md")
            self.assertNotEqual(scope(), 0)
            git("restore", "--staged", "docs/AGENTS.md")
            (root / "docs/link.md").unlink()
            (root / "docs/link.md").symlink_to("AGENTS.md")
            git("add", "docs/link.md")
            self.assertNotEqual(scope(), 0)
            git("restore", "--staged", "docs/link.md")
            (root / "docs/new.md").write_text("New file\n", encoding="utf-8")
            git("add", "docs/new.md")
            self.assertNotEqual(scope(), 0)
