import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[2] / ".github/scripts/daily-code-scan.py"
spec = importlib.util.spec_from_file_location("daily_code_scan", SCRIPT)
scanner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scanner)


class DailyCodeScanTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.package = scanner.MODULE + "/internal/example"
        (self.root / "code.go").touch()

    def test_vet_accepts_multiple_json_objects_and_ignores_dependency_paths(self):
        first = {self.package: {"printf": [{"posn": f"{self.root}/code.go:10:5"},
                                          {"posn": "/go/pkg/mod/dependency.go:1:1"}]}}
        second = {self.package + "_test [example.test]": {"copylocks": [{"posn": "code.go:12:3"}],
                                                           "unreachable": {"error": "analysis failed"}}}
        findings, incomplete = scanner.vet_findings(json.dumps(first) + "\n" + json.dumps(second), self.root)
        self.assertEqual(findings, {("vet", "code.go", "printf"), ("vet", "code.go", "copylocks")})
        self.assertTrue(incomplete)
        self.assertEqual(scanner.vet_findings("", self.root), (set(), False))

    def test_tests_group_subtests_and_attribute_cascading_build_failures_once(self):
        build = self.package + "/build"
        failed_setup = self.package + "/setup"
        events = [
            {"Action": "fail", "Package": self.package, "Test": "TestExample/nested"},
            {"Action": "fail", "Package": self.package, "Test": "TestExample"},
            {"Action": "fail", "Package": self.package},
            {"Action": "build-output", "ImportPath": build, "Output": "code.go:2:3: undefined symbol\n"},
            {"Action": "build-fail", "ImportPath": build},
            {"Action": "fail", "Package": build, "FailedBuild": build},
            {"Action": "fail", "Package": self.package + "/blocked", "FailedBuild": build},
            {"Action": "fail", "Package": failed_setup, "FailedBuild": "example.invalid/dependency"},
        ]
        findings, unexplained = scanner.test_findings(map(json.dumps, events), self.root)
        self.assertEqual(findings, {("test", self.package, "TestExample"), ("build", build, "")})
        self.assertEqual(unexplained, {failed_setup})

    def test_report_skips_open_issues_and_caps_writes_and_dry_run(self):
        findings = [("test", self.package, f"TestExample{i}") for i in range(8)]
        fingerprint = hashlib.sha256(json.dumps(findings[0]).encode()).hexdigest()
        issue = {"user": {"login": "github-actions[bot]"},
                 "body": f"Text\n<!-- warmor-daily-scan:{fingerprint} -->"}
        (self.root / "findings.json").write_text(json.dumps({"findings": findings, "incomplete": []}))
        summary = self.root / "summary.md"
        env = {"GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": "c" * 40,
               "GITHUB_RUN_ID": "42", "GITHUB_SERVER_URL": "https://github.com",
               "GITHUB_STEP_SUMMARY": str(summary)}

        def api(_repo, _endpoint, *args):
            if "POST" in args:
                return json.dumps({"number": 123, "html_url": "https://github.com/owner/repo/issues/123"})
            return "[]\n" + json.dumps([issue])

        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event), patch.dict(scanner.os.environ, env | {"GITHUB_EVENT_NAME": event}), \
                    patch.object(scanner, "gh_api", side_effect=api) as gh:
                summary.write_text("")
                scanner.report(self.root)
                writes = [entry for entry in gh.call_args_list if "POST" in entry.args]
                self.assertEqual(len(writes), scanner.MAX_ISSUES if event == "schedule" else 0)
                text = summary.read_text()
                self.assertIn("Already tracked: `Go test: TestExample0", text)
                self.assertEqual(text.count("Deferred"), 2)
                self.assertEqual(text.count("Would open"), scanner.MAX_ISSUES if event == "workflow_dispatch" else 0)
