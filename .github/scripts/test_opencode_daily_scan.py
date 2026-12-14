"""Focused tests for validating OpenCode scan output."""

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "opencode_daily_scan", Path(__file__).with_name("opencode-daily-scan.py"),
)
SCAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCAN)
parse_events = SCAN.parse_events
validate_findings = SCAN.validate_findings


class ValidateFindingsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        source = self.root / "internal" / "example.go"
        source.parent.mkdir()
        source.write_text("package example\n\nfunc insecure() { panic(\"bad\") }\n", encoding="utf-8")
        self.finding = {
            "title": "Handle panic from the callback",
            "path": "internal/example.go",
            "line": 3,
            "summary": "The callback panics and terminates the worker.",
            "evidence": 'panic("bad")',
            "recommendation": "Recover the panic or validate the callback result.",
        }

    def tearDown(self):
        self.directory.cleanup()

    def test_accepts_finding_with_source_evidence(self):
        result = validate_findings([self.finding], self.root)
        self.assertEqual(result, [self.finding])

    def test_rejects_path_traversal_and_unverified_evidence(self):
        for changes in ({"path": "../outside.go"}, {"evidence": "not in source"}):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    validate_findings([{**self.finding, **changes}], self.root)

    def test_rejects_more_than_issue_limit(self):
        with self.assertRaises(ValueError):
            validate_findings([self.finding] * 6, self.root)

    def test_parse_events_writes_validated_findings(self):
        events = self.root / "events.jsonl"
        output = self.root / "findings.json"
        events.write_text(
            json.dumps({"type": "text", "part": {"text": json.dumps({"findings": [self.finding]})}}) + "\n",
            encoding="utf-8",
        )
        parse_events(events, output, self.root)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["findings"], [self.finding])

    def test_rejects_non_json_model_response(self):
        events = self.root / "events.jsonl"
        events.write_text(
            json.dumps({"type": "text", "part": {"text": "No findings."}}) + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(json.JSONDecodeError):
            parse_events(events, self.root / "findings.json", self.root)


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.summary = self.root / "summary.md"
        self.output = self.root / "scan"
        self.output.mkdir()
        source = Path(__file__).with_name("opencode-daily-scan.py")
        source_line = next(
            (number, text.strip())
            for number, text in enumerate(source.read_text(encoding="utf-8").splitlines(), 1)
            if text.strip() == "MAX_ISSUES = 5"
        )
        self.finding = {
            "title": "Handle callback failures",
            "path": ".github/scripts/opencode-daily-scan.py",
            "line": source_line[0],
            "summary": "The callback failure is not handled.",
            "evidence": source_line[1],
            "recommendation": "Handle the failure explicitly.",
        }
        (self.output / "findings.json").write_text(
            json.dumps({"findings": [self.finding]}), encoding="utf-8",
        )
        self.environment = patch.dict(os.environ, {
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_STEP_SUMMARY": str(self.summary),
        })
        self.environment.start()

    def tearDown(self):
        self.environment.stop()
        self.directory.cleanup()

    def test_manual_report_previews_without_creating_issues(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "workflow_dispatch"}), \
                patch.object(SCAN, "gh_api", return_value="[]") as gh_api:
            SCAN.report(self.output)
        self.assertIn("Would open:", self.summary.read_text(encoding="utf-8"))
        self.assertFalse(any("POST" in call.args for call in gh_api.call_args_list))

    def test_scheduled_report_creates_issue_with_deduplication_marker(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "schedule"}), \
                patch.object(SCAN, "gh_api", side_effect=["[]", json.dumps({
                    "number": 7, "html_url": "https://github.com/owner/repo/issues/7",
                })]) as gh_api:
            SCAN.report(self.output)
        self.assertIn("[#7]", self.summary.read_text(encoding="utf-8"))
        post = gh_api.call_args_list[1]
        body = next(value[5:] for value in post.args if value.startswith("body="))
        self.assertIn("warmor-opencode-scan:", body)
        self.assertIn("View cited source", body)


if __name__ == "__main__":
    unittest.main()
