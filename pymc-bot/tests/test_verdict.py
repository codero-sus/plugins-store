"""Tests for the verdict aggregator (labels / comment / close decisions)."""

import json
import os
import unittest
from unittest import mock

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    TOOLS_DIR,
    TempRootTestCase,
)
import verdict as vd


def clean_reports():
    return {
        "validate": {"ok": True, "errors": [], "files": 3},
        "clamav": {"ok": True, "detections": [], "errors": [],
                   "staged": 3, "decoded": 1},
        "yara": {"ok": True, "matches": [], "errors": [],
                 "staged": 3, "rules_files": 42},
        "behavior": {"ok": True, "hits": [], "blocked": [], "errors": [],
                     "artifacts": 1},
    }


def report(path, data):
    return json.dumps(data).encode()


class SanitizeTest(unittest.TestCase):
    def test_strips_markdown_and_newlines(self):
        dirty = "pymc-bot/x\n[y](https://evil.example) `cmd` ](#"
        clean = vd.sanitize(dirty)
        self.assertNotIn("\n", clean)
        self.assertNotIn("`", clean)
        self.assertNotIn("[", clean)
        self.assertNotIn("]", clean)
        # Link injection is impossible without brackets; bare parens,
        # parens with text, and '#' are inert in inline code context.
        self.assertFalse(any(c in clean for c in "{}<>|"))

    def test_caps_length(self):
        self.assertEqual(len(vd.sanitize("a" * 500)), vd.MAX_PREVIEW)

    def test_non_string_becomes_placeholder(self):
        self.assertEqual(vd.sanitize(None), "?")
        self.assertEqual(vd.sanitize(42), "?")

    def test_empty_becomes_placeholder(self):
        self.assertEqual(vd.sanitize("   "), "?")

    def test_normal_path_unchanged(self):
        path = "pymc-bot/alice/greeter/greeter.py.pymcbot (decoded string #1)"
        self.assertEqual(vd.sanitize(path), path)


class ClassifyTest(unittest.TestCase):
    def test_clean_reports_give_review_required(self):
        plan = vd.classify(clean_reports())
        self.assertEqual(plan["verdict"], "review-required")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], ["review-required"])
        self.assertIn("No malicious behaviors found", plan["comment"])
        self.assertIn("Review required", plan["comment"])

    def test_clamav_detection_is_malicious_and_closes(self):
        reports = clean_reports()
        reports["clamav"] = {
            "ok": False,
            "detections": [{"file": "pymc-bot/a/g/x.pymcbot",
                            "signature": "Win.Trojan.Test"}],
            "errors": [],
        }
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "malicious")
        self.assertTrue(plan["close"])
        self.assertEqual(plan["labels"], ["malicious"])
        self.assertIn("flagged as malicious", plan["comment"])
        self.assertIn("Win.Trojan.Test", plan["comment"])
        self.assertIn("pymc-bot/a/g/x.pymcbot", plan["comment"])

    def test_yara_match_is_malicious(self):
        reports = clean_reports()
        reports["yara"] = {
            "ok": False,
            "matches": [{"file": "pymc-bot/a/g/y.pymcbot",
                         "rule": "Webshell.Fake"}],
            "errors": [],
        }
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "malicious")
        self.assertTrue(plan["close"])
        self.assertIn("Webshell.Fake", plan["comment"])

    def test_blocked_behavior_is_malicious(self):
        reports = clean_reports()
        reports["behavior"] = {
            "ok": False, "hits": [], "errors": ["..."],
            "blocked": [{"rule": "dynamic-code-execution",
                         "severity": "HIGH",
                         "file": "pymc-bot/a/g/z.pymcbot"}],
        }
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "malicious")
        self.assertTrue(plan["close"])
        self.assertIn("dynamic-code-execution (HIGH)", plan["comment"])

    def test_behavior_infra_error_is_not_malicious(self):
        # Fail-closed infra error (no blocked hits): job fails, but the
        # PR must not be closed or labeled malicious.
        reports = clean_reports()
        reports["behavior"] = {"ok": False, "hits": [], "blocked": [],
                               "errors": ["fail-closed: boom"]}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "infra-failure")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], [])

    def test_validation_failure_is_format_invalid_not_malicious(self):
        reports = clean_reports()
        reports["validate"] = {"ok": False,
                               "errors": [{"path": "pymc-bot/x",
                                           "code": "sha-mismatch",
                                           "message": "digest differs"}]}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "format-invalid")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], [])
        self.assertIn("not a malware verdict", plan["comment"])

    def test_missing_reports_are_infra_failure(self):
        reports = {"validate": {"ok": True, "errors": []},
                   "clamav": None, "yara": None, "behavior": None}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "infra-failure")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], [])

    def test_no_reports_at_all_is_infra_failure(self):
        plan = vd.classify({k: None for k in
                            ("validate", "clamav", "yara", "behavior")})
        self.assertEqual(plan["verdict"], "infra-failure")
        self.assertFalse(plan["close"])

    def test_corrupt_report_json_treated_as_missing(self):
        reports = clean_reports()
        reports["yara"] = None  # load_report returns None on bad JSON
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "infra-failure")

    def test_finding_paths_sanitized_in_comment(self):
        reports = clean_reports()
        reports["yara"] = {"ok": False, "matches": [
            {"file": "pymc-bot/a/g/x.pymcbot (decoded string #1)",
             "rule": "R.Fake"},
        ], "errors": []}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "malicious")
        # No markdown injection vectors survive sanitization.
        self.assertNotIn("\n`", plan["comment"].split("Flagged by")[-1]
                         .split("\n- ")[1])

    def test_many_findings_capped_with_overflow_note(self):
        reports = clean_reports()
        reports["yara"] = {"ok": False, "matches": [
            {"file": f"pymc-bot/a/g/f{i}.pymcbot", "rule": f"R{i}"}
            for i in range(15)
        ], "errors": []}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "malicious")
        self.assertIn("and 6 more finding(s)", plan["comment"])


class LoadReportTest(TempRootTestCase):
    def test_missing_file_returns_none(self):
        self.assertIsNone(vd.load_report(str(self.root / "absent.json")))

    def test_valid_json_loaded(self):
        path = self.root / "r.json"
        path.write_text(json.dumps({"ok": True}))
        self.assertEqual(vd.load_report(str(path)), {"ok": True})

    def test_corrupt_json_returns_none(self):
        path = self.root / "r.json"
        path.write_text("not json")
        self.assertIsNone(vd.load_report(str(path)))


class ExecuteTest(TempRootTestCase):
    """Dry-run the gh interactions with a stubbed subprocess runner."""

    def setUp(self):
        super().setUp()
        self.calls = []

        def fake_run(*args, **kwargs):
            self.calls.append(args[0])
            class P:
                returncode = 0
                stderr = b""
            return P()

        self.patcher = mock.patch.object(vd.subprocess, "run",
                                         side_effect=fake_run)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def apply(self, reports, close_expected):
        plan = vd.classify(reports)
        vd.apply_verdict(plan, "org/repo", 7,
                         "malicious", "review-required")
        flat = [" ".join(c) for c in self.calls]
        flat = [c[len("gh "):] if c.startswith("gh ") else c for c in flat]
        if close_expected:
            self.assertTrue(any(c.startswith("pr close 7")
                                for c in flat), flat)
            self.assertFalse(any(c.startswith("pr comment 7")
                                 for c in flat))
        else:
            self.assertTrue(any(c.startswith("pr comment 7")
                                for c in flat), flat)
            self.assertFalse(any(c.startswith("pr close 7") for c in flat))
        return flat

    def test_malicious_closes_and_labels(self):
        reports = clean_reports()
        reports["clamav"] = {"ok": False, "detections": [
            {"file": "pymc-bot/a/g/x.pymcbot",
             "signature": "Win.Trojan.Test"}], "errors": []}
        flat = self.apply(reports, close_expected=True)
        self.assertTrue(any("label create malicious" in c for c in flat))
        self.assertTrue(any("pr label 7 malicious" in c for c in flat))
        self.assertFalse(any("review-required" in c for c in flat))

    def test_clean_labels_review_required(self):
        flat = self.apply(clean_reports(), close_expected=False)
        self.assertTrue(any("label create review-required" in c
                            for c in flat))
        self.assertTrue(any("pr label 7 review-required" in c for c in flat))
        self.assertFalse(any("malicious" in c for c in flat))

    def test_comment_file_content_is_sanitized_comment(self):
        reports = clean_reports()
        reports["clamav"] = {"ok": False, "detections": [
            {"file": "pymc-bot/a/g/x.pymcbot\n[click](http://evil)",
             "signature": "Win.Trojan.Test\nnewlines"}], "errors": []}
        self.apply(reports, close_expected=True)
        comment_file = "/tmp/pymcbot-verdict-comment.md"
        body = open(comment_file, encoding="utf-8").read()
        self.assertIn("Win.Trojan.Test", body)
        self.assertNotIn("http://evil", body)
        self.assertNotIn("[click]", body)


class MainDryRunTest(TempRootTestCase):
    def test_main_prints_plan_without_gh_calls(self):
        from pymcbot_testutils import run_main
        paths = {}
        for name in ("validate", "clamav", "yara", "behavior"):
            path = self.root / f"{name}.json"
            path.write_text(json.dumps({"ok": True}))
            paths[f"--{name}"] = str(path)
        argv = []
        for flag, value in paths.items():
            argv += [flag, value]
        argv += ["--pr-number", "7", "--repo", "org/repo"]
        with mock.patch.object(vd.subprocess, "run") as gh_run:
            code, report, out = run_main(vd, argv)
            self.assertEqual(code, 0, out)
            self.assertIn("review-required", out)
            gh_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
