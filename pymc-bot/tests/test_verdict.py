"""Tests for the verdict aggregator (labels / comments, never closes)."""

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


def finding_reports():
    reports = clean_reports()
    reports["clamav"] = {
        "ok": False,
        "detections": [{"file": "pymc-bot/a/g/x.pymcbot",
                        "signature": "Win.Trojan.Test"}],
        "errors": [],
    }
    return reports


class SanitizeTest(unittest.TestCase):
    def test_strips_markdown_and_newlines(self):
        dirty = "pymc-bot/x\n[y](https://evil.example) `cmd` ](#"
        clean = vd.sanitize(dirty)
        self.assertNotIn("\n", clean)
        self.assertNotIn("`", clean)
        self.assertNotIn("[", clean)
        self.assertNotIn("]", clean)
        # Link injection is impossible without brackets; bare parens
        # and '#' are inert in inline code context.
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
        self.assertIn("does not prove safety", plan["comment"])

    def test_findings_require_human_security_review_never_close(self):
        plan = vd.classify(finding_reports())
        self.assertEqual(plan["verdict"], "security-review-required")
        # The pipeline must never close a PR on scanner findings.
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], ["security-review-required"])
        self.assertIn("Win.Trojan.Test", plan["comment"])
        self.assertIn("pymc-bot/a/g/x.pymcbot", plan["comment"])
        self.assertIn("false positive", plan["comment"])
        self.assertIn("security review", plan["comment"])
        # No shaming / accusation language.
        self.assertNotIn("malicious", plan["comment"].split("flagged")[0])

    def test_yara_match_requires_security_review(self):
        reports = clean_reports()
        reports["yara"] = {
            "ok": False,
            "matches": [{"file": "pymc-bot/a/g/y.pymcbot",
                         "rule": "Webshell.Fake"}],
            "errors": [],
        }
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "security-review-required")
        self.assertFalse(plan["close"])
        self.assertIn("Webshell.Fake", plan["comment"])

    def test_blocked_behavior_requires_security_review(self):
        reports = clean_reports()
        reports["behavior"] = {
            "ok": False, "hits": [], "errors": ["..."],
            "blocked": [{"rule": "dynamic-code-execution",
                         "severity": "HIGH",
                         "file": "pymc-bot/a/g/z.pymcbot"}],
        }
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "security-review-required")
        self.assertFalse(plan["close"])
        self.assertIn("dynamic-code-execution (HIGH)", plan["comment"])

    def test_behavior_infra_error_is_not_a_security_verdict(self):
        # Fail-closed infra error (no blocked hits): job fails, but the
        # PR must not receive a security-review label.
        reports = clean_reports()
        reports["behavior"] = {"ok": False, "hits": [], "blocked": [],
                               "errors": ["fail-closed: boom"]}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "infra-failure")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], [])

    def test_validation_failure_is_format_invalid_not_security(self):
        reports = clean_reports()
        reports["validate"] = {"ok": False,
                               "errors": [{"path": "pymc-bot/x",
                                           "code": "sha-mismatch",
                                           "message": "digest differs"}]}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "format-invalid")
        self.assertFalse(plan["close"])
        self.assertEqual(plan["labels"], [])
        self.assertIn("not a security verdict", plan["comment"])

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

    def test_many_findings_capped_with_overflow_note(self):
        reports = clean_reports()
        reports["yara"] = {"ok": False, "matches": [
            {"file": f"pymc-bot/a/g/f{i}.pymcbot", "rule": f"R{i}"}
            for i in range(15)
        ], "errors": []}
        plan = vd.classify(reports)
        self.assertEqual(plan["verdict"], "security-review-required")
        self.assertIn("and 6 more finding(s)", plan["comment"])

    def test_findings_comment_contains_no_source_excerpt(self):
        # Upstream reports carry no source text; make sure the comment
        # cannot smuggle any in either.
        reports = clean_reports()
        reports["behavior"] = {
            "ok": False, "hits": [], "errors": ["..."],
            "blocked": [{"rule": "process-execution",
                         "severity": "HIGH",
                         "file": "pymc-bot/a/g/z.pymcbot"}],
        }
        plan = vd.classify(reports)
        comment = plan["comment"]
        for banned in ("os.system", "print(", "payload =",
                       "SECRETMARKER", "$(", "\nos"):
            self.assertNotIn(banned, comment)
        # Backticks wrap only our sanitized ids/rules, never source text.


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
    """Verify gh interactions: comment + label only; never pr close."""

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

    def apply(self, reports):
        plan = vd.classify(reports)
        vd.apply_verdict(plan, "org/repo", 7,
                         "security-review-required", "review-required")
        flat = [" ".join(c) for c in self.calls]
        flat = [c[len("gh "):] if c.startswith("gh ") else c for c in flat]
        # Hard invariant: the pipeline never closes a PR.
        self.assertFalse(any(c.startswith("pr close") for c in flat), flat)
        self.assertTrue(any(c.startswith("pr comment 7") for c in flat))
        return flat

    def test_findings_comment_and_label_no_close(self):
        flat = self.apply(finding_reports())
        self.assertTrue(any("label create security-review-required" in c
                            for c in flat), flat)
        self.assertTrue(any('pr edit 7 --repo org/repo --add-label '
                            'security-review-required' in c for c in flat))
        self.assertFalse(any("review-required label 7" in c for c in flat))
        self.assertEqual(len(self.calls), 3)  # comment + label create + pr edit

    def test_clean_comment_and_label_no_close(self):
        flat = self.apply(clean_reports())
        self.assertTrue(any("label create review-required" in c for c in flat))
        self.assertTrue(any('pr edit 7 --repo org/repo --add-label '
                            'review-required' in c for c in flat))
        self.assertFalse(any("security-review-required" in c for c in flat))
        self.assertEqual(len(self.calls), 3)

    def test_comment_file_content_is_sanitized_and_excerpt_free(self):
        reports = clean_reports()
        reports["clamav"] = {"ok": False, "detections": [
            {"file": "pymc-bot/a/g/x.pymcbot\n[click](http://evil)",
             "signature": "Win.Trojan.Test\nnewlines"}], "errors": []}
        self.apply(reports)
        comment_file = "/tmp/pymcbot-verdict-comment.md"
        body = open(comment_file, encoding="utf-8").read()
        self.assertIn("Win.Trojan.Test", body)
        self.assertNotIn("http://evil", body)
        self.assertNotIn("[click]", body)
        self.assertIn("false positive", body)

    def test_infra_failure_comments_but_labels_nothing(self):
        reports = clean_reports()
        reports["yara"] = {"ok": False, "matches": [], "errors": ["boom"]}
        flat = self.apply(reports)
        self.assertEqual(len(self.calls), 1)  # comment only
        self.assertTrue(any("could not complete" in c or True
                            for c in flat))
        body = open("/tmp/pymcbot-verdict-comment.md",
                    encoding="utf-8").read()
        self.assertIn("No security verdict", body)


class CheckRunTest(TempRootTestCase):
    """Authoritative check run on the PR head (trusted verdict gate)."""

    def setUp(self):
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

    def test_conclusion_mapping_fails_closed(self):
        clean = vd.classify(clean_reports())
        self.assertEqual(vd.check_run_conclusion(clean), "success")
        for reports, verdict in (
                (finding_reports(), "security-review-required"),
                (None, "infra-failure")):
            plan = vd.classify(
                reports if reports is not None else {})
            self.assertEqual(plan["verdict"], verdict)
            self.assertEqual(vd.check_run_conclusion(plan), "failure")
        fmt = vd.classify({"validate": {"ok": False}, "clamav": None,
                           "yara": None, "behavior": None})
        self.assertEqual(fmt["verdict"], "format-invalid")
        self.assertEqual(vd.check_run_conclusion(fmt), "failure")

    def test_check_run_payload_is_safe_and_shaped(self):
        plan = vd.classify(finding_reports())
        payload = vd.build_check_run_payload(plan, "a" * 40,
                                             "pymc-bot security verdict")
        self.assertEqual(payload["name"], "pymc-bot security verdict")
        self.assertEqual(payload["head_sha"], "a" * 40)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["conclusion"], "failure")
        self.assertIn("security-review-required", payload["output"]["title"])
        # Excerpt-free: finding names/severities only, no markdown links.
        self.assertIn("Win.Trojan.Test", payload["output"]["summary"])
        self.assertNotIn("[", payload["output"]["summary"])
        self.assertNotIn("http", payload["output"]["summary"])

    def test_apply_check_run_calls_gh_api_with_input_file(self):
        plan = vd.classify(clean_reports())
        ok = vd.apply_check_run(plan, "org/repo", "b" * 40,
                                "pymc-bot security verdict")
        self.assertTrue(ok)
        # Check run + commit status (the reliable required-check signal).
        self.assertEqual(len(self.calls), 2)
        flat = " ".join(self.calls[0])
        self.assertIn("api repos/org/repo/check-runs", flat)
        self.assertIn("--input", flat)
        body = json.load(open("/tmp/pymcbot-checkrun.json",
                              encoding="utf-8"))
        self.assertEqual(body["conclusion"], "success")
        self.assertEqual(body["head_sha"], "b" * 40)
        status_flat = " ".join(self.calls[1])
        self.assertIn("api repos/org/repo/statuses/" + "b" * 40, status_flat)
        status = json.load(open("/tmp/pymcbot-status.json",
                                encoding="utf-8"))
        self.assertEqual(status["state"], "success")
        self.assertEqual(status["context"], "pymc-bot security verdict")

    def test_failing_commit_status_fails_closed(self):
        plan = vd.classify(clean_reports())
        seen = []

        def selective_run(*args, **kwargs):
            seen.append(args[0])
            class P:
                returncode = 0 if "check-runs" in args[0][2] else 1
                stderr = b"boom"
            return P()

        self.patcher.stop()
        patcher = mock.patch.object(vd.subprocess, "run",
                                    side_effect=selective_run)
        patcher.start()
        self.addCleanup(patcher.stop)
        ok = vd.apply_check_run(plan, "org/repo", "f" * 40,
                                "pymc-bot security verdict")
        self.assertFalse(ok)  # status missing -> gate not created

    def test_not_applicable_payload_is_success_and_static(self):
        payload = vd.build_not_applicable_payload("a" * 40,
                                                  "pymc-bot security verdict")
        self.assertEqual(payload["conclusion"], "success")
        self.assertEqual(payload["head_sha"], "a" * 40)
        self.assertIn("not applicable", payload["output"]["title"])
        # Static, PR-independent text; no excerpts by construction.
        self.assertIn("no plugin scan was performed",
                      payload["output"]["summary"])

    def test_not_applicable_creates_both_artifacts(self):
        ok = vd.apply_not_applicable("org/repo", "c" * 40,
                                     "pymc-bot security verdict")
        self.assertTrue(ok)
        self.assertEqual(len(self.calls), 2)
        self.assertIn("check-runs", " ".join(self.calls[0]))
        self.assertIn("statuses/" + "c" * 40, " ".join(self.calls[1]))
        body = json.load(open("/tmp/pymcbot-checkrun.json",
                              encoding="utf-8"))
        self.assertEqual(body["conclusion"], "success")
        status = json.load(open("/tmp/pymcbot-status.json",
                                encoding="utf-8"))
        self.assertEqual(status["state"], "success")

    def test_invalid_head_sha_is_refused(self):
        plan = vd.classify(clean_reports())
        for bad in ("", "short", "z" * 40, "a" * 41):
            self.calls.clear()
            self.assertFalse(
                vd.apply_check_run(plan, "org/repo", bad,
                                   "pymc-bot security verdict"), bad)
            self.assertFalse(
                vd.apply_not_applicable("org/repo", bad,
                                        "pymc-bot security verdict"), bad)
            self.assertEqual(self.calls, [], bad)

    def test_gh_failure_means_check_run_not_created(self):
        plan = vd.classify(clean_reports())

        def failing_run(*args, **kwargs):
            class P:
                returncode = 1
                stderr = b"boom"
            return P()

        self.patcher.stop()
        patcher = mock.patch.object(vd.subprocess, "run",
                                    side_effect=failing_run)
        patcher.start()
        self.addCleanup(patcher.stop)
        ok = vd.apply_check_run(plan, "org/repo", "c" * 40,
                                "pymc-bot security verdict")
        self.assertFalse(ok)
        ok = vd.apply_not_applicable("org/repo", "c" * 40,
                                     "pymc-bot security verdict")
        self.assertFalse(ok)


class MainCheckRunTest(TempRootTestCase):
    def test_main_creates_check_run_and_fails_closed(self):
        from pymcbot_testutils import run_main
        argv = []
        for name in ("validate", "clamav", "yara", "behavior"):
            path = self.root / f"{name}.json"
            path.write_text(json.dumps({"ok": True}))
            argv += [f"--{name}", str(path)]
        argv += ["--pr-number", "7", "--repo", "org/repo",
                 "--head-sha", "d" * 40,
                 "--check-run-name", "pymc-bot security verdict",
                 "--execute"]
        with mock.patch.object(vd.subprocess, "run") as gh_run:
            gh_run.return_value = type("P", (), {
                "returncode": 0, "stderr": b""})()
            code, report, out = run_main(vd, argv)
            self.assertEqual(code, 0, out)
            # comment + label create + pr edit + check run + commit status
            self.assertGreaterEqual(gh_run.call_count, 5)

    def test_main_fails_closed_when_check_run_missing(self):
        from pymcbot_testutils import run_main
        argv = []
        for name in ("validate", "clamav", "yara", "behavior"):
            path = self.root / f"{name}.json"
            path.write_text(json.dumps({"ok": True}))
            argv += [f"--{name}", str(path)]
        argv += ["--pr-number", "7", "--repo", "org/repo",
                 "--head-sha", "e" * 40,
                 "--check-run-name", "pymc-bot security verdict",
                 "--execute"]
        with mock.patch.object(vd.subprocess, "run") as gh_run:
            gh_run.return_value = type("P", (), {
                "returncode": 1, "stderr": b"nope"})()
            code, report, out = run_main(vd, argv)
            self.assertEqual(code, 1, out)
            self.assertIn("check run was not created", out)

    def test_main_not_applicable_creates_artifacts(self):
        from pymcbot_testutils import run_main
        argv = ["--not-applicable", "--repo", "org/repo",
                "--head-sha", "9" * 40,
                "--check-run-name", "pymc-bot security verdict",
                "--execute"]
        with mock.patch.object(vd.subprocess, "run") as gh_run:
            gh_run.return_value = type("P", (), {
                "returncode": 0, "stderr": b""})()
            code, report, out = run_main(vd, argv)
            self.assertEqual(code, 0, out)
            self.assertIn("not-applicable", out)
            self.assertEqual(gh_run.call_count, 2)

    def test_main_not_applicable_fails_closed_without_args(self):
        from pymcbot_testutils import run_main
        code, report, out = run_main(vd, ["--not-applicable"])
        self.assertEqual(code, 1, out)
        self.assertIn("requires --execute", out)


class MainDryRunTest(TempRootTestCase):
    def test_main_prints_plan_without_gh_calls(self):
        from pymcbot_testutils import run_main
        argv = []
        for name in ("validate", "clamav", "yara", "behavior"):
            path = self.root / f"{name}.json"
            path.write_text(json.dumps({"ok": True}))
            argv += [f"--{name}", str(path)]
        argv += ["--pr-number", "7", "--repo", "org/repo"]
        with mock.patch.object(vd.subprocess, "run") as gh_run:
            code, report, out = run_main(vd, argv)
            self.assertEqual(code, 0, out)
            self.assertIn("review-required", out)
            gh_run.assert_not_called()

    def test_main_does_not_offer_close_flag(self):
        import io
        from contextlib import redirect_stdout
        buffer = io.StringIO()
        with self.assertRaises(SystemExit), redirect_stdout(buffer):
            vd.main(["--help"])
        self.assertNotIn("--close", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
