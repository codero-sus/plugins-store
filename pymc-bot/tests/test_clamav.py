"""Tests for the ClamAV scan orchestration (fake clamscan/freshclam)."""

import json
import os
import unittest
from unittest import mock

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    FAKE_CLAMSCAN,
    FAKE_FRESHCLAM,
    TempRootTestCase,
    error_messages,
    make_executable,
    make_tree,
    run_main,
    valid_submission_files,
)
import clamav_scan as clamav
from pymcbot_sources import LocalSource


class StagingTest(TempRootTestCase):
    def setUp(self):
        super().setUp()
        make_tree(self.root, valid_submission_files())
        self.source = LocalSource(self.root)
        self.selected = self.source.list_tree()
        self.staging = self.root / "staging"
        self.staging.mkdir()

    def test_stages_raw_and_decoded_content(self):
        staged, total = clamav.stage_source_files(
            self.source, self.selected, str(self.staging),
            max_files=10, max_total_bytes=1024 * 1024)
        names = {name for name, _ in staged}
        # The raw artifact and its decoded string values are both staged.
        raw = [n for n in names if n.endswith(".pymcbot")]
        decoded = [n for n in names if ".decoded." in n]
        self.assertEqual(len(raw), 1)
        self.assertGreaterEqual(len(decoded), 1)
        raw_text = (self.staging / raw[0]).read_bytes()
        self.assertIn(b"print('hello world')", raw_text)
        decoded_texts = {(self.staging / n).read_bytes() for n in decoded}
        self.assertIn(b"print('hello world')", decoded_texts)
        # Metadata is staged too.
        self.assertTrue(any("publisher.json" in n for n in names))

    def test_file_count_bound_fails_closed(self):
        with self.assertRaises(clamav.LimitExceededError):
            clamav.stage_source_files(
                self.source, self.selected, str(self.staging),
                max_files=1, max_total_bytes=1024 * 1024)

    def test_total_bytes_bound_fails_closed(self):
        with self.assertRaises(clamav.LimitExceededError):
            clamav.stage_source_files(
                self.source, self.selected, str(self.staging),
                max_files=10, max_total_bytes=10)

    def test_oversized_artifact_fails_closed(self):
        from pymcbot_testutils import write_file
        big = b'{"source": "' + b"A" * (65 * 1024) + b'"}'
        write_file(self.root, "pymc-bot/alice/greeter/big.pymcbot", big)
        selected = LocalSource(self.root).list_tree()
        with self.assertRaises(clamav.LimitExceededError):
            clamav.stage_source_files(
                self.source, selected, str(self.staging),
                max_files=100, max_total_bytes=1024 * 1024)

    def test_unparseable_artifact_fails_closed(self):
        from pymcbot_testutils import write_file
        write_file(self.root, "pymc-bot/alice/greeter/bad.pymcbot",
                   b"PK\x03\x04 not json")
        selected = LocalSource(self.root).list_tree()
        with self.assertRaises(clamav.ToolError):
            clamav.stage_source_files(
                self.source, selected, str(self.staging),
                max_files=100, max_total_bytes=1024 * 1024)


class ScanRunTest(TempRootTestCase):
    """Drive clamav_scan.main() with fake freshclam/clamscan binaries."""

    def setUp(self):
        super().setUp()
        make_tree(self.root, valid_submission_files())
        self.bin_dir = self.root / "bins"
        self.bin_dir.mkdir()
        self.clamscan = make_executable(self.bin_dir, "clamscan",
                                        FAKE_CLAMSCAN)
        self.freshclam = make_executable(self.bin_dir, "freshclam",
                                         FAKE_FRESHCLAM)
        self.count_file = self.root / "freshclam-count"
        os.environ["FAKE_FRESHCLAM_COUNT"] = str(self.count_file)
        os.environ["FAKE_FRESHCLAM_MODE"] = "ok"
        os.environ["FAKE_CLAM_MODE"] = "clean"
        self.addCleanup(os.environ.pop, "FAKE_FRESHCLAM_COUNT", None)
        self.addCleanup(os.environ.pop, "FAKE_FRESHCLAM_MODE", None)
        self.addCleanup(os.environ.pop, "FAKE_CLAM_MODE", None)

    def run_scan(self, extra=()):
        argv = [
            "--mode", "local-dir", "--dir", str(self.root),
            "--clamscan", self.clamscan,
            "--freshclam", self.freshclam,
            "--freshclam-retry-delay", "0",
            *extra,
        ]
        return run_main(clamav, argv)

    def test_clean_scan_ok(self):
        code, report, out = self.run_scan()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertGreaterEqual(report["staged"], 3)
        self.assertGreaterEqual(report["decoded"], 1)
        self.assertEqual(report["detections"], [])

    def test_detection_fails_closed(self):
        os.environ["FAKE_CLAM_MODE"] = "detect"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["detections"]), 1)
        det = report["detections"][0]
        self.assertEqual(det["signature"], "Win.Trojan.Fake-1")
        self.assertTrue(det["file"].startswith("pymc-bot/"), out)
        # Only signature + safe file id: no staging paths, no content.
        self.assertEqual(set(det.keys()), {"file", "signature"})

    def test_report_never_contains_plugin_content_or_staging_path(self):
        from pymcbot_testutils import write_file
        marker = "CLAMMARKER-no-print-3fZ"
        write_file(self.root, "pymc-bot/alice/greeter/x.pymcbot",
                   json.dumps({"source": f"payload = '{marker}'; "
                                          "print('prefixed text here')"
                               }).encode())
        os.environ["FAKE_CLAM_MODE"] = "detect"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertNotIn(marker, out)
        self.assertNotIn("payload =", out)
        self.assertNotIn("prefixed text", out)
        self.assertNotIn("/tmp/pymcbot-scan-", out)

    def test_clamscan_error_fails_closed(self):
        os.environ["FAKE_CLAM_MODE"] = "error"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertTrue(any("exited 2" in e for e in report["errors"]), out)

    def test_clamscan_timeout_fails_closed(self):
        os.environ["FAKE_CLAM_MODE"] = "slow"
        code, report, out = self.run_scan(["--scan-timeout", "1"])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("scan-time bound" in e
                            for e in report["errors"]), out)

    def test_freshclam_failure_fails_closed(self):
        os.environ["FAKE_FRESHCLAM_MODE"] = "fail"
        code, report, out = self.run_scan(["--freshclam-retries", "2"])
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertTrue(any("signature database update failed" in e
                            for e in report["errors"]), out)

    def test_freshclam_retries_then_succeeds(self):
        os.environ["FAKE_FRESHCLAM_MODE"] = "flaky"
        os.environ["FAKE_FRESHCLAM_OK_AT"] = "3"
        code, report, out = self.run_scan(["--freshclam-retries", "3"])
        self.assertEqual(code, 0, out)
        self.assertEqual(report["freshclam"], "updated")
        self.assertEqual(int(self.count_file.read_text()), 3)

    def test_skip_freshclam_skips_update(self):
        os.environ["FAKE_FRESHCLAM_MODE"] = "fail"
        code, report, out = self.run_scan(["--skip-freshclam"])
        self.assertEqual(code, 0, out)
        self.assertEqual(report["freshclam"], "skipped")
        self.assertFalse(self.count_file.exists())

    def test_clamscan_receives_alert_encrypted_and_bounds(self):
        args_file = self.root / "clamscan-args"
        os.environ["FAKE_CLAM_MODE"] = "record"
        os.environ["FAKE_CLAM_ARGS"] = str(args_file)
        self.addCleanup(os.environ.pop, "FAKE_CLAM_ARGS", None)
        code, report, out = self.run_scan()
        self.assertEqual(code, 0, out)
        argv = args_file.read_text().splitlines()
        self.assertIn("--alert-encrypted", argv)
        self.assertTrue(any(a.startswith("--max-files=") for a in argv), argv)
        self.assertTrue(any(a.startswith("--max-filesize=") for a in argv))
        self.assertTrue(any(a.startswith("--max-scantime=") for a in argv))
        self.assertTrue(any(a.startswith("--max-recursion=") for a in argv))
        self.assertIn("--infected", argv)

    def test_changed_outside_pymc_bot_passes_through(self):
        changed = self.root / "changed.json"
        changed.write_text(json.dumps(["README.md", "other/thing.py"]))
        code, report, out = self.run_scan(["--changed", str(changed)])
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["staged"], 0)
        self.assertEqual(report["outside_pymc_bot"], 2)

    def test_deleted_changed_file_skipped(self):
        changed = self.root / "changed.json"
        changed.write_text(json.dumps(["pymc-bot/alice/gone.json"]))
        code, report, out = self.run_scan(["--changed", str(changed)])
        self.assertEqual(code, 0, out)
        self.assertEqual(report["deleted_or_absent"], 1)

    def test_missing_freshclam_binary_fails_closed(self):
        code, report, out = self.run_scan(
            ["--freshclam", str(self.bin_dir / "absent")])
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_missing_clamscan_binary_fails_closed(self):
        code, report, out = self.run_scan(
            ["--clamscan", str(self.bin_dir / "absent")])
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_empty_tree_ok(self):
        empty = self.root / "empty-repo"
        empty.mkdir()
        code, report, out = run_main(clamav, [
            "--mode", "local-dir", "--dir", str(empty),
            "--clamscan", self.clamscan, "--freshclam", self.freshclam,
        ])
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])


if __name__ == "__main__":
    unittest.main()
