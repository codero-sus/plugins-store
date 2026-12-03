"""Tests for the YARA scanner orchestration (fake yara binary)."""

import json
import os
import unittest

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    TempRootTestCase,
    error_messages,
    make_executable,
    make_tree,
    run_main,
    valid_submission_files,
)
import yara_scan as yara
from pymcbot_sources import LocalSource

FAKE_YARA = r'''
for last in "$@"; do :; done
case "$FAKE_YARA_MODE" in
  detect)
    scanned=$(ls "$last" | head -n 1)
    echo "WIN.Malware.Fake $last/$scanned"
    exit 0 ;;
  detect-decoded)
    for f in "$last"/*; do
      case "$f" in
        *decoded*)
          echo "SCRIPT.Obfuscated.Fake $f"
          exit 0 ;;
      esac
    done
    exit 0 ;;
  detect-exit2)
    scanned=$(ls "$last" | head -n 1)
    echo "WIN.Malware.Fake2 $last/$scanned"
    exit 2 ;;
  error)
    echo "yara: syntax error in rules" >&2
    exit 1 ;;
  garbage)
    echo "one-single-token-without-path"
    exit 0 ;;
  record)
    printf '%s\n' "$@" > "$FAKE_YARA_ARGS"
    exit 0 ;;
  slow)
    sleep 30 ;;
  *)
    exit 0 ;;
esac
'''


class YaraCase(TempRootTestCase):
    def setUp(self):
        super().setUp()
        make_tree(self.root, valid_submission_files())
        self.bin_dir = self.root / "bins"
        self.bin_dir.mkdir()
        self.yara_bin = make_executable(self.bin_dir, "yara", FAKE_YARA)
        self.rules_dir = self.root / "rules"
        self.rules_dir.mkdir()
        (self.rules_dir / "core.yar").write_text(
            "rule dummy { condition: false }\n")
        os.environ["FAKE_YARA_MODE"] = "clean"
        self.addCleanup(os.environ.pop, "FAKE_YARA_MODE", None)

    def run_scan(self, extra=()):
        argv = [
            "--mode", "local-dir", "--dir", str(self.root),
            "--yara", self.yara_bin,
            "--rules-dir", str(self.rules_dir),
            *extra,
        ]
        return run_main(yara, argv)


class CleanAndPassThroughTest(YaraCase):
    def test_clean_scan_ok(self):
        code, report, out = self.run_scan()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["matches"], [])
        self.assertGreaterEqual(report["staged"], 3)
        self.assertGreaterEqual(report["decoded"], 1)
        self.assertEqual(report["rules_files"], 1)

    def test_outside_pymc_bot_passes_through(self):
        changed = self.root / "changed.json"
        changed.write_text(json.dumps(["README.md", "src/app.py"]))
        args_file = self.root / "yara-args"
        os.environ["FAKE_YARA_MODE"] = "record"
        os.environ["FAKE_YARA_ARGS"] = str(args_file)
        code, report, out = self.run_scan(["--changed", str(changed)])
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["staged"], 0)
        self.assertEqual(report["outside_pymc_bot"], 2)
        # yara must never be invoked for out-of-scope changes.
        self.assertFalse(args_file.exists())

    def test_empty_tree_ok_without_yara_call(self):
        empty = self.root / "empty-repo"
        empty.mkdir()
        code, report, out = run_main(yara, [
            "--mode", "local-dir", "--dir", str(empty),
            "--yara", str(self.bin_dir / "absent"),
            "--rules-dir", str(self.rules_dir),
        ])
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["staged"], 0)


class DetectionTest(YaraCase):
    def test_detection_fails_closed_with_mapped_path(self):
        os.environ["FAKE_YARA_MODE"] = "detect"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertEqual(report["errors"], [])
        self.assertEqual(len(report["matches"]), 1)
        match = report["matches"][0]
        self.assertEqual(match["rule"], "WIN.Malware.Fake")
        self.assertTrue(match["file"].startswith("pymc-bot/"), out)

    def test_detection_with_exit_code_2_also_fails_closed(self):
        os.environ["FAKE_YARA_MODE"] = "detect-exit2"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertEqual(len(report["matches"]), 1)

    def test_report_never_contains_plugin_content_or_staging_path(self):
        from pymcbot_testutils import write_file
        marker = "YARAMARKER-no-print-7kQ"
        write_file(self.root, "pymc-bot/alice/greeter/x.pymcbot",
                   json.dumps({"source": f"payload = '{marker}'; "
                                          "print('sourced text here')"
                               }).encode())
        os.environ["FAKE_YARA_MODE"] = "detect"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertNotIn(marker, out)
        self.assertNotIn("payload =", out)
        self.assertNotIn("sourced text", out)
        self.assertNotIn("/tmp/pymcbot-yara-", out)
        for match in report["matches"]:
            self.assertEqual(set(match.keys()), {"rule", "file"})

    def test_decoded_source_detection_fails_closed(self):
        os.environ["FAKE_YARA_MODE"] = "detect-decoded"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        match = report["matches"][0]
        self.assertEqual(match["rule"], "SCRIPT.Obfuscated.Fake")
        self.assertIn(" (decoded string #", match["file"], out)
        self.assertIn("greeter.pymcbot", match["file"], out)

    def test_garbage_output_fails_closed(self):
        os.environ["FAKE_YARA_MODE"] = "garbage"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertTrue(any("unparsable yara output" in e
                            for e in report["errors"]), out)


class FailClosedTest(YaraCase):
    def test_yara_error_fails_closed(self):
        os.environ["FAKE_YARA_MODE"] = "error"
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertTrue(any("yara error (exit 1)" in e
                            for e in report["errors"]), out)
        self.assertTrue(any("syntax error" in e
                            for e in report["errors"]), out)

    def test_timeout_fails_closed(self):
        os.environ["FAKE_YARA_MODE"] = "slow"
        code, report, out = self.run_scan(["--scan-timeout", "1"])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("scan-time bound" in e
                            for e in report["errors"]), out)

    def test_missing_yara_binary_fails_closed(self):
        code, report, out = self.run_scan(
            ["--yara", str(self.bin_dir / "absent")])
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_missing_rules_dir_fails_closed(self):
        code, report, out = self.run_scan(
            ["--rules-dir", str(self.root / "no-such-rules")])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("does not exist" in e
                            for e in report["errors"]), out)

    def test_empty_rules_dir_fails_closed(self):
        (self.rules_dir / "core.yar").unlink()
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertTrue(any("no .yar/.yara rule files" in e
                            for e in report["errors"]), out)

    def test_rules_dir_without_yara_files_fails_closed(self):
        (self.rules_dir / "core.yar").unlink()
        (self.rules_dir / "README.md").write_text("not rules\n")
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_too_many_rule_files_fails_closed(self):
        for i in range(3):
            (self.rules_dir / f"r{i}.yar").write_text("rule x {}\n")
        code, report, out = self.run_scan(["--max-rule-files", "2"])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("rule files exceed" in e
                            for e in report["errors"]), out)

    def test_file_count_bound_fails_closed(self):
        from pymcbot_testutils import write_file
        write_file(self.root, "pymc-bot/alice/extra.txt", "extra")
        code, report, out = self.run_scan(["--max-files", "3"])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("file bound" in e or "files selected exceeds" in e
                            for e in report["errors"]), out)

    def test_unparseable_artifact_fails_closed(self):
        from pymcbot_testutils import write_file
        write_file(self.root, "pymc-bot/alice/greeter/bad.pymcbot",
                   b"PK\x03\x04 not json")
        code, report, out = self.run_scan()
        self.assertEqual(code, 1, out)
        self.assertEqual(report["matches"], [])
        self.assertFalse(report["ok"])


class CommandConstructionTest(YaraCase):
    def test_yara_receives_bounds_flags_rules_then_target(self):
        (self.rules_dir / "second.yar").write_text("rule two {}\n")
        args_file = self.root / "yara-args"
        os.environ["FAKE_YARA_MODE"] = "record"
        os.environ["FAKE_YARA_ARGS"] = str(args_file)
        self.addCleanup(os.environ.pop, "FAKE_YARA_ARGS", None)
        code, report, out = self.run_scan(["--scan-timeout", "321"])
        self.assertEqual(code, 0, out)
        argv = args_file.read_text().splitlines()
        self.assertIn("--no-warnings", argv)
        self.assertIn("--recursive", argv)
        self.assertIn("--timeout=321", argv)
        # Rule files come right before the staging directory (last arg).
        self.assertEqual(argv[-3:], [str(self.rules_dir / "core.yar"),
                                     str(self.rules_dir / "second.yar"),
                                     argv[-1]])
        self.assertIn("/pymcbot-yara-", argv[-1])

    def test_nested_rules_dir_discovered(self):
        nested = self.rules_dir / "pack"
        nested.mkdir()
        (self.rules_dir / "core.yar").unlink()
        (nested / "inner.yar").write_text("rule inner {}\n")
        code, report, out = self.run_scan()
        self.assertEqual(code, 0, out)
        self.assertEqual(report["rules_files"], 1)


if __name__ == "__main__":
    unittest.main()
