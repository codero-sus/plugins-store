#!/usr/bin/env python3
"""YARA community-rules scanning of changed pymc-bot/ files.

Like the ClamAV scanner, every selected file is copied into a private
staging directory as inert bytes (never executed), and ``.pymcbot``
artifacts are JSON-decoded so every string value inside them is scanned
as well.  ``yara`` then runs over the staging directory with the rule
sets provided via ``--rules-dir`` (CI downloads the YARA-Forge
``extended`` pack plus ``Neo23x0/signature-base``, both pinned to
immutable tags/commits) and hard
bounds: ``yara --timeout`` aborts scanning after N seconds and the
process is additionally bounded by the Python-side timeout.

Fail-closed policy: any rule match, any YARA error (compile error,
missing rules, missing binary, timeout, unexpected output), or an empty
rules directory fails the run.  Nothing is ever silently skipped, and
there is deliberately NO rule allowlisting — a match is always blocking
so a false positive is resolved by maintainer review, never by silence.

Exit codes: 0 = clean (or nothing to scan), 1 = detections / failure
conditions, 2 = internal/usage error.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

from clamav_scan import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_TOTAL_BYTES,
    ScanFailure,
    stage_source_files,
)
from pymcbot_sources import (
    LimitExceededError,
    MAX_SCAN_FILE_BYTES,
    ToolError,
    add_source_arguments,
    build_source,
    emit_report,
    select_changed_files,
)

DEFAULT_SCAN_TIMEOUT = 600          # seconds; passed to `yara --timeout` too
MAX_RULE_FILES = 2000               # .yar/.yara files allowed in --rules-dir
RULE_EXTENSIONS = (".yar", ".yara")
YARA_STDERR_TAIL = 400              # bytes of stderr quoted in errors


def collect_rules_files(rules_dir: str, max_rule_files: int) -> list:
    """Recursively collect YARA rule files; fail closed on any gap."""
    if not rules_dir or not os.path.isdir(rules_dir):
        raise ScanFailure(
            f"YARA rules directory {rules_dir!r} does not exist; failing "
            "closed")
    rule_files: list = []
    for root, dirs, files in os.walk(rules_dir):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(RULE_EXTENSIONS):
                rule_files.append(os.path.join(root, name))
    if not rule_files:
        raise ScanFailure(
            f"no .yar/.yara rule files found in {rules_dir!r}; failing "
            "closed (refusing to scan without rules)")
    if len(rule_files) > max_rule_files:
        raise LimitExceededError(
            f"{len(rule_files)} rule files exceed the {max_rule_files} "
            "bound; failing closed")
    return rule_files


def run_yara(yara_bin: str, rule_files: list, staging_dir: str,
             scan_timeout: int):
    """Run yara over the staging directory; parse matches from stdout.

    YARA prints one ``<rule> <path>`` line per match; staged file names
    are sanitized (no spaces), so splitting on the last space is exact.
    The exit code is advisory only: matches on stdout always count, any
    nonzero exit without match lines is an error, and everything fails
    closed.
    """
    cmd = [
        yara_bin, "--no-warnings", "--recursive",
        f"--timeout={scan_timeout}",
        *rule_files, staging_dir,
    ]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=scan_timeout)
    except FileNotFoundError as exc:
        raise ScanFailure(
            f"yara executable {yara_bin!r} not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanFailure(
            f"yara exceeded the {scan_timeout}s scan-time bound; "
            "failing closed") from exc

    stdout = proc.stdout.decode("utf-8", "replace")
    matches = []
    malformed = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        # Real yara prints one "<rule> <path>" line per match; staged
        # file names are sanitized (no spaces), so splitting on the
        # last space is exact.
        rule, sep, staging_path = line.rpartition(" ")
        if not sep or not rule or not staging_path:
            malformed.append(line[:160])
            continue
        matches.append({"rule": rule, "staging_path": staging_path})
    stderr = proc.stderr.decode("utf-8", "replace").strip()
    if len(stderr) > YARA_STDERR_TAIL:
        stderr = stderr[:YARA_STDERR_TAIL] + "..."
    return proc.returncode, matches, malformed, stderr


def scan_yara(source, selected, *, yara_bin, rules_dir, scan_timeout,
              max_files, max_total_bytes, max_rule_files) -> dict:
    notices: list = []
    if not selected:
        notices.append("no pymc-bot/ files to scan")
        return {"ok": True, "matches": [], "errors": [], "staged": 0,
                "decoded": 0, "rules_files": 0, "notices": notices}

    rule_files = collect_rules_files(rules_dir, max_rule_files)

    import tempfile
    import shutil
    staging_dir = tempfile.mkdtemp(prefix="pymcbot-yara-")
    try:
        staged, total = stage_source_files(
            source, selected, staging_dir,
            max_files=max_files, max_total_bytes=max_total_bytes)
        decoded = sum(
            1 for _, label in staged if " (decoded string #" in label)

        exit_code, matches, malformed, stderr = run_yara(
            yara_bin, rule_files, staging_dir, scan_timeout)

        # Map sanitized staging paths back to the original display paths.
        lookup = {name: label for name, label in staged}
        prefix = staging_dir.rstrip("/") + "/"
        unmapped = []
        for match in matches:
            staging_path = match.pop("staging_path", "")
            if staging_path.startswith(prefix):
                staging_file = staging_path[len(prefix):]
                if staging_file in lookup:
                    match["file"] = lookup[staging_file]
                    continue
            unmapped.append(staging_path)

        errors: list = []
        if malformed:
            errors.append(
                f"unparsable yara output ({len(malformed)} line(s)); "
                "failing closed")
        if unmapped:
            errors.append(
                f"yara reported matches on unstaged paths "
                f"({len(unmapped)}); failing closed")
        if stderr and exit_code != 0:
            errors.append(f"yara error (exit {exit_code}): {stderr}")
        elif exit_code != 0:
            errors.append(
                f"yara exited {exit_code} without match output; failing "
                "closed")

        report = {
            "ok": not matches and not errors,
            "staged": len(staged),
            "decoded": decoded,
            "staged_bytes": total,
            "rules_files": len(rule_files),
            "matches": matches,
            "errors": errors,
            "notices": notices,
        }
        return report
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="YARA-scan changed pymc-bot/ files and the decoded "
                    "source inside .pymcbot artifacts (fail closed).")
    add_source_arguments(parser, include_changed=True)
    parser.add_argument("--yara", default="yara",
                        help="path to the yara binary")
    parser.add_argument("--rules-dir", required=True,
                        help="directory containing .yar/.yara rule files")
    parser.add_argument("--scan-timeout", type=int,
                        default=DEFAULT_SCAN_TIMEOUT)
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-total-bytes", type=int,
                        default=DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument("--max-rule-files", type=int, default=MAX_RULE_FILES)
    args = parser.parse_args(argv)

    try:
        source = build_source(args)
        if args.changed:
            selected, notices = select_changed_files(source, args.changed)
        else:
            selected, notices = source.list_tree(), []
        report = scan_yara(
            source, selected,
            yara_bin=args.yara, rules_dir=args.rules_dir,
            scan_timeout=args.scan_timeout,
            max_files=args.max_files,
            max_total_bytes=args.max_total_bytes,
            max_rule_files=args.max_rule_files)
        report["notices"] = (report.get("notices") or []) + notices
        report["deleted_or_absent"] = sum(
            1 for n in notices if "deleted or absent" in n)
        report["outside_pymc_bot"] = sum(
            1 for n in notices if "outside pymc-bot/" in n)
    except ToolError as exc:
        emit_report({"ok": False, "matches": [],
                     "errors": [f"fail-closed: {exc}"]})
        return 1
    emit_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
