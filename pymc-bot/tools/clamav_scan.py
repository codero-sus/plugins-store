#!/usr/bin/env python3
"""ClamAV scanning of changed pymc-bot/ files (and decoded .pymcbot source).

Every selected file is copied into a private staging directory (as inert
bytes — never executed), ``.pymcbot`` artifacts are JSON-decoded and every
string value inside them is staged alongside the raw files, then
``freshclam`` + ``clamscan`` run over the staging directory with current
signatures and hard resource bounds.  Encrypted archives and any detection
fail the run; scanner errors and timeouts fail closed.  No file is ever
silently skipped.  Reports contain only signature names and safe file
identifiers — no file content, staging paths, or scanner log text is
printed or stored in the JSON report.

Exit codes: 0 = clean (or nothing to scan), 1 = detections / failure
conditions, 2 = internal/usage error.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from pymcbot_artifacts import (
    decoded_payload_strings,
    load_json_bytes,
)
from pymcbot_sources import (
    LimitExceededError,
    MAX_ARTIFACT_BYTES,
    MAX_SCAN_FILE_BYTES,
    ToolError,
    add_source_arguments,
    build_source,
    emit_report,
    select_changed_files,
)

SAFE_STAGING_RE = re.compile(r"[^A-Za-z0-9._-]")

DEFAULT_MAX_FILES = 1000
DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024
DEFAULT_SCAN_TIMEOUT = 600          # seconds for the whole clamscan run
DEFAULT_FRESHCLAM_TIMEOUT = 300     # seconds per freshclam attempt
DEFAULT_FRESHCLAM_RETRIES = 3
DEFAULT_FRESHCLAM_RETRY_DELAY = 5
DEFAULT_CLAM_MAX_FILES = 512        # extracted files per container
DEFAULT_CLAM_MAX_FILESIZE_KB = 2048  # per archived file (KB)
DEFAULT_CLAM_MAX_SCANTIME_MS = 30000  # per file (milliseconds)
DEFAULT_CLAM_MAX_RECURSION = 12


class ScanFailure(ToolError):
    """A fail-closed scan condition (detection, error, timeout, bound)."""


def _staging_name(index: int, path: str) -> str:
    safe = SAFE_STAGING_RE.sub("_", path)
    name = f"{index:04d}-{safe}"
    return name[:180]


def stage_source_files(source, selected, staging_dir: str, *,
                       max_files: int, max_total_bytes: int):
    """Copy selected files (and decoded .pymcbot strings) into staging.

    Returns (staged, total_bytes) where staged is a list of
    (staging_filename, original_display_path) tuples.  Any limit
    violation raises LimitExceededError: fail closed, never skip.
    """
    if len(selected) > max_files:
        raise LimitExceededError(
            f"{len(selected)} files selected exceeds the {max_files} "
            "file bound for one scan")
    staged: list = []
    total = 0
    for index, sf in enumerate(selected):
        data = source.read_bytes(sf, MAX_SCAN_FILE_BYTES)
        total += len(data)
        if total > max_total_bytes:
            raise LimitExceededError(
                f"staged content exceeds the {max_total_bytes} byte "
                "bound for one scan")
        name = _staging_name(index, sf.path)
        with open(os.path.join(staging_dir, name), "wb") as fh:
            fh.write(data)
        staged.append((name, sf.path))
        if sf.path.endswith(".pymcbot"):
            parsed = load_json_bytes(data, what=f"artifact {sf.path}",
                                     max_bytes=MAX_ARTIFACT_BYTES)
            strings = decoded_payload_strings(parsed, what=f"artifact {sf.path}")
            for j, value in enumerate(strings):
                decoded_name = f"{name}.decoded.{j:03d}.txt"
                with open(os.path.join(staging_dir, decoded_name), "wb") as fh:
                    fh.write(value.encode("utf-8"))
                staged.append(
                    (decoded_name, f"{sf.path} (decoded string #{j})"))
    return staged, total


def run_freshclam(freshclam_bin: str, timeout: int, retries: int,
                  retry_delay: int) -> str:
    """Update signatures; any failure after retries fails closed."""
    cmd = [freshclam_bin, "--stdout"]
    failures = []
    for attempt in range(1, retries + 1):
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout)
        except FileNotFoundError as exc:
            raise ScanFailure(
                f"freshclam executable {freshclam_bin!r} not found") from exc
        except subprocess.TimeoutExpired as exc:
            failures.append(f"attempt {attempt}: timed out after {timeout}s")
        else:
            if proc.returncode == 0:
                return "updated" if attempt > 1 else "current"
            failures.append(
                f"attempt {attempt}: exit {proc.returncode}")
        if attempt < retries:
            time.sleep(retry_delay)
    raise ScanFailure(
        "signature database update failed after "
        f"{retries} attempt(s) ({'; '.join(failures)}); failing closed")


def run_clamscan(clamscan_bin: str, database: str, staging_dir: str,
                 scan_timeout: int, clam_max_files: int,
                 clam_max_filesize_kb: int, clam_max_scantime_ms: int,
                 clam_max_recursion: int):
    """Run clamscan over the staging directory with hard bounds.

    Returns (exit_code, detections, stdout_text).  Detections are parsed
    from ``PATH: FOUND SIGNATURE`` lines, which also cover encrypted
    archives when --alert-encrypted fires.
    """
    cmd = [
        clamscan_bin, "--stdout", "--infected",
        "--alert-encrypted",
        f"--max-files={clam_max_files}",
        f"--max-filesize={clam_max_filesize_kb}K",
        f"--max-scantime={clam_max_scantime_ms}",
        f"--max-recursion={clam_max_recursion}",
    ]
    if database:
        cmd.append(f"--database={database}")
    cmd.append(staging_dir)
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=scan_timeout)
    except FileNotFoundError as exc:
        raise ScanFailure(
            f"clamscan executable {clamscan_bin!r} not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScanFailure(
            f"clamscan exceeded the {scan_timeout}s scan-time bound; "
            "failing closed") from exc
    stdout = proc.stdout.decode("utf-8", "replace")
    detections = []
    for line in stdout.splitlines():
        marker = line.find(": FOUND ")
        if marker != -1:
            detections.append({
                "staging_path": line[:marker],
                "signature": line[marker + len(": FOUND "):].strip(),
            })
    return proc.returncode, detections, stdout


def scan(source, selected, *, clamscan_bin, freshclam_bin, database,
         skip_freshclam, freshclam_timeout, freshclam_retries,
         freshclam_retry_delay, scan_timeout, max_files, max_total_bytes,
         clam_max_files, clam_max_filesize_kb, clam_max_scantime_ms,
         clam_max_recursion) -> dict:
    notices: list = []
    if not selected:
        notices.append("no pymc-bot/ files to scan")
        return {"ok": True, "detections": [], "errors": [],
                "staged": 0, "decoded": 0, "notices": notices}

    staging_dir = tempfile.mkdtemp(prefix="pymcbot-scan-")
    try:
        staged, total = stage_source_files(
            source, selected, staging_dir,
            max_files=max_files, max_total_bytes=max_total_bytes)
        decoded = sum(
            1 for _, label in staged if " (decoded string #" in label)
        freshclam_status = "skipped"
        if not skip_freshclam:
            freshclam_status = run_freshclam(
                freshclam_bin, freshclam_timeout, freshclam_retries,
                freshclam_retry_delay)
        exit_code, detections, stdout = run_clamscan(
            clamscan_bin, database, staging_dir, scan_timeout,
            clam_max_files, clam_max_filesize_kb, clam_max_scantime_ms,
            clam_max_recursion)
        lookup = {name: label for name, label in staged}
        prefix = staging_dir.rstrip("/") + "/"
        for det in detections:
            staging_path = det.pop("staging_path", "")
            if staging_path.startswith(prefix):
                staging_file = staging_path[len(prefix):]
                det["file"] = lookup.get(staging_file, staging_file)
            else:
                det["file"] = staging_path
            # Report only the signature name and the safe file id;
            # never include staging paths, log text, or file content.
            det.pop("staging_file", None)

        errors: list = []
        if exit_code == 1 and not detections:
            errors.append("clamscan exited 1 without reporting a "
                          "signature; failing closed")
        elif exit_code not in (0, 1):
            errors.append(
                f"clamscan exited {exit_code} (error); failing closed")

        report = {
            "ok": not detections and not errors,
            "staged": len(staged),
            "decoded": decoded,
            "staged_bytes": total,
            "freshclam": freshclam_status,
            "clamscan_exit": exit_code,
            "detections": detections,
            "errors": errors,
            "notices": notices,
        }
        return report
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="ClamAV-scan changed pymc-bot/ files and the decoded "
                    "source inside .pymcbot artifacts.")
    add_source_arguments(parser, include_changed=True)
    parser.add_argument("--clamscan", default="clamscan",
                        help="path to the clamscan binary")
    parser.add_argument("--freshclam", default="freshclam",
                        help="path to the freshclam binary")
    parser.add_argument("--database", default="",
                        help="ClamAV signature database directory")
    parser.add_argument("--skip-freshclam", action="store_true",
                        help="do not run freshclam (only when a separate "
                             "trusted step has already updated signatures)")
    parser.add_argument("--freshclam-timeout", type=int,
                        default=DEFAULT_FRESHCLAM_TIMEOUT)
    parser.add_argument("--freshclam-retries", type=int,
                        default=DEFAULT_FRESHCLAM_RETRIES)
    parser.add_argument("--freshclam-retry-delay", type=int,
                        default=DEFAULT_FRESHCLAM_RETRY_DELAY)
    parser.add_argument("--scan-timeout", type=int,
                        default=DEFAULT_SCAN_TIMEOUT)
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-total-bytes", type=int,
                        default=DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument("--clam-max-files", type=int,
                        default=DEFAULT_CLAM_MAX_FILES)
    parser.add_argument("--clam-max-filesize-kb", type=int,
                        default=DEFAULT_CLAM_MAX_FILESIZE_KB)
    parser.add_argument("--clam-max-scantime-ms", type=int,
                        default=DEFAULT_CLAM_MAX_SCANTIME_MS)
    parser.add_argument("--clam-max-recursion", type=int,
                        default=DEFAULT_CLAM_MAX_RECURSION)
    args = parser.parse_args(argv)

    try:
        source = build_source(args)
        if args.changed:
            selected, notices = select_changed_files(source, args.changed)
        else:
            selected, notices = source.list_tree(), []
        report = scan(
            source, selected,
            clamscan_bin=args.clamscan, freshclam_bin=args.freshclam,
            database=args.database, skip_freshclam=args.skip_freshclam,
            freshclam_timeout=args.freshclam_timeout,
            freshclam_retries=args.freshclam_retries,
            freshclam_retry_delay=args.freshclam_retry_delay,
            scan_timeout=args.scan_timeout,
            max_files=args.max_files, max_total_bytes=args.max_total_bytes,
            clam_max_files=args.clam_max_files,
            clam_max_filesize_kb=args.clam_max_filesize_kb,
            clam_max_scantime_ms=args.clam_max_scantime_ms,
            clam_max_recursion=args.clam_max_recursion)
        report["notices"] = (report.get("notices") or []) + notices
        report["deleted_or_absent"] = sum(
            1 for n in notices if "deleted or absent" in n)
        report["outside_pymc_bot"] = sum(
            1 for n in notices if "outside pymc-bot/" in n)
    except ToolError as exc:
        emit_report({"ok": False, "detections": [],
                     "errors": [f"fail-closed: {exc}"]})
        return 1
    emit_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
