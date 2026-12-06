"""Shared helpers for the pymc-bot tool test suite (zero dependencies).

Tests are harmless by construction: they contain no real malware, no
EICAR strings, and no network access.  ClamAV and YARA behaviour is
exercised through fake executables; the behavioral analyzer runs on
inert source-pattern fixtures only.
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PYMC_BOT_DIR = TESTS_DIR.parent
TOOLS_DIR = PYMC_BOT_DIR / "tools"
REPO_ROOT = PYMC_BOT_DIR.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))


def write_file(root, relpath, content):
    target = Path(root) / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target


def valid_submission_files(publisher="alice", plugin="greeter",
                           artifact_name="greeter.pymcbot",
                           artifact_bytes=None,
                           dependencies=None):
    """A minimal, fully valid pymc-bot submission as a {relpath: content}."""
    if artifact_bytes is None:
        artifact_bytes = b'{"source": "print(\'hello world\')"}'
    pub = {
        "id": publisher,
        "display_name": "Alice Example",
        "profile_url": "https://example.com/~alice",
    }
    plug = {
        "id": plugin,
        "name": "Greeter",
        "description": "Says hello.",
        "version": "1.0.0",
        "publisher": publisher,
        "license": "MIT",
        "artifact": artifact_name,
        "sha256": hashlib.sha256(artifact_bytes).hexdigest(),
    }
    if dependencies is None:
        dependencies = [{"type": "application", "id": "pymc-bot",
                         "version": ">=1.0.0"}]
    plug["dependencies"] = dependencies
    return {
        f"pymc-bot/{publisher}/publisher.json": json.dumps(pub),
        f"pymc-bot/{publisher}/{plugin}/plugin.json": json.dumps(plug),
        f"pymc-bot/{publisher}/{plugin}/{artifact_name}": artifact_bytes,
    }


def make_tree(root, files):
    for rel, content in files.items():
        write_file(root, rel, content)


class TempRootTestCase(unittest.TestCase):
    """Each test gets a fresh temporary directory."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pymcbot-test-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)


def run_main(module, argv):
    """Call module.main(argv) capturing stdout; returns (code, report, out)."""
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = module.main(argv)
    out = buffer.getvalue()
    try:
        report = json.loads(out)
    except json.JSONDecodeError:
        report = None
    return code, report, out


def _git(root, *args, check=True):
    proc = subprocess.run(["git", "-C", str(root), *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace')}")
    return proc


def make_git_repo(root, files):
    """Create a real git repository containing `files`; returns HEAD sha."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "test@example.invalid")
    _git(root, "config", "user.name", "Test Runner")
    make_tree(root, files)
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "fixture")
    return _git(root, "rev-parse", "HEAD").stdout.decode().strip()


def make_executable(directory, name, body):
    """Write a small fake executable (used to stub clamscan/freshclam)."""
    path = Path(directory) / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def error_codes(report):
    return [entry["code"] for entry in report["errors"]]


def error_messages(report):
    return [entry["message"] for entry in report["errors"]]


FAKE_CLAMSCAN = r'''
for last in "$@"; do :; done
case "$FAKE_CLAM_MODE" in
  detect)
    scanned=$(ls "$last" | head -n 1)
    echo "$last/$scanned: FOUND Win.Trojan.Fake-1"
    exit 1 ;;
  error)
    echo "libclamav: engine error" >&2
    exit 2 ;;
  record)
    printf '%s\n' "$@" > "$FAKE_CLAM_ARGS"
    exit 0 ;;
  slow)
    sleep 30 ;;
  *)
    exit 0 ;;
esac
'''

FAKE_FRESHCLAM = r'''
count_file="$FAKE_FRESHCLAM_COUNT"
n=$(cat "$count_file" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$count_file"
case "$FAKE_FRESHCLAM_MODE" in
  fail)
    exit 1 ;;
  flaky)
    if [ "$n" -ge "$FAKE_FRESHCLAM_OK_AT" ]; then exit 0; else exit 1; fi ;;
  *)
    exit 0 ;;
esac
'''
