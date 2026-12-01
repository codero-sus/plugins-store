#!/usr/bin/env python3
"""Shared, inert file-access layer for pymc-bot/ tooling.

This module provides a uniform way to read repository files either from a
local directory tree (development/testing) or from a Git commit tree via
``git ls-tree`` / ``git cat-file`` (CI).  PR content is treated strictly as
untrusted data: files are only ever read as bytes.  Nothing here executes,
installs, or interprets file content, and symlinks, special files, unsafe
path components, and oversized inputs are rejected (fail closed).

All limits below bound time, memory, and disk usage regardless of what a
pull request contains.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from typing import Optional

PYMC_BOT_PREFIX = "pymc-bot/"

# --- Hard limits shared by the validator and the scanners -------------------
MAX_METADATA_BYTES = 16 * 1024            # publisher.json / plugin.json
MAX_ARTIFACT_BYTES = 64 * 1024            # .pymcbot artifacts (spec: 64 KiB)
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024     # any single file handed to a scanner
MAX_TOTAL_FILES = 5000                    # files under pymc-bot/ per tree
MAX_TOTAL_BYTES = 64 * 1024 * 1024        # total bytes under pymc-bot/ per tree
MAX_JSON_DEPTH = 32                       # nesting levels in any JSON document
MAX_DECODED_STRINGS = 256                 # string values extracted per artifact
MAX_DECODED_STRING_BYTES = MAX_ARTIFACT_BYTES
MAX_DECODED_TOTAL_BYTES = 512 * 1024

ALLOWED_GIT_MODES = {"100644", "100755"}  # regular files only; no symlinks
GIT_COMMAND_TIMEOUT = 60


# --- Errors -----------------------------------------------------------------
class ToolError(Exception):
    """Base class for tool errors.  Messages are safe to print."""


class UnsafePathError(ToolError):
    """A path is unsafe (traversal, absolute, backslash, NUL, control chars)."""


class SymlinkRejectedError(ToolError):
    """A symlink (or pymc-bot/ itself as a symlink) was rejected."""


class UnsupportedFileError(ToolError):
    """A special file, gitlink/submodule, or bad git mode was rejected."""


class LimitExceededError(ToolError):
    """A size, count, or depth limit was exceeded."""


class SourceError(ToolError):
    """The source backend itself failed (git missing, bad ref, ...)."""


_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def normalize_relative_path(raw: str) -> str:
    """Validate a repository-relative POSIX path; return it unchanged.

    Rejects empty paths, absolute paths, Windows drive prefixes,
    backslashes, NUL bytes, control characters, empty ``//`` components,
    and ``.`` / ``..`` traversal components.
    """
    if not isinstance(raw, str) or not raw:
        raise UnsafePathError("path must be a non-empty string")
    if "\x00" in raw:
        raise UnsafePathError(f"path contains a NUL byte: {raw!r}")
    if "\\" in raw:
        raise UnsafePathError(f"path contains a backslash: {raw!r}")
    if raw.startswith("/") or raw.endswith("/"):
        raise UnsafePathError(f"path must not start or end with '/': {raw!r}")
    if _DRIVE_RE.match(raw):
        raise UnsafePathError(f"path looks like a Windows drive path: {raw!r}")
    for part in raw.split("/"):
        if part in ("", ".", ".."):
            raise UnsafePathError(f"unsafe path component in: {raw!r}")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in part):
            raise UnsafePathError(f"control character in path: {raw!r}")
    return raw


def is_inside_pymc_bot(path: str) -> bool:
    """True if the repository-relative path is strictly inside pymc-bot/."""
    return path.startswith(PYMC_BOT_PREFIX) and len(path) > len(PYMC_BOT_PREFIX)


# --- Source files -------------------------------------------------------------
class SourceFile:
    """One regular file seen through a source backend."""

    __slots__ = ("path", "size", "mode", "blob_sha")

    def __init__(self, path: str, size: Optional[int], mode: str,
                 blob_sha: Optional[str] = None) -> None:
        self.path = path
        self.size = size
        self.mode = mode
        self.blob_sha = blob_sha

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"SourceFile(path={self.path!r}, size={self.size!r}, mode={self.mode!r})"


def run_git(repo: str, args: list, timeout: float = GIT_COMMAND_TIMEOUT) -> bytes:
    """Run a read-only git command and return its stdout.  Fails closed."""
    cmd = ["git", "-C", repo, *args]
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
        )
    except FileNotFoundError as exc:
        raise SourceError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise SourceError(f"git {args[0]} timed out after {timeout}s") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        if len(detail) > 400:
            detail = detail[:400] + "..."
        raise SourceError(
            f"git {args[0]} failed (exit {proc.returncode}): {detail}"
        )
    return proc.stdout


def git_batch_sizes(repo: str, shas: list) -> dict:
    """Look up blob sizes in one `git cat-file --batch-check` invocation."""
    shas = list(dict.fromkeys(shas))  # dedupe, preserve order
    if not shas:
        return {}
    payload = "".join(sha + "\n" for sha in shas).encode("ascii")
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "cat-file", "--batch-check"],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=GIT_COMMAND_TIMEOUT,
        )
    except FileNotFoundError as exc:
        raise SourceError("git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise SourceError("git cat-file --batch-check timed out") from exc
    if proc.returncode != 0:
        raise SourceError("git cat-file --batch-check failed")
    sizes: dict = {}
    for line in proc.stdout.decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob":
            sizes[parts[0]] = int(parts[2])
        elif parts and parts[-1] == "missing":
            raise SourceError(f"git blob not found in object store: {parts[0]}")
    return sizes


# --- Local directory source ---------------------------------------------------
class LocalSource:
    """Reads files from a real directory tree.  Never follows symlinks."""

    def __init__(self, root: str) -> None:
        self.root = os.fspath(root)
        self._files: Optional[list] = None
        self._by_path: Optional[dict] = None

    def list_tree(self) -> list:
        """List every regular file under <root>/pymc-bot/ (and only there)."""
        if self._files is not None:
            return list(self._files)
        base = os.path.join(self.root, PYMC_BOT_PREFIX.rstrip("/"))
        files: list = []
        if not os.path.lexists(base):
            self._files, self._by_path = files, {}
            return list(files)
        st = os.lstat(base)
        if stat.S_ISLNK(st.st_mode):
            raise SymlinkRejectedError("pymc-bot/ itself must not be a symlink")
        if not stat.S_ISDIR(st.st_mode):
            raise UnsupportedFileError("pymc-bot/ must be a directory")

        def walk(dirpath: str) -> None:
            with os.scandir(dirpath) as it:
                entries = sorted(it, key=lambda e: e.name)
            for entry in entries:
                full = os.path.join(dirpath, entry.name)
                est = entry.stat(follow_symlinks=False)
                rel = normalize_relative_path(
                    os.path.relpath(full, self.root).replace(os.sep, "/")
                )
                if stat.S_ISLNK(est.st_mode):
                    raise SymlinkRejectedError(f"symlink not allowed: {rel}")
                if stat.S_ISDIR(est.st_mode):
                    walk(full)
                elif stat.S_ISREG(est.st_mode):
                    files.append(SourceFile(rel, est.st_size,
                                            f"{stat.S_IMODE(est.st_mode):o}"))
                else:
                    raise UnsupportedFileError(f"unsupported special file: {rel}")

        walk(base)
        self._files = files
        self._by_path = {f.path: f for f in files}
        return list(files)

    def get(self, path: str) -> Optional[SourceFile]:
        normalize_relative_path(path)
        if self._by_path is None:
            self.list_tree()
        return self._by_path.get(path)

    def read_bytes(self, sf: SourceFile, max_bytes: int) -> bytes:
        full = os.path.join(self.root, *sf.path.split("/"))
        st = os.lstat(full)
        if stat.S_ISLNK(st.st_mode):
            raise SymlinkRejectedError(f"symlink not allowed: {sf.path}")
        if not stat.S_ISREG(st.st_mode):
            raise UnsupportedFileError(f"unsupported special file: {sf.path}")
        if st.st_size > max_bytes:
            raise LimitExceededError(
                f"{sf.path} exceeds the {max_bytes} byte limit")
        with open(full, "rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise LimitExceededError(
                f"{sf.path} exceeds the {max_bytes} byte limit")
        return data


# --- Git tree source ----------------------------------------------------------
class GitTreeSource:
    """Reads files from a Git commit tree as inert blobs (never a checkout).

    Only ``git ls-tree`` and ``git cat-file`` are used, so PR content is
    never written to a working tree and never executed.  Only regular files
    (modes 100644/100755) are allowed; symlinks (120000) and gitlinks
    (160000, submodules) fail closed.
    """

    def __init__(self, repo: str, ref: str) -> None:
        self.repo = os.fspath(repo)
        commit = run_git(
            self.repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]
        ).decode("ascii", "replace").strip()
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise SourceError(f"could not resolve {ref!r} to a commit")
        self.commit = commit
        self._files: Optional[list] = None
        self._by_path: Optional[dict] = None

    def list_tree(self) -> list:
        if self._files is not None:
            return list(self._files)
        raw = run_git(self.repo, [
            "ls-tree", "-r", "-z", self.commit, "--", PYMC_BOT_PREFIX.rstrip("/")
        ])
        files: list = []
        for entry in raw.split(b"\x00"):
            if not entry:
                continue
            meta, tab, path_bytes = entry.partition(b"\t")
            if not tab:
                raise SourceError("unexpected git ls-tree output format")
            try:
                mode, otype, osha = meta.decode("ascii").split()
            except (UnicodeDecodeError, ValueError) as exc:
                raise SourceError("unexpected git ls-tree entry") from exc
            try:
                path = path_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise UnsupportedFileError(
                    "file name under pymc-bot/ is not valid UTF-8"
                ) from exc
            path = normalize_relative_path(path)
            if not is_inside_pymc_bot(path):
                continue
            if otype != "blob":
                raise UnsupportedFileError(
                    f"unsupported git object type {otype!r} (submodule/gitlink): {path}"
                )
            if mode not in ALLOWED_GIT_MODES:
                if mode == "120000":
                    raise SymlinkRejectedError(f"symlink not allowed: {path}")
                raise UnsupportedFileError(
                    f"unsupported git file mode {mode!r}: {path}"
                )
            files.append(SourceFile(path, None, mode, osha))
        self._files = files
        self._by_path = {f.path: f for f in files}
        return list(files)

    def get(self, path: str) -> Optional[SourceFile]:
        normalize_relative_path(path)
        if self._by_path is None:
            self.list_tree()
        return self._by_path.get(path)

    def _blob_size(self, sha: str) -> int:
        out = run_git(self.repo, ["cat-file", "-s", sha]).decode("ascii").strip()
        try:
            return int(out)
        except ValueError as exc:
            raise SourceError(f"unexpected git cat-file -s output for {sha}") from exc

    def read_bytes(self, sf: SourceFile, max_bytes: int) -> bytes:
        size = self._blob_size(sf.blob_sha)
        if size > max_bytes:
            raise LimitExceededError(
                f"{sf.path} exceeds the {max_bytes} byte limit")
        data = run_git(self.repo, ["cat-file", "blob", sf.blob_sha])
        if len(data) != size:
            raise SourceError(f"short read from git blob: {sf.path}")
        return data


# --- Changed-file selection and CLI plumbing -----------------------------------
def load_changed_paths(changed_json_path: str) -> list:
    """Load a JSON file containing an array of repository-relative paths."""
    with open(changed_json_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list) or not all(isinstance(p, str) for p in data):
        raise ToolError(
            "--changed file must contain a JSON array of path strings")
    return data


def select_changed_files(source, changed_json_path: str):
    """Restrict processing to changed paths; files outside pymc-bot/ are
    ignored (pass-through) and deleted files are skipped with a notice.

    Returns (selected_files, notices).  Unsafe paths fail closed.
    """
    notices: list = []
    selected: list = []
    for raw in load_changed_paths(changed_json_path):
        path = normalize_relative_path(raw)
        if not is_inside_pymc_bot(path):
            notices.append(f"outside {PYMC_BOT_PREFIX}, not processed: {path}")
            continue
        sf = source.get(path)
        if sf is None:
            notices.append(f"deleted or absent at source, skipped: {path}")
            continue
        selected.append(sf)
    return selected, notices


def add_source_arguments(parser, include_changed: bool = False) -> None:
    parser.add_argument(
        "--mode", choices=("local-dir", "git-tree"), required=True,
        help="read pymc-bot/ from a local directory or from a git commit tree")
    parser.add_argument(
        "--repo", default=".",
        help="repository root for git-tree mode (default: current directory)")
    parser.add_argument(
        "--ref", help="commit SHA whose tree to read (git-tree mode)")
    parser.add_argument(
        "--dir", help="directory containing pymc-bot/ (local-dir mode; "
                      "defaults to the --repo value)")
    if include_changed:
        parser.add_argument(
            "--changed",
            help="JSON file with an array of repository-relative changed "
                 "paths; omit to process the whole pymc-bot/ tree")


def build_source(args):
    """Construct the source backend requested on the command line."""
    if args.mode == "git-tree":
        if not args.ref:
            raise ToolError("--ref is required with --mode git-tree")
        return GitTreeSource(args.repo, args.ref)
    return LocalSource(args.dir or args.repo)


def emit_report(report: dict) -> None:
    """Print a JSON report (never contains secrets)."""
    print(json.dumps(report, indent=2, sort_keys=True))
