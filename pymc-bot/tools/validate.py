#!/usr/bin/env python3
"""Validate the plugin submission format under pymc-bot/ ONLY.

Layout enforced (nothing outside pymc-bot/ is looked at):

    pymc-bot/<publisher>/publisher.json
    pymc-bot/<publisher>/<plugin>/plugin.json
    pymc-bot/<publisher>/<plugin>/<original-plugin-filename>.pymcbot

Checks include: IDs and metadata, artifact SHA-256, file sizes, publisher
references, unsafe paths, symlinks / special files / gitlinks, duplicate
JSON keys, undeclared artifacts, and UTF-8 JSON artifacts up to 64 KiB.
Dependencies in plugin.json are informational only and are never
installed or executed by this tool or by CI.

Exit codes: 0 = valid, 1 = validation errors, 2 = internal/usage error.
"""

from __future__ import annotations

import argparse
import re
import sys

from pymcbot_artifacts import (
    decoded_payload_strings,
    load_json_bytes,
    sha256_hex,
)
from pymcbot_sources import (
    GitTreeSource,
    LimitExceededError,
    MAX_ARTIFACT_BYTES,
    MAX_METADATA_BYTES,
    MAX_TOTAL_BYTES,
    MAX_TOTAL_FILES,
    PYMC_BOT_PREFIX,
    SourceError,
    SymlinkRejectedError,
    ToolError,
    UnsupportedFileError,
    UnsafePathError,
    add_source_arguments,
    build_source,
    emit_report,
    git_batch_sizes,
)

PUBLISHER_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")
VERSION_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.\-]*)?"
    r"(?:\+[0-9A-Za-z][0-9A-Za-z.\-]*)?$"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Files allowed directly under pymc-bot/ besides submissions.
INFRA_ROOT_FILES = {".gitkeep", "README.md"}
# Trusted tooling directories (never schema-validated, and never executed
# from the PR head: CI always runs them from the trusted base branch).
INFRA_TOP_DIRS = {"tools", "tests"}

DEP_TYPES = {"application", "plugin"}
DEP_KEYS = {"type", "id", "version"}

PUBLISHER_KEYS = {"id", "display_name", "profile_url"}
PLUGIN_KEYS = {
    "id", "name", "description", "version", "publisher", "license",
    "artifact", "sha256", "dependencies",
}
PLUGIN_REQUIRED_KEYS = {
    "id", "name", "description", "version", "publisher", "license",
    "artifact", "sha256",
}

MAX_DISPLAY_NAME = 100
MAX_PLUGIN_NAME = 100
MAX_DESCRIPTION = 2000
MAX_LICENSE = 100
MAX_URL = 2048
MAX_DEP_VERSION = 64
MAX_REPORTED_ERRORS = 200


def is_safe_artifact_name(name) -> bool:
    """A declared artifact must be a plain safe filename ending .pymcbot."""
    if not isinstance(name, str) or not name or len(name) > 100:
        return False
    if "/" in name or "\\" in name or "\x00" in name:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        return False
    if name.startswith("."):
        return False
    if not name.endswith(".pymcbot") or name == ".pymcbot":
        return False
    return True


def is_safe_profile_url(url) -> bool:
    if not isinstance(url, str) or not url or len(url) > MAX_URL:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        return False
    if not url.startswith("https://"):
        return False
    rest = url[len("https://"):]
    netloc = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not netloc or "@" in netloc:
        return False
    return True


class Report:
    """Collects validation errors (bounded) and builds the JSON report."""

    def __init__(self) -> None:
        self.errors: list = []
        self.truncated = False

    def error(self, path: str, code: str, message: str) -> None:
        if len(self.errors) >= MAX_REPORTED_ERRORS:
            self.truncated = True
            return
        self.errors.append({"path": path, "code": code, "message": message})

    @property
    def ok(self) -> bool:
        return not self.errors


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)


def check_publisher_data(report: Report, path: str, data, pub_dir: str) -> None:
    if not isinstance(data, dict):
        report.error(path, "publisher-json", "must be a JSON object")
        return
    for key in sorted(set(data) - PUBLISHER_KEYS):
        report.error(path, "publisher-json", f"unknown field {key!r}")
    for key in sorted(PUBLISHER_KEYS - set(data)):
        report.error(path, "publisher-json", f"missing required field {key!r}")
    pid = data.get("id")
    if isinstance(pid, str):
        if not PUBLISHER_ID_RE.match(pid):
            report.error(
                path, "publisher-json",
                f"id {pid!r} must match {PUBLISHER_ID_RE.pattern!r}")
        elif pid != pub_dir:
            report.error(
                path, "publisher-json",
                f"id {pid!r} must equal its directory name {pub_dir!r}")
        elif pid in INFRA_TOP_DIRS:
            report.error(path, "publisher-json",
                         f"id {pid!r} is reserved for tooling")
    elif "id" in data:
        report.error(path, "publisher-json", "id must be a string")
    display = data.get("display_name")
    if "display_name" in data:
        if not isinstance(display, str) or not display.strip():
            report.error(path, "publisher-json",
                         "display_name must be a non-empty string")
        elif len(display) > MAX_DISPLAY_NAME:
            report.error(path, "publisher-json",
                         f"display_name exceeds {MAX_DISPLAY_NAME} characters")
    url = data.get("profile_url")
    if "profile_url" in data and not is_safe_profile_url(url):
        report.error(
            path, "publisher-json",
            "profile_url must be an https:// URL without credentials "
            f"(max {MAX_URL} characters)")


def check_plugin_data(report: Report, path: str, data, pub_dir: str,
                      plugin_dir: str):
    """Validate plugin.json; returns the declared artifact name or None."""
    if not isinstance(data, dict):
        report.error(path, "plugin-json", "must be a JSON object")
        return None
    for key in sorted(set(data) - PLUGIN_KEYS):
        report.error(path, "plugin-json", f"unknown field {key!r}")
    for key in sorted(PLUGIN_REQUIRED_KEYS - set(data)):
        report.error(path, "plugin-json", f"missing required field {key!r}")

    pid = data.get("id")
    if isinstance(pid, str):
        if not PUBLISHER_ID_RE.match(pid):
            report.error(path, "plugin-json",
                         f"id {pid!r} must match {PUBLISHER_ID_RE.pattern!r}")
        elif pid != plugin_dir:
            report.error(
                path, "plugin-json",
                f"id {pid!r} must equal its directory name {plugin_dir!r}")
    elif "id" in data:
        report.error(path, "plugin-json", "id must be a string")

    pub = data.get("publisher")
    if isinstance(pub, str):
        if not PUBLISHER_ID_RE.match(pub):
            report.error(path, "plugin-json",
                         f"publisher {pub!r} is not a valid publisher id")
        elif pub != pub_dir:
            report.error(
                path, "publisher-ref",
                f"publisher field {pub!r} does not match the containing "
                f"publisher directory {pub_dir!r}")
    elif "publisher" in data:
        report.error(path, "plugin-json", "publisher must be a string")

    version = data.get("version")
    if "version" in data and (
            not isinstance(version, str) or not VERSION_RE.match(version)):
        report.error(
            path, "plugin-json",
            "version must be semantic version X.Y.Z with optional "
            "-prerelease / +build metadata")

    for key, limit in (("name", MAX_PLUGIN_NAME),
                       ("description", MAX_DESCRIPTION),
                       ("license", MAX_LICENSE)):
        value = data.get(key)
        if key in data:
            if not isinstance(value, str) or not value.strip():
                report.error(path, "plugin-json",
                             f"{key} must be a non-empty string")
            elif len(value) > limit:
                report.error(path, "plugin-json",
                             f"{key} exceeds {limit} characters")
            elif _has_control_chars(value):
                report.error(path, "plugin-json",
                             f"{key} contains control characters")

    sha = data.get("sha256")
    if "sha256" in data and (
            not isinstance(sha, str) or not SHA256_RE.match(sha)):
        report.error(path, "plugin-json",
                     "sha256 must be a lowercase 64-hex-character digest")
        sha = None

    declared = data.get("artifact")
    if "artifact" in data and not is_safe_artifact_name(declared):
        report.error(
            path, "plugin-json",
            "artifact must be a plain safe filename ending in .pymcbot")
        declared = None
    deps = data.get("dependencies")
    if "dependencies" in data:
        if not isinstance(deps, list):
            report.error(path, "plugin-json", "dependencies must be a list")
        else:
            for index, dep in enumerate(deps):
                _check_dependency(report, path, index, dep)
    # Returns (declared_sha256_or_None, declared_artifact_or_None).
    return (sha if isinstance(sha, str) else None), \
        (declared if isinstance(declared, str) else None)


def _check_dependency(report: Report, path: str, index: int, dep) -> None:
    """Dependencies are informational only: validated, never installed."""
    label = f"dependencies[{index}]"
    if not isinstance(dep, dict):
        report.error(path, "plugin-json", f"{label} must be an object")
        return
    for key in sorted(set(dep) - DEP_KEYS):
        report.error(path, "plugin-json",
                     f"{label} has unknown field {key!r}")
    for key in sorted(DEP_KEYS - set(dep)):
        report.error(path, "plugin-json",
                     f"{label} is missing required field {key!r}")
    dep_type = dep.get("type")
    if "type" in dep and dep_type not in DEP_TYPES:
        report.error(path, "plugin-json",
                     f"{label}.type must be one of {sorted(DEP_TYPES)}")
    dep_id = dep.get("id")
    if "id" in dep and (
            not isinstance(dep_id, str)
            or not PUBLISHER_ID_RE.match(dep_id)):
        report.error(path, "plugin-json",
                     f"{label}.id must be a valid id string")
    dep_version = dep.get("version")
    if "version" in dep:
        if not isinstance(dep_version, str) or not dep_version.strip():
            report.error(path, "plugin-json",
                         f"{label}.version must be a non-empty string")
        elif len(dep_version) > MAX_DEP_VERSION:
            report.error(path, "plugin-json",
                         f"{label}.version exceeds {MAX_DEP_VERSION} characters")


def _check_artifact(report: Report, source, art, manifest_path: str,
                    declared_sha) -> None:
    """Read, size-check, hash-check, parse, and decode-scan an artifact."""
    try:
        data = source.read_bytes(art, MAX_ARTIFACT_BYTES)
    except ToolError as exc:
        report.error(art.path, "artifact", str(exc))
        return
    if isinstance(declared_sha, str) and sha256_hex(data) != declared_sha:
        report.error(manifest_path, "sha-mismatch",
                     f"plugin.json sha256 does not match the content of "
                     f"{art.path}")
    try:
        parsed = load_json_bytes(data, what=f"artifact {art.path}",
                                 max_bytes=MAX_ARTIFACT_BYTES)
        decoded_payload_strings(parsed, what=f"artifact {art.path}")
    except ToolError as exc:
        report.error(art.path, "artifact", str(exc))


def validate(source) -> dict:
    report = Report()
    try:
        files = source.list_tree()
    except (UnsafePathError, SymlinkRejectedError,
            UnsupportedFileError, LimitExceededError) as exc:
        report.error(PYMC_BOT_PREFIX, "unsafe-tree", str(exc))
        return _finish(report, source, 0)
    except SourceError as exc:
        return {"ok": False, "internal_error": str(exc), "errors": [],
                "files": 0, "publishers": 0, "plugins": 0}

    if len(files) > MAX_TOTAL_FILES:
        report.error(PYMC_BOT_PREFIX, "limit",
                     f"pymc-bot/ contains more than {MAX_TOTAL_FILES} files")
        return _finish(report, source, len(files))

    if isinstance(source, GitTreeSource) and files:
        sizes = git_batch_sizes(source.repo, [f.blob_sha for f in files])
        for sf in files:
            sf.size = sizes.get(sf.blob_sha)

    total_bytes = sum(sf.size or 0 for sf in files)
    if total_bytes > MAX_TOTAL_BYTES:
        report.error(PYMC_BOT_PREFIX, "limit",
                     f"pymc-bot/ contents exceed {MAX_TOTAL_BYTES} bytes "
                     "in total")
        return _finish(report, source, len(files))

    # --- Classify every file under pymc-bot/ --------------------------------
    publisher_manifests = {}   # pub -> SourceFile
    plugin_manifests = {}      # (pub, plugin) -> (SourceFile, declared, sha)
    artifact_files = {}        # (pub, plugin) -> {filename: SourceFile}
    pub_dirs = set()

    for sf in files:
        parts = sf.path.split("/")
        top = parts[1]
        if top in INFRA_TOP_DIRS:
            continue  # trusted tooling paths; never schema-validated
        if len(parts) == 2:
            if top in INFRA_ROOT_FILES:
                continue
            report.error(sf.path, "undeclared-file",
                         "files directly under pymc-bot/ are not allowed "
                         f"(allowed: {sorted(INFRA_ROOT_FILES)})")
            continue
        pub = top
        pub_dirs.add(pub)
        if len(parts) == 3:
            if parts[2] == "publisher.json":
                publisher_manifests[pub] = sf
            else:
                report.error(
                    sf.path, "undeclared-file",
                    "a publisher directory may contain only publisher.json "
                    "at its root")
            continue
        if len(parts) == 4:
            plugin = parts[2]
            if parts[3] == "plugin.json":
                plugin_manifests[(pub, plugin)] = sf
            else:
                artifact_files.setdefault((pub, plugin), {})[parts[3]] = sf
            continue
        report.error(sf.path, "undeclared-file",
                     "nesting deeper than pymc-bot/<publisher>/<plugin>/"
                     "<file> is not allowed")

    # --- publisher.json manifests --------------------------------------------
    for pub in sorted(publisher_manifests):
        sf = publisher_manifests[pub]
        try:
            raw = source.read_bytes(sf, MAX_METADATA_BYTES)
            data = load_json_bytes(raw, what=sf.path,
                                   max_bytes=MAX_METADATA_BYTES)
        except ToolError as exc:
            report.error(sf.path, "publisher-json", str(exc))
            continue
        check_publisher_data(report, sf.path, data, pub)

    # --- plugin.json manifests, publisher refs, and their artifacts -----------
    for (pub, plugin) in sorted(plugin_manifests):
        sf = plugin_manifests[(pub, plugin)]
        data = None
        try:
            raw = source.read_bytes(sf, MAX_METADATA_BYTES)
            data = load_json_bytes(raw, what=sf.path,
                                   max_bytes=MAX_METADATA_BYTES)
        except ToolError as exc:
            report.error(sf.path, "plugin-json", str(exc))
        declared = declared_sha = None
        if data is not None:
            declared_sha, declared = check_plugin_data(
                report, sf.path, data, pub, plugin)

        if pub not in publisher_manifests:
            report.error(sf.path, "publisher-ref",
                         f"no publisher.json exists for publisher {pub!r}")

        extras = artifact_files.pop((pub, plugin), {})
        if declared is not None:
            art = extras.pop(declared, None)
            if art is None:
                report.error(sf.path, "missing-artifact",
                             f"declared artifact {declared!r} does not exist "
                             f"in pymc-bot/{pub}/{plugin}/")
            else:
                _check_artifact(report, source, art, sf.path, declared_sha)
        for extra_name in sorted(extras):
            report.error(extras[extra_name].path, "undeclared-artifact",
                         f"file {extra_name!r} in the plugin directory is "
                         "not declared in plugin.json")

    # --- Artifacts without a plugin.json --------------------------------------
    for (pub, plugin), extras in sorted(artifact_files.items()):
        for name in sorted(extras):
            report.error(extras[name].path, "undeclared-artifact",
                         f"plugin directory pymc-bot/{pub}/{plugin}/ has no "
                         "plugin.json, so this artifact is undeclared")

    # --- Publisher directories missing publisher.json -------------------------
    for pub in sorted(pub_dirs):
        if pub not in publisher_manifests:
            report.error(f"{PYMC_BOT_PREFIX}{pub}/", "missing-publisher-json",
                         f"publisher directory {pub!r} has no publisher.json")

    return _finish(report, source, len(files))


def _finish(report: Report, source, file_count: int) -> dict:
    checked = (f"git-tree@{source.commit}"
               if isinstance(source, GitTreeSource)
               else f"local-dir@{getattr(source, 'root', '?')}")
    out = {
        "ok": report.ok,
        "checked": checked,
        "files": file_count,
        "errors": report.errors,
    }
    if report.truncated:
        out["errors_truncated"] = True
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the pymc-bot/ plugin submission format.")
    add_source_arguments(parser)
    args = parser.parse_args(argv)
    try:
        source = build_source(args)
        report = validate(source)
    except ToolError as exc:
        emit_report({"ok": False, "internal_error": str(exc),
                     "errors": [], "files": 0})
        return 2
    emit_report(report)
    if report.get("internal_error"):
        return 2
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
