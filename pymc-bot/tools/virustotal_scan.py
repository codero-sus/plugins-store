#!/usr/bin/env python3
"""VirusTotal v3 checks for pymc-bot plugin artifacts and decoded source.

Scope / privacy guarantees (enforced by construction, documented in
pymc-bot/README.md):

- ONLY the public pull request's ``.pymcbot`` plugin artifacts and the
  decoded string payloads inside them are ever looked up or uploaded.
  Metadata JSON, tooling, documentation, logs, private files, process
  information, and whole repositories are never submitted.
- Each file is queried by SHA-256 first.  If VirusTotal has never seen it
  (or its analysis has zero engine verdicts), the file is uploaded and the
  analysis is polled until completion.
- The run fails closed on: detections, missing API key, authentication
  errors, quota/rate limits, unexpected responses, malformed payloads,
  network errors, timeouts, and analyses that do not complete in time.
- The API key is read from an environment variable only and is never
  printed, logged, or included in error messages.

Exit codes: 0 = clean (or nothing to check), 1 = detection / fail-closed
condition, 2 = internal/usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid

from pymcbot_artifacts import (
    decoded_payload_strings,
    load_json_bytes,
)
from pymcbot_sources import (
    LimitExceededError,
    MAX_ARTIFACT_BYTES,
    ToolError,
    add_source_arguments,
    build_source,
    emit_report,
    select_changed_files,
)

DEFAULT_BASE_URL = "https://www.virustotal.com/api/v3"
DEFAULT_API_KEY_ENV = "VIRUSTOTAL_API_KEY"
DEFAULT_REQUEST_TIMEOUT = 60
DEFAULT_POLL_INTERVAL = 30
DEFAULT_MAX_WAIT = 900
DEFAULT_MIN_REQUEST_INTERVAL = 16  # public API allows 4 requests/minute
DEFAULT_MAX_FILES = 100
DEFAULT_MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class VirusTotalError(ToolError):
    """A fail-closed VirusTotal condition.  Messages never contain the key."""


def http_request(url: str, api_key: str, *, method: str = "GET", body=None,
                 content_type: str = None,
                 timeout: int = DEFAULT_REQUEST_TIMEOUT):
    """Perform one API request.  Returns (status, payload_bytes).

    HTTP error responses are returned to the caller as (status, body);
    network failures raise VirusTotalError.  The API key is only ever
    placed in the request header and is never exposed in errors.
    """
    headers = {"Accept": "application/json", "x-apikey": api_key}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read(MAX_RESPONSE_BYTES)
        except OSError:
            payload = b""
        return exc.code, payload
    except (urllib.error.URLError, socket.timeout, TimeoutError,
            ConnectionError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise VirusTotalError(
            f"network error contacting VirusTotal: {reason}") from exc


def parse_json_response(payload: bytes, context: str) -> dict:
    try:
        doc = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError,
            RecursionError, ValueError) as exc:
        raise VirusTotalError(
            f"malformed JSON in VirusTotal response ({context}); "
            "failing closed") from exc
    if not isinstance(doc, dict):
        raise VirusTotalError(
            f"unexpected VirusTotal response shape ({context}); "
            "failing closed")
    return doc


def _dig(doc, *keys, context: str):
    node = doc
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            raise VirusTotalError(
                f"unexpected VirusTotal response shape ({context}: "
                f"missing {key!r}); failing closed")
        node = node[key]
    return node


def _validate_stats(stats, context: str):
    """Validate analysis stats; returns (malicious, suspicious, engines)."""
    if not isinstance(stats, dict):
        raise VirusTotalError(
            f"unexpected VirusTotal response shape ({context}); "
            "failing closed")
    values = []
    for key in ("malicious", "suspicious"):
        value = stats.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise VirusTotalError(
                f"unexpected VirusTotal response shape ({context}: "
                f"{key}); failing closed")
        values.append(value)
    engines = sum(v for v in stats.values()
                  if isinstance(v, int) and not isinstance(v, bool))
    return values[0], values[1], engines


def _handle_error_status(status: int, payload: bytes, context: str) -> None:
    if status in (401, 403):
        raise VirusTotalError(
            f"VirusTotal rejected the API credentials (HTTP {status}); "
            "failing closed")
    if status == 429:
        raise VirusTotalError(
            "VirusTotal rate limit or quota exhausted (HTTP 429); "
            "failing closed")
    snippet = ""
    try:
        doc = json.loads(payload.decode("utf-8"))
        message = doc.get("error", {}).get("message")
        if isinstance(message, str):
            snippet = f": {message[:200]}"
    except (ValueError, AttributeError, UnicodeDecodeError):
        pass
    raise VirusTotalError(
        f"VirusTotal request failed (HTTP {status}) during {context}"
        f"{snippet}; failing closed")


def lookup_file(base_url: str, api_key: str, sha: str, timeout: int) -> dict:
    """Query a file by SHA-256.  Returns a state dict (never raises for 404)."""
    status, payload = http_request(
        f"{base_url}/files/{sha}", api_key, method="GET", timeout=timeout)
    if status == 200:
        doc = parse_json_response(payload, "file report")
        stats = _dig(doc, "data", "attributes", "last_analysis_stats",
                     context="file report")
        malicious, suspicious, engines = _validate_stats(stats, "file report")
        # An all-zero report means no engine has produced a verdict yet,
        # which is as good as unknown: fall through to upload + poll.
        state = "found" if engines > 0 else "unknown"
        return {"state": state, "malicious": malicious,
                "suspicious": suspicious}
    if status == 404:
        return {"state": "unknown", "malicious": None, "suspicious": None}
    _handle_error_status(status, payload, "file report")


def build_multipart(field: str, filename: str, content: bytes):
    """Build a multipart/form-data body for the /files upload endpoint."""
    safe_name = filename.replace("\\", "_").replace('"', "_")
    safe_name = "".join(c if (c.isprintable() and c not in "\r\n")
                        else "_" for c in safe_name)
    boundary = uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; '
        f'filename="{safe_name}"\r\n'
        "Content-Type: application/octet-stream\r\n"
        "\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")
    return boundary, head + content + tail


def upload_file(base_url: str, api_key: str, filename: str, data: bytes,
                timeout: int) -> str:
    """Upload a file for analysis; returns the analysis id."""
    boundary, body = build_multipart("file", filename, data)
    status, payload = http_request(
        f"{base_url}/files", api_key, method="POST", body=body,
        content_type=f"multipart/form-data; boundary={boundary}",
        timeout=timeout)
    if status != 200:
        _handle_error_status(status, payload, "file upload")
    doc = parse_json_response(payload, "file upload")
    analysis_id = _dig(doc, "data", "id", context="file upload")
    if not isinstance(analysis_id, str) or not analysis_id:
        raise VirusTotalError(
            "unexpected VirusTotal response shape (file upload: missing "
            "analysis id); failing closed")
    return analysis_id


def fetch_analysis(base_url: str, api_key: str, analysis_id: str,
                   timeout: int):
    """Poll one analysis.  Returns (status_string, validated_stats_or_None)."""
    status, payload = http_request(
        f"{base_url}/analyses/{analysis_id}", api_key, method="GET",
        timeout=timeout)
    if status != 200:
        _handle_error_status(status, payload, "analysis status")
    doc = parse_json_response(payload, "analysis status")
    attributes = _dig(doc, "data", "attributes", context="analysis status")
    analysis_status = attributes.get("status")
    if not isinstance(analysis_status, str):
        raise VirusTotalError(
            "unexpected VirusTotal response shape (analysis status); "
            "failing closed")
    if analysis_status == "completed":
        stats = _dig(attributes, "stats", context="analysis status")
        return "completed", _validate_stats(stats, "analysis status")
    if analysis_status in ("queued", "running"):
        return analysis_status, None
    raise VirusTotalError(
        f"unexpected VirusTotal analysis status {analysis_status!r}; "
        "failing closed")


class RatePacer:
    """Keeps a minimum interval between VirusTotal API calls."""

    def __init__(self, min_interval: float) -> None:
        self.min_interval = min_interval
        self._last: float | None = None

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        if self._last is not None:
            remaining = self.min_interval - (now - self._last)
            if remaining > 0:
                time.sleep(remaining)
        self._last = time.monotonic()


def check_payload(base_url, api_key, request_timeout, pacer, poll_interval,
                  max_wait, display_path: str, filename: str,
                  data: bytes) -> dict:
    """Hash-lookup one payload; upload and poll to completion if unknown."""
    sha = hashlib.sha256(data).hexdigest()
    pacer.wait()
    lookup = lookup_file(base_url, api_key, sha, request_timeout)
    if lookup["state"] == "found":
        malicious, suspicious = lookup["malicious"], lookup["suspicious"]
        return {"path": display_path, "sha256": sha,
                "outcome": "hash-lookup", "malicious": malicious,
                "suspicious": suspicious,
                "detected": (malicious + suspicious) > 0}

    # Unknown to VirusTotal: submit this public PR plugin content only.
    pacer.wait()
    analysis_id = upload_file(base_url, api_key, filename, data,
                              request_timeout)
    deadline = time.monotonic() + max_wait
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise VirusTotalError(
                f"VirusTotal analysis for {display_path} did not complete "
                f"within {max_wait} seconds; failing closed")
        delay = min(poll_interval, remaining)
        if delay > 0:
            time.sleep(delay)
        pacer.wait()
        analysis_status, stats = fetch_analysis(
            base_url, api_key, analysis_id, request_timeout)
        if analysis_status == "completed":
            malicious, suspicious, _engines = stats
            return {"path": display_path, "sha256": sha,
                    "outcome": "uploaded", "malicious": malicious,
                    "suspicious": suspicious,
                    "detected": (malicious + suspicious) > 0}


def scan_virustotal(source, selected, *, base_url, api_key,
                    request_timeout, pacer, poll_interval, max_wait,
                    max_files, max_total_bytes) -> dict:
    notices: list = []
    artifacts = [sf for sf in selected if sf.path.endswith(".pymcbot")]
    skipped = len(selected) - len(artifacts)
    if skipped:
        notices.append(f"{skipped} changed file(s) are not .pymcbot plugin "
                       "artifacts; VirusTotal checks do not apply to them")
    if not artifacts:
        notices.append("no .pymcbot plugin artifacts to check")
        return {"ok": True, "results": [], "errors": [], "notices": notices}

    if len(artifacts) > max_files:
        raise LimitExceededError(
            f"{len(artifacts)} artifacts exceed the {max_files} file bound "
            "for one VirusTotal run; failing closed")

    results: list = []
    total = 0
    for sf in artifacts:
        data = source.read_bytes(sf, MAX_ARTIFACT_BYTES)
        total += len(data)
        if total > max_total_bytes:
            raise LimitExceededError(
                f"artifact content exceeds the {max_total_bytes} byte "
                "bound for one VirusTotal run; failing closed")
        parsed = load_json_bytes(data, what=f"artifact {sf.path}",
                                 max_bytes=MAX_ARTIFACT_BYTES)
        strings = decoded_payload_strings(parsed, what=f"artifact {sf.path}")
        name = sf.path.rsplit("/", 1)[-1]

        result = check_payload(base_url, api_key, request_timeout, pacer,
                               poll_interval, max_wait, sf.path, name, data)
        results.append(result)
        if result["detected"]:
            raise VirusTotalError(
                f"VirusTotal flagged {sf.path} "
                f"(malicious={result['malicious']}, "
                f"suspicious={result['suspicious']}); failing closed")

        for j, value in enumerate(strings):
            display = f"{sf.path} (decoded string #{j})"
            result = check_payload(base_url, api_key, request_timeout,
                                   pacer, poll_interval, max_wait, display,
                                   f"{name}.decoded.{j:03d}.txt",
                                   value.encode("utf-8"))
            results.append(result)
            if result["detected"]:
                raise VirusTotalError(
                    f"VirusTotal flagged decoded source {display} "
                    f"(malicious={result['malicious']}, "
                    f"suspicious={result['suspicious']}); failing closed")
    return {"ok": True, "results": results, "errors": [],
            "notices": notices}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="VirusTotal-check pymc-bot plugin artifacts and the "
                    "decoded source inside them (hash lookup first, upload "
                    "if unknown, fail closed).")
    add_source_arguments(parser, include_changed=True)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--api-key-env", default=DEFAULT_API_KEY_ENV,
                        help="environment variable holding the API key")
    parser.add_argument("--request-timeout", type=int,
                        default=DEFAULT_REQUEST_TIMEOUT)
    parser.add_argument("--poll-interval", type=int,
                        default=DEFAULT_POLL_INTERVAL)
    parser.add_argument("--max-wait", type=int, default=DEFAULT_MAX_WAIT)
    parser.add_argument("--min-request-interval", type=int,
                        default=DEFAULT_MIN_REQUEST_INTERVAL)
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-total-bytes", type=int,
                        default=DEFAULT_MAX_TOTAL_BYTES)
    args = parser.parse_args(argv)

    try:
        source = build_source(args)
        if args.changed:
            selected, notices = select_changed_files(source, args.changed)
        else:
            selected, notices = source.list_tree(), []
        artifacts = [sf for sf in selected if sf.path.endswith(".pymcbot")]

        if not artifacts:
            report = {"ok": True, "results": [], "errors": [],
                      "notices": notices + [
                          "no .pymcbot plugin artifacts to check"]}
            report["outside_pymc_bot"] = sum(
                1 for n in notices if "outside pymc-bot/" in n)
            emit_report(report)
            return 0

        api_key = os.environ.get(args.api_key_env, "").strip()
        if not api_key:
            # Fail closed: never scan with a missing key, never print it.
            emit_report({
                "ok": False,
                "results": [],
                "errors": [f"missing VirusTotal API key: set the "
                           f"{args.api_key_env} environment variable from "
                           "the VIRUSTOTAL_API_KEY repository secret; "
                           "failing closed"],
                "notices": notices,
            })
            return 1

        pacer = RatePacer(args.min_request_interval)
        report = scan_virustotal(
            source, selected, base_url=args.base_url.rstrip("/"),
            api_key=api_key, request_timeout=args.request_timeout,
            pacer=pacer, poll_interval=args.poll_interval,
            max_wait=args.max_wait, max_files=args.max_files,
            max_total_bytes=args.max_total_bytes)
        report["notices"] = (report.get("notices") or []) + notices
        report["outside_pymc_bot"] = sum(
            1 for n in notices if "outside pymc-bot/" in n)
    except ToolError as exc:
        emit_report({"ok": False, "results": [], "errors": [str(exc)]})
        return 1
    emit_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
