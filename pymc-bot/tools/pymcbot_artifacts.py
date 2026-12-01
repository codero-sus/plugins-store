#!/usr/bin/env python3
"""Parsing and bound-checking of JSON documents and .pymcbot artifacts.

``.pymcbot`` plugin artifacts are UTF-8 JSON objects of at most 64 KiB.
Everything the plugin ships as code or data lives in JSON string values;
the scanners decode every string value so that no source can hide from
the antivirus engines.  Malformed input, duplicate keys, oversized
documents, excessive nesting, and unpaired surrogates all fail closed —
nothing is ever silently skipped.
"""

from __future__ import annotations

import hashlib
import json

from pymcbot_sources import (
    LimitExceededError,
    MAX_DECODED_STRINGS,
    MAX_DECODED_STRING_BYTES,
    MAX_DECODED_TOTAL_BYTES,
    MAX_JSON_DEPTH,
    ToolError,
)

_UTF8_BOM = b"\xef\xbb\xbf"


class ArtifactFormatError(ToolError):
    """A JSON document / artifact does not conform to the format."""


class DuplicateJsonKeyError(ToolError):
    """A JSON object contained the same key twice."""


def _reject_duplicate_keys(pairs):
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise DuplicateJsonKeyError(f"duplicate JSON key: {key!r}")
        seen.add(key)
    return dict(pairs)


def check_json_depth(value, what: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively verify a JSON document does not nest too deeply."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise LimitExceededError(
                f"{what} nests deeper than {max_depth} levels")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)


def load_json_bytes(data: bytes, *, what: str, max_bytes: int,
                    require_object: bool = True):
    """Strictly parse JSON bytes: size, BOM, UTF-8, duplicate keys, depth."""
    if len(data) > max_bytes:
        raise LimitExceededError(f"{what} exceeds the {max_bytes} byte limit")
    if data.startswith(_UTF8_BOM):
        raise ArtifactFormatError(f"{what} must not start with a UTF-8 BOM")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArtifactFormatError(f"{what} is not valid UTF-8") from exc
    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except DuplicateJsonKeyError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ArtifactFormatError(f"{what} is not valid JSON") from exc
    if require_object and not isinstance(parsed, dict):
        raise ArtifactFormatError(
            f"{what} must be a JSON object at the top level")
    check_json_depth(parsed, what)
    return parsed


def decoded_payload_strings(parsed, *, what: str) -> list:
    """Return every string value in a JSON document, with hard bounds.

    Each string must be encodable as UTF-8 (unpaired surrogates are
    rejected) and the count / per-string / total sizes are bounded so
    staging for antivirus scanning can never blow up.
    """
    strings: list = []
    total = 0
    stack = [parsed]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            if len(strings) >= MAX_DECODED_STRINGS:
                raise LimitExceededError(
                    f"{what} contains more than {MAX_DECODED_STRINGS} "
                    "string values")
            try:
                encoded = node.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ArtifactFormatError(
                    f"{what} contains unpaired surrogate characters") from exc
            if len(encoded) > MAX_DECODED_STRING_BYTES:
                raise LimitExceededError(
                    f"a string value in {what} exceeds "
                    f"{MAX_DECODED_STRING_BYTES} bytes")
            total += len(encoded)
            if total > MAX_DECODED_TOTAL_BYTES:
                raise LimitExceededError(
                    f"decoded string values in {what} exceed "
                    f"{MAX_DECODED_TOTAL_BYTES} bytes in total")
            strings.append(node)
        # numbers / booleans / null are inert and need no scanning
    return strings


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
