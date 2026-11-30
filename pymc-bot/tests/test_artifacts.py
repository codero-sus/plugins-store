"""Tests for strict JSON/artifact parsing and decoded-string extraction."""

import json
import unittest
from unittest import mock

from pymcbot_testutils import TOOLS_DIR  # noqa: F401  (fixes sys.path)
import pymcbot_artifacts
from pymcbot_artifacts import (
    ArtifactFormatError,
    DuplicateJsonKeyError,
    LimitExceededError,
    check_json_depth,
    decoded_payload_strings,
    load_json_bytes,
    sha256_hex,
)


class LoadJsonBytesTest(unittest.TestCase):
    def test_accepts_object(self):
        parsed = load_json_bytes(b'{"a": 1, "b": [true, null, "x"]}',
                                 what="test", max_bytes=1024)
        self.assertEqual(parsed, {"a": 1, "b": [True, None, "x"]})

    def test_non_object_rejected(self):
        for bad in (b"[1, 2]", b'"text"', b"42", b"null"):
            with self.assertRaises(ArtifactFormatError, msg=bad):
                load_json_bytes(bad, what="test", max_bytes=1024)

    def test_bom_rejected(self):
        with self.assertRaises(ArtifactFormatError):
            load_json_bytes(b'\xef\xbb\xbf{"a": 1}', what="test",
                            max_bytes=1024)

    def test_invalid_utf8_rejected(self):
        with self.assertRaises(ArtifactFormatError):
            load_json_bytes(b'{"a": "\xff\xfe"}', what="test",
                            max_bytes=1024)

    def test_broken_json_rejected(self):
        with self.assertRaises(ArtifactFormatError):
            load_json_bytes(b'{"a": 1,,}', what="test", max_bytes=1024)

    def test_duplicate_key_top_level_rejected(self):
        with self.assertRaises(DuplicateJsonKeyError):
            load_json_bytes(b'{"a": 1, "a": 2}', what="test", max_bytes=1024)

    def test_duplicate_key_nested_rejected(self):
        with self.assertRaises(DuplicateJsonKeyError):
            load_json_bytes(b'{"outer": {"k": 1, "k": 2}}', what="test",
                            max_bytes=1024)

    def test_oversize_rejected(self):
        payload = b'{"pad": "' + b"x" * 64 + b'"}'
        with self.assertRaises(LimitExceededError):
            load_json_bytes(payload, what="test", max_bytes=16)

    def test_deep_nesting_rejected(self):
        deep = "{}" 
        for _ in range(40):
            deep = '{"a": %s}' % deep
        with self.assertRaises(LimitExceededError):
            load_json_bytes(deep.encode(), what="test", max_bytes=65536)

    def test_depth_within_limit_ok(self):
        doc = {}
        node = doc
        for _ in range(30):
            node["n"] = {}
            node = node["n"]
        load_json_bytes(json.dumps(doc).encode(), what="test", max_bytes=65536)


class CheckJsonDepthTest(unittest.TestCase):
    def test_deep_list_rejected(self):
        doc = ["x"] * 1
        for _ in range(40):
            doc = [doc]
        with self.assertRaises(LimitExceededError):
            check_json_depth(doc, "test")


class DecodedPayloadStringsTest(unittest.TestCase):
    def test_extracts_nested_strings(self):
        parsed = {"a": "one", "b": {"c": ["two", 3, True, None,
                                          {"d": "three"}]}}
        self.assertEqual(sorted(decoded_payload_strings(parsed, what="t")),
                         ["one", "three", "two"])

    def test_non_string_scalars_ignored(self):
        self.assertEqual(decoded_payload_strings(
            {"i": 1, "f": 1.5, "t": True, "n": None}, what="t"), [])

    def test_lone_surrogate_rejected(self):
        parsed = json.loads('{"bad": "\\ud800"}')
        with self.assertRaises(ArtifactFormatError):
            decoded_payload_strings(parsed, what="t")

    def test_count_bound(self):
        parsed = {f"k{i}": "v" for i in range(10)}
        with mock.patch.object(pymcbot_artifacts, "MAX_DECODED_STRINGS", 5):
            with self.assertRaises(LimitExceededError):
                decoded_payload_strings(parsed, what="t")

    def test_per_string_bound(self):
        parsed = {"big": "x" * 100}
        with mock.patch.object(pymcbot_artifacts,
                               "MAX_DECODED_STRING_BYTES", 10):
            with self.assertRaises(LimitExceededError):
                decoded_payload_strings(parsed, what="t")

    def test_total_bound(self):
        parsed = {str(i): "y" * 50 for i in range(10)}
        with mock.patch.object(pymcbot_artifacts,
                               "MAX_DECODED_TOTAL_BYTES", 100):
            with self.assertRaises(LimitExceededError):
                decoded_payload_strings(parsed, what="t")


class Sha256HexTest(unittest.TestCase):
    def test_known_digest(self):
        self.assertEqual(sha256_hex(b"abc"),
                         "ba7816bf8f01cfea414140de5dae2223"
                         "b00361a396177a9cb410ff61f20015ad")


if __name__ == "__main__":
    unittest.main()
