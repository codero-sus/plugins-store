"""Tests for the VirusTotal checker (mocked API, fail-closed paths)."""

import hashlib
import json
import os
import unittest
from unittest import mock

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    TempRootTestCase,
    make_tree,
    run_main,
    valid_submission_files,
)
import virustotal_scan as vt

ARTIFACT = b'{"source": "print(\'hello world\')"}'
SHA_ARTIFACT = hashlib.sha256(ARTIFACT).hexdigest()
DECODED = b"print('hello world')"
SHA_DECODED = hashlib.sha256(DECODED).hexdigest()

CLEAN_STATS = {"malicious": 0, "suspicious": 0, "undetected": 70, "harmless": 2}
MALICIOUS_STATS = {"malicious": 3, "suspicious": 1, "undetected": 66}
ZERO_STATS = {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0}


def file_report_payload(stats):
    return json.dumps(
        {"data": {"attributes": {"last_analysis_stats": stats}}}).encode()


def analysis_payload(status, stats=None):
    attributes = {"status": status}
    if stats is not None:
        attributes["stats"] = stats
    return json.dumps({"data": {"attributes": attributes}}).encode()


class FakeVT:
    """Records calls and scripts responses from an ordered step list.

    Steps are one-shot: the first matching step is consumed, so the poll
    loop naturally progresses queued -> running -> completed.  An
    unexpected call raises immediately (tests must never busy-loop).
    """

    def __init__(self, steps):
        # steps: ordered [(matcher(call)->bool, status, payload)] or a
        # callable handler(call) -> (status, payload).
        self.handler = steps if callable(steps) else None
        self.steps = None if callable(steps) else list(steps)
        self.calls = []

    def __call__(self, url, api_key, *, method="GET", body=None,
                 content_type=None, timeout=60):
        call = {"url": url, "method": method, "body": body or b"",
                "key": api_key}
        self.calls.append(call)
        if self.handler is not None:
            return self.handler(call)
        for index, (matcher, status, payload) in enumerate(self.steps):
            if matcher(call):
                self.steps.pop(index)
                return status, payload
        raise AssertionError(
            f"unexpected VirusTotal call: {method} {url}")


def is_get(call, suffix):
    return call["method"] == "GET" and call["url"].endswith(suffix)


def is_post_files(call):
    return call["method"] == "POST" and call["url"].endswith("/files")


class VTCase(TempRootTestCase):
    def setUp(self):
        super().setUp()
        make_tree(self.root, valid_submission_files(artifact_bytes=ARTIFACT))

    def run_vt(self, fake, extra=(), key="key-ABC-123", dir=None):
        if key is None:
            os.environ.pop("VIRUSTOTAL_API_KEY", None)
        else:
            os.environ["VIRUSTOTAL_API_KEY"] = key
        self.addCleanup(os.environ.pop, "VIRUSTOTAL_API_KEY", None)
        argv = [
            "--mode", "local-dir", "--dir", str(dir or self.root),
            "--base-url", "https://vt.test/api/v3",
            "--min-request-interval", "0",
            "--poll-interval", "0",
            "--request-timeout", "5",
            *extra,
        ]
        with mock.patch.object(vt, "http_request", fake):
            return run_main(vt, argv)


class HashLookupTest(VTCase):
    def test_hash_hit_clean_ok_no_upload(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 200,
             file_report_payload(CLEAN_STATS)),
            (lambda c: is_get(c, f"/files/{SHA_DECODED}"), 200,
             file_report_payload(CLEAN_STATS)),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        outcomes = {r["outcome"] for r in report["results"]}
        self.assertEqual(outcomes, {"hash-lookup"})
        self.assertTrue(all(r["malicious"] == 0 for r in report["results"]))
        self.assertEqual(len(fake.calls), 2)
        self.assertTrue(all(c["method"] == "GET" for c in fake.calls))

    def test_hash_hit_malicious_fails_closed(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 200,
             file_report_payload(MALICIOUS_STATS)),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])
        self.assertTrue(any("flagged" in e for e in report["errors"]), out)
        self.assertEqual(len(fake.calls), 1)

    def test_zero_engine_report_treated_as_unknown_and_uploaded(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 200,
             file_report_payload(ZERO_STATS)),
            (is_post_files, 200,
             json.dumps({"data": {"id": "an-1"}}).encode()),
            (lambda c: is_get(c, "/analyses/an-1"), 200,
             analysis_payload("completed", CLEAN_STATS)),
            (lambda c: is_get(c, f"/files/{SHA_DECODED}"), 200,
             file_report_payload(CLEAN_STATS)),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 0, out)
        outcomes = {r["outcome"] for r in report["results"]}
        self.assertEqual(outcomes, {"hash-lookup", "uploaded"})


class UploadAndPollTest(VTCase):
    def steps_unknown_then_completed(self, statuses, final_stats=CLEAN_STATS):
        steps = [
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-9"}}).encode()),
        ]
        for status in statuses:
            steps.append((
                lambda c, s=status: is_get(c, "/analyses/an-9"), 200,
                analysis_payload(status,
                                 final_stats if status == "completed"
                                 else None)))
        steps.append((
            lambda c: is_get(c, f"/files/{SHA_DECODED}"), 200,
            file_report_payload(CLEAN_STATS)))
        return steps

    def test_unknown_uploads_and_polls_to_completion(self):
        fake = FakeVT(self.steps_unknown_then_completed(
            ["queued", "running", "completed"]))
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        uploads = [c for c in fake.calls if is_post_files(c)]
        self.assertEqual(len(uploads), 1)
        body = uploads[0]["body"]
        self.assertIn(b'filename="greeter.pymcbot"', body)
        self.assertIn(ARTIFACT, body)
        self.assertEqual(fake.calls[0]["key"], "key-ABC-123")

    def test_upload_body_contains_only_artifact_bytes(self):
        seen = {}

        def handler(call):
            if is_post_files(call):
                seen["body"] = call["body"]
                return 200, json.dumps({"data": {"id": "an-1"}}).encode()
            if call["url"].endswith("/analyses/an-1"):
                return 200, analysis_payload("completed", CLEAN_STATS)
            if call["url"].endswith(f"/files/{SHA_ARTIFACT}"):
                return 404, b"{}"
            if call["url"].endswith(f"/files/{SHA_DECODED}"):
                return 200, file_report_payload(CLEAN_STATS)
            raise AssertionError(call["url"])

        code, report, out = self.run_vt(FakeVT(handler))
        self.assertEqual(code, 0, out)
        body = seen["body"]
        head = body.split(b"\r\n\r\n", 1)[0]
        content = body.rsplit(b"\r\n--", 1)[0]
        self.assertIn(b'name="file"', head)
        self.assertEqual(content.split(b"\r\n\r\n", 1)[1], ARTIFACT)
        # The upload contains the artifact, never anything else.
        self.assertNotIn(b"VIRUSTOTAL", body)

    def test_decoded_source_checked_and_uploaded_if_unknown(self):
        steps = [
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-1"}}).encode()),
            (lambda c: is_get(c, "/analyses/an-1"), 200,
             analysis_payload("completed", CLEAN_STATS)),
            (lambda c: is_get(c, f"/files/{SHA_DECODED}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-2"}}).encode()),
            (lambda c: is_get(c, "/analyses/an-2"), 200,
             analysis_payload("completed", CLEAN_STATS)),
        ]
        fake = FakeVT(steps)
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 0, out)
        upload_names = []
        for call in fake.calls:
            if is_post_files(call):
                head = call["body"].split(b"\r\n\r\n", 1)[0]
                upload_names.append(
                    head.split(b'filename="', 1)[1].split(b'"', 1)[0])
        self.assertEqual(sorted(upload_names),
                         [b"greeter.pymcbot",
                          b"greeter.pymcbot.decoded.000.txt"])

    def test_decoded_source_detection_fails_closed(self):
        steps = [
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 200,
             file_report_payload(CLEAN_STATS)),
            (lambda c: is_get(c, f"/files/{SHA_DECODED}"), 200,
             file_report_payload(MALICIOUS_STATS)),
        ]
        fake = FakeVT(steps)
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("decoded string" in e
                            for e in report["errors"]), out)

    def test_analysis_timeout_fails_closed(self):
        steps = [
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-1"}}).encode()),
        ]
        fake = FakeVT(steps)
        code, report, out = self.run_vt(fake, extra=["--max-wait", "0"])
        self.assertEqual(code, 1, out)
        self.assertTrue(any("did not complete" in e
                            for e in report["errors"]), out)

    def test_uploaded_artifact_malicious_fails_closed(self):
        fake = FakeVT(self.steps_unknown_then_completed(
            ["completed"], final_stats=MALICIOUS_STATS))
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("flagged" in e for e in report["errors"]), out)

    def test_upload_response_without_id_fails_closed(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {}}).encode()),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("file upload" in e for e in report["errors"]), out)

    def test_analysis_without_stats_fails_closed(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-1"}}).encode()),
            (lambda c: is_get(c, "/analyses/an-1"), 200,
             analysis_payload("completed")),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_unexpected_analysis_status_fails_closed(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 200, json.dumps({"data": {"id": "an-1"}}).encode()),
            (lambda c: is_get(c, "/analyses/an-1"), 200,
             analysis_payload("teleported")),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("analysis status" in e
                            for e in report["errors"]), out)


class FailClosedTest(VTCase):
    def test_missing_key_fails_closed_without_calls(self):
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, key=None)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("missing VirusTotal API key" in e
                            for e in report["errors"]), out)
        self.assertEqual(fake.calls, [])

    def test_missing_key_ok_when_no_artifacts(self):
        empty = self.root / "no-artifacts"
        empty.mkdir()
        make_tree(empty, {"README.md": "not pymc-bot"})
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, key=None, dir=empty)
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.calls, [])

    def test_quota_429_fails_closed(self):
        fake = FakeVT([
            (lambda c: True, 429, b"{}"),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("quota" in e.lower()
                            for e in report["errors"]), out)

    def test_auth_401_fails_closed(self):
        fake = FakeVT([(lambda c: True, 401, b"{}")])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("credentials" in e
                            for e in report["errors"]), out)

    def test_server_500_fails_closed(self):
        fake = FakeVT([(lambda c: True, 500, b"boom")])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("HTTP 500" in e for e in report["errors"]), out)

    def test_upload_quota_429_fails_closed(self):
        fake = FakeVT([
            (lambda c: is_get(c, f"/files/{SHA_ARTIFACT}"), 404, b"{}"),
            (is_post_files, 429, b"{}"),
        ])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("quota" in e.lower()
                            for e in report["errors"]), out)

    def test_malformed_json_fails_closed(self):
        fake = FakeVT([(lambda c: True, 200, b"this is not json")])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertTrue(any("malformed JSON" in e
                            for e in report["errors"]), out)

    def test_missing_stats_fails_closed(self):
        fake = FakeVT([(lambda c: True, 200,
                        json.dumps({"data": {"attributes": {}}}).encode())])
        code, report, out = self.run_vt(fake)
        self.assertEqual(code, 1, out)
        self.assertFalse(report["ok"])

    def test_api_key_never_printed(self):
        fake = FakeVT([(lambda c: True, 500, b"boom")])
        code, report, out = self.run_vt(fake, key="super-secret-key-42")
        self.assertEqual(code, 1)
        self.assertNotIn("super-secret-key-42", out)
        self.assertEqual(fake.calls[0]["key"], "super-secret-key-42")

    def test_outside_pymc_bot_passes_through(self):
        changed = self.root / "changed.json"
        changed.write_text(json.dumps(["README.md", "src/app.py"]))
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, extra=["--changed", str(changed)])
        self.assertEqual(code, 0, out)
        self.assertEqual(fake.calls, [])
        self.assertEqual(report["outside_pymc_bot"], 2)

    def test_artifact_count_bound_fails_closed(self):
        tree = self.root / "two-artifacts"
        make_tree(tree, valid_submission_files(artifact_bytes=ARTIFACT))
        make_tree(tree, valid_submission_files(
            publisher="bob", plugin="checker",
            artifact_name="checker.pymcbot",
            artifact_bytes=b'{"source": "x"}'))
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, extra=["--max-files", "1"],
                                        dir=tree)
        self.assertEqual(code, 1, out)
        self.assertEqual(fake.calls, [])

    def test_oversized_artifact_fails_closed(self):
        big = b'{"source": "' + b"A" * (65 * 1024) + b'"}'
        tree = self.root / "oversize"
        make_tree(tree, valid_submission_files(artifact_bytes=big))
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, dir=tree)
        self.assertEqual(code, 1, out)
        self.assertEqual(fake.calls, [])

    def test_unparseable_artifact_fails_closed(self):
        tree = self.root / "unparseable"
        make_tree(tree, valid_submission_files(
            artifact_bytes=b"PK\x03\x04 not json"))
        fake = FakeVT([])
        code, report, out = self.run_vt(fake, dir=tree)
        self.assertEqual(code, 1, out)
        self.assertEqual(fake.calls, [])


if __name__ == "__main__":
    unittest.main()
