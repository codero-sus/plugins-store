"""Tests for the capability catalog, its deterministic pattern-space
generator (> 300,000 patterns), and the form-class matcher that detects
the whole generated space.

All fixtures are inert: patterns are textual signatures only, nothing
executes, and failure messages quote no pattern text (rule id + short
digest only) to keep every log excerpt-free.
"""

import hashlib
import unittest

import pymcbot_testutils  # noqa: F401  (first import: sys.path bootstrap)

import behavior_match
import behavior_rules


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


class CatalogShapeTest(unittest.TestCase):
    def test_all_capabilities_have_valid_severities(self):
        for rule, severity in behavior_rules.iter_capabilities():
            self.assertIn(severity, behavior_rules.SEVERITIES, rule)

    def test_all_three_levels_are_populated(self):
        stats = behavior_rules.capability_stats()
        by_severity = stats["capabilities_by_severity"]
        self.assertGreater(by_severity["HIGH"], 0)
        self.assertGreater(by_severity["MEDIUM"], 0)
        self.assertGreater(by_severity["LOW"], 0)
        self.assertEqual(
            sum(by_severity.values()), stats["capabilities"])

    def test_override_severities_apply(self):
        caps = dict(behavior_rules.iter_capabilities())
        self.assertEqual(caps["api.os.environ"], behavior_rules.MEDIUM)
        self.assertEqual(caps["api.winreg.SetValueEx"],
                         behavior_rules.HIGH)
        self.assertEqual(caps["api.asyncio.create_subprocess_shell"],
                         behavior_rules.HIGH)

    def test_rule_ids_use_known_namespaces(self):
        prefixes = ("api.", "tool.", "exe.", "cred.", "recon.", "path.",
                    "net.", "persist.")
        for rule, _severity in behavior_rules.iter_capabilities():
            self.assertTrue(rule.startswith(prefixes), rule)

    def test_capability_stats_agree_with_pattern_stats(self):
        full = behavior_rules.pattern_stats()
        cheap = behavior_rules.capability_stats()
        self.assertEqual(
            {k: v for k, v in full.items() if k != "patterns"}, cheap)
        self.assertIn("patterns", full)


class PatternSpaceTest(unittest.TestCase):
    def test_pattern_space_exceeds_300k(self):
        self.assertGreaterEqual(
            behavior_rules.pattern_stats()["patterns"], 300_000)

    def test_expansion_is_deterministic(self):
        first = behavior_rules.expand_patterns_cached()
        second = behavior_rules.expand_patterns()
        self.assertEqual(first, second)

    def test_every_pattern_maps_to_a_known_capability(self):
        caps = dict(behavior_rules.iter_capabilities())
        for _pattern, rule, severity in \
                behavior_rules.expand_patterns_cached():
            self.assertIn(rule, caps)
            self.assertEqual(caps[rule], severity)

    def test_patterns_are_nonempty_unique_strings(self):
        patterns = behavior_rules.expand_patterns_cached()
        texts = {p for p, _r, _s in patterns}
        self.assertEqual(len(texts), len(patterns))
        self.assertTrue(all(texts))
        triples = {t for t in patterns}
        self.assertEqual(len(triples), len(patterns))

    def test_encoded_forms_round_trip(self):
        sample = "os.system"
        self.assertEqual(
            behavior_rules.rot13(behavior_rules.rot13(sample)), sample)
        self.assertEqual(
            behavior_rules.hex_encode(sample), sample.encode().hex())
        for encode in ("b64_encode", "urlb64_encode"):
            encoded = getattr(behavior_rules, encode)(sample)
            import base64
            decoder = (base64.b64decode if encode == "b64_encode"
                       else base64.urlsafe_b64decode)
            self.assertEqual(decoder(encoded).decode("utf-8"), sample)


class MatcherUnitTest(unittest.TestCase):
    """Form-class detection spot checks (one per generated form class)."""

    def setUp(self):
        self.matcher = behavior_match.CATALOG

    def assert_detected(self, text, rule, severity):
        hits = self.matcher.scan_text(text)
        self.assertIn((rule, severity), hits,
                      f"rule={rule} text_sha={digest(text)}")

    def assert_clean(self, text):
        self.assertEqual(self.matcher.scan_text(text), [], digest(text))

    def test_api_chain_detected(self):
        self.assert_detected("os.system", "api.os.system", "HIGH")

    def test_api_chain_call_and_spaced_forms(self):
        self.assert_detected("os.system(", "api.os.system", "HIGH")
        self.assert_detected("os.system (", "api.os.system", "HIGH")
        self.assert_detected('"os.system"', "api.os.system", "HIGH")

    def test_api_chain_case_variants(self):
        self.assert_detected("OS.SYSTEM", "api.os.system", "HIGH")

    def test_from_import_form(self):
        self.assert_detected(
            "from os import system", "api.os.system", "HIGH")
        self.assert_detected(
            "from urllib.request import urlopen",
            "api.urllib.request.urlopen", "HIGH")

    def test_getattr_indirection_form(self):
        self.assert_detected(
            "getattr(os,'system')", "api.os.system", "HIGH")
        self.assert_detected(
            'getattr(os,"system")', "api.os.system", "HIGH")

    def test_dynamic_import_forms(self):
        self.assert_detected(
            "__import__('os').system", "api.os.system", "HIGH")
        self.assert_detected(
            'importlib.import_module("os").system',
            "api.os.system", "HIGH")

    def test_encoded_chain_forms(self):
        self.assert_detected("bf.flfgrz", "api.os.system", "HIGH")
        self.assert_detected("b3Muc3lzdGVt", "api.os.system", "HIGH")
        self.assert_detected("6f732e73797374656d", "api.os.system", "HIGH")

    def test_tool_token_and_prefix_form(self):
        self.assert_detected("mimikatz", "tool.mimikatz", "HIGH")
        self.assert_detected(
            "C:\\Windows\\System32\\mimikatz", "tool.mimikatz", "HIGH")

    def test_artifact_exe_prefix_form(self):
        self.assert_detected(
            "C:\\Windows\\System32\\cmd.exe", "exe.cmd.exe", "MEDIUM")

    def test_net_phrase_form(self):
        self.assert_detected(
            "https://webhook.site/abc", "net.webhook-site", "MEDIUM")

    def test_persist_phrase_form(self):
        self.assert_detected(
            "software\\microsoft\\CurrentVersion\\Run",
            "persist.run-key", "HIGH")

    def test_quoted_encoded_short_blob(self):
        self.assert_detected("'bmM='", "tool.nc", "HIGH")

    def test_word_boundaries_reject_infix_matches(self):
        self.assert_clean("since forever")
        self.assert_clean("chaos.system")
        self.assert_clean("my_id_rsa_backup.txt")

    def test_benign_text_is_clean(self):
        self.assert_clean("the quick brown fox")
        self.assert_clean("hello world greeter plugin manifest")
        self.assert_clean("print('hello ' + name)")

    def test_hits_contain_only_rule_and_severity(self):
        hits = self.matcher.scan_text("os.system('ls')")
        for rule, severity in hits:
            self.assertIsInstance(rule, str)
            self.assertIn(severity, behavior_rules.SEVERITIES)


class FullCoverageTest(unittest.TestCase):
    """The scanner must detect *every* pattern the generator emits.

    Plaintext forms must be covered by the plaintext form-class
    matcher; encoded forms must be covered by decode-then-rescan.  A
    deterministic sample additionally exercises the full end-to-end
    ``scan_text`` path.  Failure messages carry only the rule id and a
    short digest of the offending pattern — never the pattern text.
    """

    def test_full_pattern_space_is_detectable(self):
        matcher = behavior_match.CATALOG
        checked = 0
        for pattern, rule, severity in \
                behavior_rules.expand_patterns_cached():
            checked += 1
            if matcher.scan_plain(pattern).get(rule) == severity:
                continue
            decoded = any(
                matcher.scan_plain(variant).get(rule) == severity
                for variant in matcher.decoded_variants(pattern))
            if decoded:
                continue
            self.fail(
                f"generated pattern undetected: rule={rule} "
                f"severity={severity} sha={digest(pattern)}")
        self.assertEqual(
            checked, behavior_rules.pattern_stats()["patterns"])

    def test_end_to_end_scan_text_on_deterministic_sample(self):
        matcher = behavior_match.CATALOG
        for index, (pattern, rule, severity) in enumerate(
                behavior_rules.expand_patterns_cached()):
            if index % 997:
                continue
            self.assertIn(
                (rule, severity), matcher.scan_text(pattern),
                f"rule={rule} sha={digest(pattern)}")


if __name__ == "__main__":
    unittest.main()
