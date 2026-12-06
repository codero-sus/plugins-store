"""End-to-end tests for the pymc-bot submission format validator."""

import hashlib
import json
import os
import unittest
from unittest import mock

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    TempRootTestCase,
    error_codes,
    error_messages,
    make_executable,
    make_git_repo,
    make_tree,
    run_main,
    valid_submission_files,
)
import validate as validate_module
from pymcbot_sources import GitTreeSource, LocalSource


class ValidatorCase(TempRootTestCase):
    """Base class: builds a valid submission, tests mutate it."""

    def build(self, files=None, extra=None):
        make_tree(self.root, files if files is not None
                  else valid_submission_files())
        if extra:
            make_tree(self.root, extra)

    def validate_local(self):
        return run_main(validate_module,
                        ["--mode", "local-dir", "--dir", str(self.root)])

    def validate_tree(self, ref):
        return run_main(validate_module,
                        ["--mode", "git-tree", "--repo", str(self.root),
                         "--ref", ref])

    def assert_single_error(self, report, code):
        self.assertFalse(report["ok"], json.dumps(report))
        self.assertIn(code, error_codes(report))


class ValidSubmissionsTest(ValidatorCase):
    def test_valid_submission_ok(self):
        self.build()
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["files"], 3)

    def test_valid_submission_without_dependencies(self):
        files = valid_submission_files(dependencies=[])
        self.build(files=files)
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])

    def test_multiple_publishers_and_plugins(self):
        files = valid_submission_files()
        bob = valid_submission_files(publisher="bob", plugin="checker",
                                     artifact_name="checker.py.pymcbot")
        files.update(bob)
        self.build(files=files)
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["files"], 6)

    def test_infra_paths_allowed(self):
        extra = {
            "pymc-bot/.gitkeep": "",
            "pymc-bot/README.md": "# pymc-bot\n",
            "pymc-bot/tools/validate.py": "# tool\n",
            "pymc-bot/tools/deep/nested.py": "# tool\n",
            "pymc-bot/tests/test_x.py": "# test\n",
        }
        self.build(extra=extra)
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])

    def test_artifact_name_with_dots_ok(self):
        files = valid_submission_files(artifact_name="greeter-bot.v2.py.pymcbot")
        self.build(files=files)
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)


class PublisherManifestTest(ValidatorCase):
    def test_id_mismatch_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["id"] = "bob"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "publisher-json")

    def test_invalid_id_characters_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["id"] = "Alice!"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertFalse(report["ok"])
        self.assertIn("publisher-json", error_codes(report))

    def test_missing_fields_rejected(self):
        for dropped in ("id", "display_name", "profile_url"):
            with self.subTest(dropped=dropped):
                files = valid_submission_files()
                pub = json.loads(files["pymc-bot/alice/publisher.json"])
                pub.pop(dropped)
                files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
                self.build(files=files)
                _, report, _ = self.validate_local()
                self.assertIn("publisher-json", error_codes(report))

    def test_unknown_field_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["email"] = "alice@example.com"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))

    def test_http_profile_url_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["profile_url"] = "http://example.com/~alice"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))

    def test_non_url_profile_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["profile_url"] = "definitely not a url"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))

    def test_url_with_credentials_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["profile_url"] = "https://user:pass@example.com/~alice"
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))

    def test_duplicate_json_keys_rejected(self):
        raw = ('{"id": "alice", "id": "alice", "display_name": "Alice", '
               '"profile_url": "https://example.com/a"}')
        files = valid_submission_files()
        files["pymc-bot/alice/publisher.json"] = raw
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertFalse(report["ok"])

    def test_oversized_metadata_rejected(self):
        files = valid_submission_files()
        pub = json.loads(files["pymc-bot/alice/publisher.json"])
        pub["display_name"] = "A" * 20000
        files["pymc-bot/alice/publisher.json"] = json.dumps(pub)
        self.build(files=files)
        _, report, _ = self.validate_local()
        messages = error_messages(report)
        self.assertTrue(any("byte limit" in m for m in messages),
                        json.dumps(report))

    def test_publisher_json_not_an_object_rejected(self):
        files = valid_submission_files()
        files["pymc-bot/alice/publisher.json"] = '["alice"]'
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))

    def test_publisher_json_non_utf8_rejected(self):
        files = valid_submission_files()
        files["pymc-bot/alice/publisher.json"] = b'{"id": "\xff"}'
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("publisher-json", error_codes(report))


class PluginManifestTest(ValidatorCase):
    def _patch_plugin(self, mutate):
        files = valid_submission_files()
        plug = json.loads(files["pymc-bot/alice/greeter/plugin.json"])
        mutate(plug)
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps(plug)
        return files

    def test_plugin_id_mismatch_rejected(self):
        files = self._patch_plugin(lambda p: p.update(id="checker"))
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "plugin-json")

    def test_publisher_ref_mismatch_rejected(self):
        files = self._patch_plugin(lambda p: p.update(publisher="bob"))
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "publisher-ref")

    def test_missing_publisher_json_rejected(self):
        files = valid_submission_files()
        files.pop("pymc-bot/alice/publisher.json")
        self.build(files=files)
        _, report, _ = self.validate_local()
        codes = error_codes(report)
        self.assertIn("publisher-ref", codes)
        self.assertIn("missing-publisher-json", codes)

    def test_invalid_version_rejected(self):
        for bad in ("1.2", "v1.2.3", "1.2.3.4", "one"):
            with self.subTest(version=bad):
                files = self._patch_plugin(
                    lambda p, bad=bad: p.update(version=bad))
                self.build(files=files)
                _, report, _ = self.validate_local()
                self.assertIn("plugin-json", error_codes(report))

    def test_prerelease_version_ok(self):
        files = self._patch_plugin(
            lambda p: p.update(version="2.0.0-rc.1+build.5"))
        self.build(files=files)
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)

    def test_missing_required_fields_rejected(self):
        for dropped in ("id", "name", "description", "version", "publisher",
                        "license", "artifact", "sha256"):
            with self.subTest(dropped=dropped):
                files = self._patch_plugin(lambda p, d=dropped: p.pop(d))
                self.build(files=files)
                _, report, _ = self.validate_local()
                self.assertIn("plugin-json", error_codes(report))

    def test_unknown_field_rejected(self):
        files = self._patch_plugin(lambda p: p.update(installer_url="https://x"))
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))

    def test_empty_name_rejected(self):
        files = self._patch_plugin(lambda p: p.update(name="   "))
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))


class DependencyTest(ValidatorCase):
    def _patch_deps(self, deps):
        files = valid_submission_files(dependencies=deps)
        self.build(files=files)
        _, report, _ = self.validate_local()
        return report

    def test_valid_dependencies_ok(self):
        deps = [
            {"type": "application", "id": "pymc-bot", "version": ">=1.0.0"},
            {"type": "plugin", "id": "greeter", "version": "1.x"},
        ]
        self.build(files=valid_submission_files(dependencies=deps))
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)

    def test_dependencies_optional(self):
        self.build(files=valid_submission_files(dependencies=[]))
        code, report, out = self.validate_local()
        self.assertEqual(code, 0, out)

    def test_bad_type_rejected(self):
        report = self._patch_deps(
            [{"type": "library", "id": "x", "version": "1"}])
        self.assertIn("plugin-json", error_codes(report))

    def test_bad_id_rejected(self):
        report = self._patch_deps(
            [{"type": "plugin", "id": "Bad Id!", "version": "1"}])
        self.assertIn("plugin-json", error_codes(report))

    def test_unknown_dep_key_rejected(self):
        report = self._patch_deps(
            [{"type": "plugin", "id": "x", "version": "1",
              "install_command": "pip install x"}])
        self.assertIn("plugin-json", error_codes(report))

    def test_missing_dep_version_rejected(self):
        report = self._patch_deps([{"type": "plugin", "id": "x"}])
        self.assertIn("plugin-json", error_codes(report))

    def test_dependencies_not_a_list_rejected(self):
        files = valid_submission_files()
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps({
            "id": "greeter", "name": "Greeter", "description": "Says hello.",
            "version": "1.0.0", "publisher": "alice", "license": "MIT",
            "artifact": "greeter.pymcbot", "sha256": "0" * 64,
            "dependencies": {"type": "plugin"},
        })
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))


class ArtifactChecksTest(ValidatorCase):
    def test_sha256_mismatch_rejected(self):
        files = valid_submission_files()
        plug = json.loads(files["pymc-bot/alice/greeter/plugin.json"])
        plug["sha256"] = hashlib.sha256(b"different").hexdigest()
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps(plug)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "sha-mismatch")

    def test_uppercase_sha_rejected(self):
        files = valid_submission_files()
        plug = json.loads(files["pymc-bot/alice/greeter/plugin.json"])
        plug["sha256"] = plug["sha256"].upper()
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps(plug)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))

    def test_missing_artifact_file_rejected(self):
        files = valid_submission_files()
        files.pop("pymc-bot/alice/greeter/greeter.pymcbot")
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "missing-artifact")

    def test_oversized_artifact_rejected(self):
        big = b'{"source": "' + b"A" * (65 * 1024) + b'"}'
        self.build(files=valid_submission_files(artifact_bytes=big))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_non_json_artifact_rejected(self):
        # A zip header submitted as .pymcbot: unsupported, never skipped.
        self.build(files=valid_submission_files(
            artifact_bytes=b"PK\x03\x04" + b"\x00" * 64))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_array_artifact_rejected(self):
        self.build(files=valid_submission_files(artifact_bytes=b"[1, 2]"))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_duplicate_keys_in_artifact_rejected(self):
        self.build(files=valid_submission_files(
            artifact_bytes=b'{"source": "a", "source": "b"}'))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_bom_artifact_rejected(self):
        self.build(files=valid_submission_files(
            artifact_bytes=b'\xef\xbb\xbf{"source": "a"}'))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_surrogate_in_artifact_rejected(self):
        raw = '{"source": "print(1)", "junk": "\\ud800"}'.encode()
        self.build(files=valid_submission_files(artifact_bytes=raw))
        _, report, _ = self.validate_local()
        self.assertIn("artifact", error_codes(report))

    def test_unsafe_declared_artifact_name_rejected(self):
        files = valid_submission_files()
        plug = json.loads(files["pymc-bot/alice/greeter/plugin.json"])
        plug["artifact"] = "../greeter.pymcbot"
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps(plug)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))

    def test_artifact_without_pymcbot_suffix_rejected(self):
        files = valid_submission_files()
        plug = json.loads(files["pymc-bot/alice/greeter/plugin.json"])
        plug["artifact"] = "greeter.zip"
        files["pymc-bot/alice/greeter/plugin.json"] = json.dumps(plug)
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assertIn("plugin-json", error_codes(report))


class UndeclaredFilesTest(ValidatorCase):
    def test_extra_file_in_plugin_dir_rejected(self):
        self.build(extra={"pymc-bot/alice/greeter/notes.txt": "hi"})
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-artifact")

    def test_extra_file_at_publisher_root_rejected(self):
        self.build(extra={"pymc-bot/alice/notes.txt": "hi"})
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-file")

    def test_extra_file_at_pymc_bot_root_rejected(self):
        self.build(extra={"pymc-bot/stray.txt": "hi"})
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-file")

    def test_deep_nesting_rejected(self):
        self.build(extra={"pymc-bot/alice/greeter/src/main.py": "x = 1"})
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-file")

    def test_second_artifact_undeclared(self):
        self.build(extra={"pymc-bot/alice/greeter/other.pymcbot":
                          '{"source": ""}'})
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-artifact")

    def test_artifact_dir_without_plugin_json_rejected(self):
        files = valid_submission_files()
        files.pop("pymc-bot/alice/greeter/plugin.json")
        self.build(files=files)
        _, report, _ = self.validate_local()
        self.assert_single_error(report, "undeclared-artifact")

    def test_reserved_publisher_name_ignored_as_infra(self):
        # pymc-bot/tools/ is trusted tooling space, never a publisher.
        make_tree(self.root, {"pymc-bot/tools/publisher.json": '{"junk": 1}'})
        _, report, _ = self.validate_local()
        self.assertTrue(report["ok"])


class LimitsTest(ValidatorCase):
    def test_total_file_limit(self):
        self.build(extra={
            "pymc-bot/README.md": "# docs",
            "pymc-bot/.gitkeep": "",
        })
        with mock.patch.object(validate_module, "MAX_TOTAL_FILES", 3):
            _, report, _ = self.validate_local()
        self.assert_single_error(report, "limit")


class GitTreeModeTest(ValidatorCase):
    def test_valid_submission_in_git_tree(self):
        head = make_git_repo(self.root, valid_submission_files())
        code, report, out = self.validate_tree(head)
        self.assertEqual(code, 0, out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["checked"], f"git-tree@{head}")

    def test_symlink_git_mode_rejected(self):
        files = valid_submission_files()
        head = make_git_repo(self.root, files)
        os.symlink("plugin.json",
                   self.root / "pymc-bot/alice/greeter/link.json")
        import subprocess
        subprocess.run(["git", "-C", str(self.root), "add", "-A"],
                       check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.root), "-c",
                        "user.email=t@e.invalid", "-c", "user.name=T",
                        "commit", "-m", "symlink"],
                       check=True, capture_output=True)
        head2 = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "HEAD"],
            check=True, capture_output=True).stdout.decode().strip()
        code, report, out = self.validate_tree(head2)
        self.assertEqual(code, 1, out)
        self.assertIn("unsafe-tree", error_codes(report))

    def test_missing_ref_is_internal_error(self):
        self.build()
        code, report, out = self.validate_tree("0" * 40)
        self.assertEqual(code, 2, out)
        self.assertIn("internal_error", report)


if __name__ == "__main__":
    unittest.main()
