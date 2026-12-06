"""Tests for the inert source-reading layer (paths, symlinks, git trees)."""

import os
import stat
import unittest

from pymcbot_testutils import (  # noqa: F401  (fixes sys.path)
    REPO_ROOT,
    TOOLS_DIR,
    TempRootTestCase,
    _git,
    make_git_repo,
    valid_submission_files,
)
from pymcbot_sources import (
    GitTreeSource,
    LimitExceededError,
    LocalSource,
    SourceError,
    SymlinkRejectedError,
    ToolError,
    UnsupportedFileError,
    UnsafePathError,
    is_inside_pymc_bot,
    load_changed_paths,
    normalize_relative_path,
    select_changed_files,
)


class NormalizeRelativePathTest(unittest.TestCase):
    def test_accepts_normal_paths(self):
        for path in ("pymc-bot/a.json", "pymc-bot/alice/greeter/plugin.json",
                     "pymc-bot/alice/greeter/greeter.pymcbot"):
            self.assertEqual(normalize_relative_path(path), path)

    def test_rejects_unsafe_paths(self):
        for bad in ("", "/pymc-bot/x", "pymc-bot/", "pymc-bot//x",
                    "pymc-bot/./x", "pymc-bot/../x", "..", ".", "pymc-bot\\x",
                    "pymc-bot/x\x00", "C:/pymc-bot/x",
                    "pymc-bot/x\ny", "pymc-bot/x\x1fy"):
            with self.assertRaises(UnsafePathError, msg=repr(bad)):
                normalize_relative_path(bad)

    def test_non_string_rejected(self):
        with self.assertRaises(UnsafePathError):
            normalize_relative_path(None)  # type: ignore[arg-type]

    def test_inside_prefix(self):
        self.assertTrue(is_inside_pymc_bot("pymc-bot/a.json"))
        self.assertFalse(is_inside_pymc_bot("pymc-bot"))
        self.assertFalse(is_inside_pymc_bot("other/x.json"))
        self.assertFalse(is_inside_pymc_bot("pymc-bot-evil/x.json"))


class LocalSourceTest(TempRootTestCase):
    def test_list_tree_scoped_to_pymc_bot(self):
        files = valid_submission_files()
        files["README.md"] = "root readme, outside pymc-bot"
        from pymcbot_testutils import make_tree
        make_tree(self.root, files)
        listing = LocalSource(self.root).list_tree()
        paths = [f.path for f in listing]
        self.assertEqual(sorted(paths),
                         sorted(k for k in files if k != "README.md"))
        self.assertTrue(all(p.startswith("pymc-bot/") for p in paths))
        self.assertNotIn("README.md", paths)

    def test_missing_pymc_bot_is_empty(self):
        self.assertEqual(LocalSource(self.root).list_tree(), [])

    def test_symlink_rejected(self):
        from pymcbot_testutils import make_tree
        make_tree(self.root, valid_submission_files())
        os.symlink("plugin.json",
                   self.root / "pymc-bot/alice/greeter/link.json")
        with self.assertRaises(SymlinkRejectedError):
            LocalSource(self.root).list_tree()

    def test_symlinked_pymc_bot_rejected(self):
        real = self.root / "elsewhere"
        real.mkdir()
        os.symlink(real, self.root / "pymc-bot")
        with self.assertRaises(SymlinkRejectedError):
            LocalSource(self.root).list_tree()

    def test_special_file_rejected(self):
        (self.root / "pymc-bot").mkdir(parents=True)
        os.mkfifo(self.root / "pymc-bot/pipe")
        with self.assertRaises(UnsupportedFileError):
            LocalSource(self.root).list_tree()

    def test_read_bytes_and_oversize(self):
        from pymcbot_testutils import make_tree
        files = valid_submission_files()
        make_tree(self.root, files)
        source = LocalSource(self.root)
        sf = source.get("pymc-bot/alice/greeter/greeter.pymcbot")
        data = source.read_bytes(sf, 1024)
        self.assertEqual(data,
                         files["pymc-bot/alice/greeter/greeter.pymcbot"])
        with self.assertRaises(LimitExceededError):
            source.read_bytes(sf, 4)

    def test_get_unknown_returns_none(self):
        source = LocalSource(self.root)
        self.assertIsNone(source.get("pymc-bot/nope.json"))


class GitTreeSourceTest(TempRootTestCase):
    def setUp(self):
        super().setUp()
        self.files = valid_submission_files()
        self.head = make_git_repo(self.root, self.files)
        self.source = GitTreeSource(self.root, self.head)

    def test_resolves_commit(self):
        self.assertEqual(self.source.commit, self.head)

    def test_list_tree_matches_files(self):
        paths = [f.path for f in self.source.list_tree()]
        self.assertEqual(sorted(paths), sorted(self.files.keys()))
        modes = {f.mode for f in self.source.list_tree()}
        self.assertEqual(modes, {"100644"})

    def test_read_bytes_round_trip(self):
        sf = self.source.get("pymc-bot/alice/greeter/greeter.pymcbot")
        self.assertEqual(
            self.source.read_bytes(sf, 1024),
            self.files["pymc-bot/alice/greeter/greeter.pymcbot"])

    def test_executable_mode_allowed(self):
        target = self.root / "pymc-bot/alice/greeter/tool.py"
        target.write_text("# helper\n")
        target.chmod(0o755)
        _ = _git(self.root, "add", "-A")
        _ = _git(self.root, "-c", "user.email=test@example.invalid",
                 "-c", "user.name=Test", "commit", "-m", "exec")
        head = _git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        listing = {f.path: f.mode
                   for f in GitTreeSource(self.root, head).list_tree()}
        self.assertEqual(listing["pymc-bot/alice/greeter/tool.py"], "100755")

    def test_symlink_mode_rejected(self):
        os.symlink("plugin.json",
                   self.root / "pymc-bot/alice/greeter/link.json")
        _ = _git(self.root, "add", "-A")
        _ = _git(self.root, "-c", "user.email=test@example.invalid",
                 "-c", "user.name=Test", "commit", "-m", "symlink")
        head = _git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaises(SymlinkRejectedError):
            GitTreeSource(self.root, head).list_tree()

    def test_oversize_blob_rejected_at_read(self):
        big = self.root / "pymc-bot/alice/greeter/big.bin"
        big.write_bytes(b"B" * 8192)
        _ = _git(self.root, "add", "-A")
        _ = _git(self.root, "-c", "user.email=test@example.invalid",
                 "-c", "user.name=Test", "commit", "-m", "big")
        head = _git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        source = GitTreeSource(self.root, head)
        sf = source.get("pymc-bot/alice/greeter/big.bin")
        with self.assertRaises(LimitExceededError):
            source.read_bytes(sf, 1024)

    def test_unknown_ref_fails_closed(self):
        with self.assertRaises(SourceError):
            GitTreeSource(self.root, "0" * 40)

    def test_get_unknown_returns_none(self):
        self.assertIsNone(self.source.get("pymc-bot/absent.json"))


class ChangedSelectionTest(TempRootTestCase):
    def setUp(self):
        super().setUp()
        self.files = valid_submission_files()
        from pymcbot_testutils import make_tree
        make_tree(self.root, self.files)
        self.source = LocalSource(self.root)

    def _write_changed(self, paths):
        import json as _json
        changed = self.root / "changed.json"
        changed.write_text(_json.dumps(paths))
        return str(changed)

    def test_selects_only_pymc_bot_files(self):
        changed = self._write_changed([
            "README.md",
            "pymc-bot/alice/publisher.json",
            "pymc-bot/alice/greeter/greeter.pymcbot",
        ])
        selected, notices = select_changed_files(self.source, changed)
        self.assertEqual(len(selected), 2)
        self.assertEqual(len(notices), 1)
        self.assertIn("outside pymc-bot/", notices[0])

    def test_deleted_files_skipped_with_notice(self):
        changed = self._write_changed(["pymc-bot/alice/gone.json"])
        selected, notices = select_changed_files(self.source, changed)
        self.assertEqual(selected, [])
        self.assertTrue(any("deleted or absent" in n for n in notices))

    def test_unsafe_changed_path_fails_closed(self):
        changed = self._write_changed(["pymc-bot/../escaped"])
        with self.assertRaises(UnsafePathError):
            select_changed_files(self.source, changed)

    def test_load_changed_paths_rejects_bad_shape(self):
        import json as _json
        path = self.root / "changed.json"
        path.write_text(_json.dumps({"not": "a list"}))
        with self.assertRaises(ToolError):
            load_changed_paths(str(path))


if __name__ == "__main__":
    unittest.main()
