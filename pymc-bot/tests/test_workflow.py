"""Static security checks on the GitHub Actions workflow and repo self-check."""

import unittest
from pymcbot_testutils import REPO_ROOT, TOOLS_DIR  # noqa: F401  (fixes sys.path)

WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "pymc-bot-check.yml"

CHECKOUT_SHA = "11d5960a326750d5838078e36cf38b85af677262"
SETUP_PYTHON_SHA = "a26af69be951a213d495a4c3e4e4022e16d87065"
YARA_FORGE_TAG = "20261129"
SIGNATURE_BASE_SHA = "a09dc48ba4078e10d725169e860ef6a7fa598d79"


class WorkflowSecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_workflow_file_exists(self):
        self.assertTrue(WORKFLOW_PATH.exists())

    def test_actions_pinned_by_full_commit_sha(self):
        self.assertIn(f"actions/checkout@{CHECKOUT_SHA}", self.text)
        self.assertIn(f"actions/setup-python@{SETUP_PYTHON_SHA}", self.text)

    def test_read_only_contents_and_pr_write_for_verdict(self):
        self.assertIn("permissions:", self.text)
        self.assertRegex(self.text,
                         r"permissions:\s*\n\s*contents:\s*read")
        self.assertIn("pull-requests: write", self.text)
        self.assertIn("issues: write", self.text)

    def test_verdict_step_present_and_wired(self):
        self.assertIn("pymc-bot/tools/verdict.py", self.text)
        self.assertIn("--execute", self.text)
        for name in ("report-validate.json", "report-clamav.json",
                     "report-yara.json", "report-behavior.json"):
            self.assertIn(name, self.text)
        # The verdict must also run when an earlier scan step failed.
        self.assertRegex(
            self.text,
            r"if: \$\{\{ always\(\) && steps\.changes\.outputs\.count != '0' \}\}")

    def test_triggers_on_pull_request_target(self):
        self.assertIn("pull_request_target", self.text)
        self.assertIn("ready_for_review", self.text)

    def test_checkout_uses_base_sha_only(self):
        self.assertIn("ref: ${{ github.event.pull_request.base.sha }}",
                      self.text)
        self.assertNotIn(
            "ref: ${{ github.event.pull_request.head.sha }}", self.text)

    def test_credentials_not_persisted(self):
        self.assertIn("persist-credentials: false", self.text)

    def test_pr_head_fetched_as_git_objects_only(self):
        self.assertIn('PR_NUMBER=\'${{ github.event.pull_request.number }}\'',
                      self.text)
        self.assertIn('+refs/pull/${PR_NUMBER}/head:refs/remotes/pr-head',
                      self.text)
        self.assertIn("git rev-parse", self.text)
        # The fetched head must equal the event's head SHA (fail closed).
        self.assertIn('!= "$HEAD_SHA"', self.text)
        # No checkout of the fetched ref anywhere.
        self.assertNotIn("git checkout refs/remotes/pr-head", self.text)

    def test_head_and_base_shas_validated(self):
        self.assertIn('[[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]', self.text)
        self.assertIn('[[ "$BASE_SHA" =~ ^[0-9a-f]{40}$ ]]', self.text)

    def test_no_repository_secrets_used_anywhere(self):
        # The pipeline is 100% local: nothing may reference secrets, and
        # nothing may upload to third-party services.
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("virustotal", self.text.lower())
        self.assertNotIn("VIRUSTOTAL", self.text)

    def test_tool_scripts_invoked_from_base_checkout(self):
        self.assertIn("pymc-bot/tools/validate.py", self.text)
        self.assertIn("pymc-bot/tools/clamav_scan.py", self.text)
        self.assertIn("pymc-bot/tools/yara_scan.py", self.text)
        self.assertIn("pymc-bot/tools/behavior_scan.py", self.text)
        self.assertIn("--mode git-tree", self.text)

    def test_signature_sources_pinned(self):
        # YARA-Forge extended pack pinned to the immutable release tag.
        self.assertIn("yara-forge-rules-extended.zip", self.text)
        self.assertIn(f"releases/download/{YARA_FORGE_TAG}/", self.text)
        self.assertIn("c6f27c4c2f767758efc7f6dfa6eb1fac9bc0127a", self.text)
        # signature-base pinned by full commit SHA via codeload tarball.
        self.assertIn(
            f"codeload.github.com/Neo23x0/signature-base/tar.gz/"
            f"{SIGNATURE_BASE_SHA}", self.text)

    def test_yara_compile_filter_fails_closed(self):
        self.assertIn("yarac", self.text)
        self.assertIn("-lt 100", self.text)
        self.assertIn("no usable YARA rules", self.text)

    def test_steps_gated_on_pymc_bot_changes(self):
        self.assertGreaterEqual(
            self.text.count("steps.changes.outputs.count != '0'"), 9)

    def test_pass_through_for_other_prs(self):
        self.assertIn("does not touch pymc-bot/", self.text)

    def test_scanning_scoped_to_pymc_bot_only(self):
        # The changed-file filter is a git pathspec limited to pymc-bot/.
        self.assertIn('-- pymc-bot/', self.text)
        self.assertIn('git diff --name-only -z "$BASE_SHA" "$HEAD_SHA"',
                      self.text)
        # No other application directory is ever referenced.
        self.assertNotIn("-- src/", self.text)
        self.assertNotIn("git diff --name-only -z \"$BASE_SHA\" "
                         "\"$HEAD_SHA\" -- .", self.text)

    def test_verdict_never_closes_pull_requests(self):
        self.assertNotIn("pr close", self.text)
        self.assertNotIn("gh pr close", self.text)

    def test_concurrency_cancels_superseded_runs(self):
        self.assertIn("cancel-in-progress: true", self.text)


class RepositorySelfCheckTest(unittest.TestCase):
    def test_current_repo_pymc_bot_tree_is_valid(self):
        import validate as validate_module
        from pymcbot_testutils import run_main
        code, report, out = run_main(validate_module, [
            "--mode", "local-dir", "--dir", str(REPO_ROOT)])
        self.assertEqual(code, 0, out)
        self.assertIsNotNone(report)
        self.assertTrue(report["ok"], out)

    def test_virustotal_scanner_is_gone(self):
        self.assertFalse((REPO_ROOT / "pymc-bot" / "tools"
                          / "virustotal_scan.py").exists())
        self.assertFalse((REPO_ROOT / "pymc-bot" / "tests"
                          / "test_virustotal.py").exists())

    def test_no_source_references_virustotal(self):
        tools = REPO_ROOT / "pymc-bot" / "tools"
        tests = REPO_ROOT / "pymc-bot" / "tests"
        for directory in (tools, tests):
            for path in directory.glob("*.py"):
                if path.name == "test_workflow.py":
                    # This file must name the removed paths to assert
                    # their absence; skip its own content.
                    continue
                body = path.read_text(encoding="utf-8").lower()
                self.assertNotIn(
                    "virustotal", body,
                    f"{path} still references VirusTotal")


if __name__ == "__main__":
    unittest.main()
