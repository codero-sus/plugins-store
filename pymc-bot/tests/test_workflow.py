"""Static security checks on the GitHub Actions workflows and repo self-check.

The pipeline is split across two workflow files:
- pymc-bot-check.yml triggers on `pull_request` (read-only; performs the
  scans; its own file comes from the PR, so the trusted verdict workflow
  closes any bypass attempt).
- pymc-bot-verdict.yml triggers on `workflow_run` (its file always comes
  from the default branch; re-runs the scans with trusted tooling, then
  labels/comments the PR — never closes — and publishes the
  authoritative check run on the exact PR head SHA).
"""

import unittest
from pymcbot_testutils import REPO_ROOT, TOOLS_DIR  # noqa: F401  (fixes sys.path)

WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "pymc-bot-check.yml"
VERDICT_PATH = REPO_ROOT / ".github" / "workflows" / "pymc-bot-verdict.yml"

CHECKOUT_SHA = "11d5960a326750d5838078e36cf38b85af677262"
SETUP_PYTHON_SHA = "a26af69be951a213d495a4c3e4e4022e16d87065"
YARA_FORGE_TAG = "20261129"
SIGNATURE_BASE_SHA = "a09dc48ba4078e10d725169e860ef6a7fa598d79"
SCAN_WORKFLOW_NAME = "pymc-bot plugin checks"
VERDICT_CHECK_NAME = "pymc-bot security verdict"


class CheckWorkflowSecurityTest(unittest.TestCase):
    """pymc-bot-check.yml: pull_request scans, strictly read-only."""

    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_workflow_file_exists(self):
        self.assertTrue(WORKFLOW_PATH.exists())

    def test_actions_pinned_by_full_commit_sha(self):
        self.assertIn(f"actions/checkout@{CHECKOUT_SHA}", self.text)
        self.assertIn(f"actions/setup-python@{SETUP_PYTHON_SHA}", self.text)

    def test_scan_workflow_is_strictly_read_only(self):
        self.assertRegex(self.text,
                         r"permissions:\s*\n\s*contents:\s*read")
        # No write grants at all in the untrusted workflow: a PR can
        # edit this file, so it must never hold PR-write powers.
        for grant in ("pull-requests: write", "issues: write",
                      "checks: write"):
            self.assertNotIn(grant, self.text)

    def test_no_verdict_in_the_untrusted_workflow(self):
        # Labels/comments/check-run publication must happen only in the
        # trusted default-branch verdict workflow.
        self.assertNotIn("pymc-bot/tools/verdict.py", self.text)
        self.assertNotIn("--check-run-name", self.text)

    def test_triggers_on_pull_request_not_pull_request_target(self):
        # GitHub blocks pull_request_target by default in public repos
        # (since 2026-12-02); the trigger must be plain pull_request.
        # (The header comment may mention the removed trigger — assert
        # on the structure, not the prose.)
        self.assertIn("on:\n  pull_request:\n", self.text)
        self.assertNotIn("pull_request_target:", self.text)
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
            self.text.count("steps.changes.outputs.count != '0'"), 8)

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

    def test_never_closes_pull_requests(self):
        self.assertNotIn("pr close", self.text)
        self.assertNotIn("gh pr close", self.text)

    def test_concurrency_cancels_superseded_runs(self):
        self.assertIn("cancel-in-progress: true", self.text)


class VerdictWorkflowSecurityTest(unittest.TestCase):
    """pymc-bot-verdict.yml: trusted default-branch verdict workflow."""

    @classmethod
    def setUpClass(cls):
        cls.text = VERDICT_PATH.read_text(encoding="utf-8")

    def test_verdict_workflow_exists(self):
        self.assertTrue(VERDICT_PATH.exists())

    def test_triggered_by_scan_workflow_completion(self):
        self.assertIn("workflow_run:", self.text)
        self.assertIn(f'workflows: ["{SCAN_WORKFLOW_NAME}"]', self.text)
        # Structural: no pull_request_target trigger in this file.
        self.assertNotIn("pull_request_target:", self.text)

    def test_actions_pinned_by_full_commit_sha(self):
        self.assertIn(f"actions/checkout@{CHECKOUT_SHA}", self.text)
        self.assertIn(f"actions/setup-python@{SETUP_PYTHON_SHA}", self.text)

    def test_write_grants_only_for_verdict_metadata(self):
        self.assertRegex(self.text,
                         r"permissions:\s*\n\s*contents:\s*read")
        self.assertIn("pull-requests: write", self.text)
        self.assertIn("issues: write", self.text)
        self.assertIn("checks: write", self.text)
        self.assertIn("statuses: write", self.text)
        # No code/content or administration write access, ever.
        self.assertNotIn("contents: write", self.text)
        self.assertNotIn("administration: write", self.text)

    def test_checkout_uses_trusted_default_branch_commit(self):
        # The workflow_run checkout must be the default-branch commit
        # (github.sha) — never the PR head.
        self.assertIn("ref: ${{ github.sha }}", self.text)
        self.assertNotIn("ref: ${{ github.event.workflow_run.head_sha }}",
                         self.text)

    def test_run_is_mapped_to_a_pr_and_fails_closed(self):
        # The run SHA is validated; the PR is resolved via the trusted
        # event payload (same-repo), the run's head repo+branch (forks),
        # or an open-PR search — unmappable runs fail closed.
        self.assertIn("could not map the triggering run to a pull request",
                      self.text)
        self.assertIn(".pull_requests[0].number", self.text)
        self.assertIn(".head_repository.owner.login", self.text)
        self.assertIn("pulls?head=$FORK_OWNER:$HEAD_BRANCH", self.text)
        self.assertIn('select(.headRefOid == \\"$RUN_SHA\\")', self.text)

    def test_run_sha_is_merge_commit_aware_and_stale_checked(self):
        # pull_request-triggered runs carry the PR's merge-commit SHA,
        # so staleness compares against the current head OR the current
        # merge commit; anything else is skipped.
        self.assertIn("merge-commit SHA", self.text)
        self.assertIn('.merge_commit_sha', self.text)
        self.assertIn('[ "$RUN_SHA" != "$PR_HEAD" ]', self.text)
        self.assertIn('[ "$RUN_SHA" != "$MERGE_SHA" ]', self.text)
        self.assertIn("skip=stale", self.text)

    def test_unrelated_prs_get_explicit_successful_verdict(self):
        # PRs without pymc-bot/ changes are never scanned but still
        # receive the authoritative passing artifacts.
        self.assertIn("--not-applicable", self.text)
        self.assertIn("steps.changes.outputs.count == '0'", self.text)
        self.assertIn('not applicable (no pymc-bot/ changes', self.text)

    def test_head_and_base_shas_validated(self):
        self.assertIn('[[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]', self.text)
        self.assertIn('[[ "$BASE_SHA" =~ ^[0-9a-f]{40}$ ]]', self.text)

    def test_fetched_head_reverified_against_scanned_sha(self):
        self.assertIn('+refs/pull/${PR_NUMBER}/head:refs/remotes/pr-head',
                      self.text)
        self.assertIn('!= "$HEAD_SHA"', self.text)
        self.assertNotIn("git checkout refs/remotes/pr-head", self.text)

    def test_event_json_passed_as_env_not_shell(self):
        # PR-controlled event text must be data (env var + jq), never
        # shell-interpolated into a command.
        self.assertIn("EVENT_JSON: ${{ toJSON(github.event.workflow_run) }}",
                      self.text)
        self.assertNotIn(
            "${{ github.event.workflow_run.head_sha }}", self.text)

    def test_full_scan_set_rerun_with_trusted_tooling(self):
        # The verdict must not trust the (PR-editable) check workflow's
        # results: every scanner re-runs here on default-branch code.
        for name in ("report-validate.json", "report-clamav.json",
                     "report-yara.json", "report-behavior.json"):
            self.assertIn(name, self.text)
        self.assertIn("pymc-bot/tools/validate.py", self.text)
        self.assertIn("pymc-bot/tools/clamav_scan.py", self.text)
        self.assertIn("pymc-bot/tools/yara_scan.py", self.text)
        self.assertIn("pymc-bot/tools/behavior_scan.py", self.text)
        self.assertIn("--mode git-tree", self.text)
        self.assertIn("pymc-bot/tools/verdict.py", self.text)
        self.assertIn("--execute", self.text)

    def test_authoritative_check_run_published_on_pr_head(self):
        self.assertIn(f'--check-run-name "{VERDICT_CHECK_NAME}"', self.text)
        self.assertIn("--head-sha", self.text)
        # The job is red unless the verdict is a clean review-required.
        self.assertIn(".verdict == \"review-required\"", self.text)

    def test_signature_sources_pinned(self):
        self.assertIn(f"releases/download/{YARA_FORGE_TAG}/", self.text)
        self.assertIn(
            f"codeload.github.com/Neo23x0/signature-base/tar.gz/"
            f"{SIGNATURE_BASE_SHA}", self.text)
        self.assertIn("-lt 100", self.text)

    def test_steps_gated_on_pymc_bot_changes(self):
        self.assertGreaterEqual(
            self.text.count("steps.changes.outputs.count != '0'"), 8)

    def test_pass_through_for_other_prs(self):
        self.assertIn("does not touch pymc-bot/", self.text)

    def test_scanning_scoped_to_pymc_bot_only(self):
        self.assertIn('-- pymc-bot/', self.text)
        self.assertNotIn("-- src/", self.text)

    def test_verdict_never_closes_pull_requests(self):
        self.assertNotIn("pr close", self.text)
        self.assertNotIn("gh pr close", self.text)

    def test_no_repository_secrets_used_anywhere(self):
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("virustotal", self.text.lower())

    def test_residual_limitation_is_documented(self):
        # The bypass hole of the PR-editable check workflow must be
        # stated in that file, and the trusted workflow's countermeasure
        # referenced in both.
        self.assertIn("a PR could edit it to skip scanning",
                      WORKFLOW_PATH.read_text(encoding="utf-8"))
        self.assertIn("a PR cannot fake them by", self.text)
        self.assertIn("editing its own workflow", self.text)
        self.assertIn("pymc-bot-check.yml", self.text)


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
