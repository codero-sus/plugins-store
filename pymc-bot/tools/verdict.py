#!/usr/bin/env python3
"""Verdict aggregation for the pymc-bot security pipeline.

Reads the JSON reports written by the validation and scan steps and
produces (and, with ``--execute``, applies) the pull-request verdict.
The pipeline **never closes a pull request** — scanner findings can be
false positives, so only a human maintainer decides the outcome.

- ``security-review-required`` — one or more scanners reported findings
  (ClamAV signature, YARA rule, or blocked behavior).  The pull request
  is labeled ``security-review-required`` and commented with what was
  flagged (rule/signature names, severities, safe file identifiers
  only) plus an explicit note that findings **can be false positives**
  and that a maintainer security review decides the outcome.  The
  security check itself still fails (the job stays red, fail closed).
- ``review-required`` — every check ran and nothing malicious was
  found.  The pull request is labeled ``review-required`` and a comment
  states that no malicious behaviors were found and that maintainer
  review is required (a clean scan does not prove safety).
- ``format-invalid``  — only the submission-format validation failed.
  Commented; not labeled a security verdict.
- ``infra-failure``   — a check crashed, was skipped, or produced no
  usable report.  Commented; no security verdict is made.  The job
  stays red (fail closed) and the PR stays open for a re-run.

With ``--check-run-name`` / ``--head-sha`` the tool additionally
creates the **authoritative verdict artifacts** on the PR head SHA
(used by the trusted default-branch verdict workflow):

- a check run named after ``--check-run-name`` (``review-required``
  maps to a success conclusion, every other verdict to failure), and
- a **commit status** with the same context name.

The commit status is the reliable required-check signal (statuses are
not part of check suites); the check run gives the verdict a visible
place in the PR's checks tab.  If either artifact cannot be created the
tool exits non-zero — a missing gate must never look like a passing
verdict.

With ``--not-applicable`` the tool creates the same two artifacts with
a success conclusion for pull requests that change nothing under
``pymc-bot/`` (nothing is scanned for them), so the check can be
required on every PR without blocking unrelated ones.

Only trusted, sanitized values ever reach comment text: rule names,
signatures, and file paths are restricted to a safe character set and
length-capped, so PR-controlled content cannot inject markdown, links,
or commands into PR comments — and no source excerpts ever reach the
comments, because the upstream reports do not contain them.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

SECURITY_REVIEW = "security-review-required"
REVIEW_REQUIRED = "review-required"
DEFAULT_LABEL_SECURITY_REVIEW = "security-review-required"
DEFAULT_LABEL_REVIEW = "review-required"
COLOR_SECURITY_REVIEW = "D93F0B"   # orange (review escalation, not a verdict)
COLOR_REVIEW = "FBCA04"            # yellow
MAX_FLAGGED_ITEMS_IN_COMMENT = 9
MAX_PREVIEW = 120

_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._/() +#-]")


def sanitize(text, limit: int = MAX_PREVIEW) -> str:
    """Reduce PR-controlled text to a safe, single-line, capped form."""
    if not isinstance(text, str):
        return "?"
    cleaned = re.sub(r"\s+", " ", text).strip()
    cleaned = _SANITIZE_RE.sub("?", cleaned)
    cleaned = cleaned[:limit]
    return cleaned or "?"


def load_report(path):
    """Load a report JSON file; returns None if absent or unusable."""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def collect_findings(reports: dict) -> list:
    """Extract detections/matches/blocked hits as sanitized findings.

    Each finding is (file, kind, rule_or_signature) — never any source
    excerpt, because the upstream reports do not contain any.
    """
    findings: list = []
    clamav = reports.get("clamav") or {}
    for det in clamav.get("detections") or []:
        findings.append(
            (sanitize(det.get("file")), "ClamAV signature",
             sanitize(det.get("signature"))))
    yara = reports.get("yara") or {}
    for match in yara.get("matches") or []:
        findings.append(
            (sanitize(match.get("file")), "YARA rule",
             sanitize(match.get("rule"))))
    behavior = reports.get("behavior") or {}
    for hit in behavior.get("blocked") or []:
        findings.append(
            (sanitize(hit.get("file")), "behavior",
             sanitize(f"{hit.get('rule')} ({hit.get('severity')})")))
    return findings


def classify(reports: dict) -> dict:
    """Build the verdict plan from the given reports (None = missing)."""
    findings = collect_findings(reports)
    present = [r for r in reports.values() if r is not None]
    all_ok = bool(present) and all(
        r.get("ok") is True for r in present)

    if findings:
        items = []
        for file, kind, what in findings[:MAX_FLAGGED_ITEMS_IN_COMMENT]:
            items.append(f"- `{file}` — {kind} `{what}`")
        extra = len(findings) - MAX_FLAGGED_ITEMS_IN_COMMENT
        if extra > 0:
            items.append(f"- … and {extra} more finding(s); "
                         "see the workflow run logs for details")
        comment = (
            "The pymc-bot security scanners flagged this pull request "
            "and the security check **failed**. A maintainer security "
            "review is required.\n\n"
            "**Scanner findings:**\n" + "\n".join(items) +
            "\n\n**Important:** automated findings can be false "
            "positives. This is not an accusation — the pipeline does "
            "not close pull requests or judge intent. Please review "
            "the flagged items with the maintainers; if the content is "
            "benign, the finding can be resolved as a false positive "
            "during human review.")
        return {"verdict": SECURITY_REVIEW, "close": False,
                "labels": [SECURITY_REVIEW], "comment": comment,
                "findings": findings}

    validate = reports.get("validate")
    if validate is not None and validate.get("ok") is False:
        return {"verdict": "format-invalid", "close": False,
                "labels": [], "comment": (
                    "The pymc-bot submission format validation failed. "
                    "This is not a security verdict: fix the issues "
                    "listed in the failed check and push an update."),
                "findings": []}

    if any(r.get("ok") is False for r in present):
        return {"verdict": "infra-failure", "close": False,
                "labels": [], "comment": (
                    "The pymc-bot security checks could not complete "
                    "(infrastructure error, missing rule set, or "
                    "timeout). No security verdict was made; please "
                    "re-run the checks."),
                "findings": []}

    if len(present) < len(reports) or not reports:
        return {"verdict": "infra-failure", "close": False,
                "labels": [], "comment": (
                    "One or more pymc-bot security reports were not "
                    "produced (a check was skipped or crashed). No "
                    "security verdict was made; please re-run the "
                    "checks."),
                "findings": []}

    if all_ok:
        return {"verdict": REVIEW_REQUIRED, "close": False,
                "labels": [REVIEW_REQUIRED], "comment": (
                    "No malicious behaviors found by the pymc-bot "
                    "security pipeline: format validation, ClamAV, "
                    "YARA, and behavioral analysis all passed.\n\n"
                    "**Review required:** automated scanning does not "
                    "prove safety. A maintainer must review this "
                    "submission before it can be merged."),
                "findings": []}

    return {"verdict": "infra-failure", "close": False, "labels": [],
            "comment": ("The pymc-bot security checks produced an "
                        "unexpected result. No security verdict was "
                        "made; please re-run the checks."),
            "findings": []}


def _run_gh(args: list) -> bool:
    """Run one gh command; returns True on success.  Never raises —
    label/comment application failures are warnings only (they are a
    best-effort notification layer, not the gate)."""
    try:
        proc = subprocess.run(["gh", *args], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60)
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace").strip()
            print(f"::warning::gh {' '.join(args[:3])} failed: "
                  f"{detail[:160]}")
            return False
        return True
    except FileNotFoundError:
        print("::warning::gh executable not found; verdict not applied")
        return False
    except subprocess.TimeoutExpired:
        print("::warning::gh command timed out; verdict not applied")
        return False


def apply_verdict(plan: dict, repo: str, pr_number: int,
                  label_security_review: str, label_review: str) -> None:
    """Apply labels and the explanatory comment via gh.  Never raises
    and never closes a pull request."""
    label_map = {
        SECURITY_REVIEW: label_security_review,
        REVIEW_REQUIRED: label_review,
    }
    colors = {
        SECURITY_REVIEW: COLOR_SECURITY_REVIEW,
        REVIEW_REQUIRED: COLOR_REVIEW,
    }
    if plan["comment"]:
        body_file = "/tmp/pymcbot-verdict-comment.md"
        with open(body_file, "w", encoding="utf-8") as fh:
            fh.write(plan["comment"])
        _run_gh(["pr", "comment", str(pr_number), "--repo", repo,
                 "--body-file", body_file])
    for verdict_label in plan["labels"]:
        name = label_map.get(verdict_label, verdict_label)
        color = colors.get(verdict_label, "CCCCCC")
        # Ensure the label exists, then apply it with `gh pr edit
        # --add-label` (there is no `gh pr label` command).  Existing
        # labels are left untouched (create --force updates only on
        # conflict).
        _run_gh(["label", "create", name, "--repo", repo,
                 "--color", color, "--force"])
        _run_gh(["pr", "edit", str(pr_number), "--repo", repo,
                 "--add-label", name])


# The authoritative check run name (created by the trusted verdict
# workflow on the exact PR head SHA; see pymc-bot-verdict.yml).
CHECK_RUN_TITLE_PREFIX = "pymc-bot security verdict"

# Verdict -> check-run conclusion.  Only a clean review-required
# verdict counts as success; every other verdict fails closed.
CHECK_RUN_CONCLUSIONS = {
    REVIEW_REQUIRED: "success",
    SECURITY_REVIEW: "failure",
    "format-invalid": "failure",
    "infra-failure": "failure",
}


def check_run_conclusion(plan: dict) -> str:
    """Map a verdict plan to the authoritative check-run conclusion."""
    return CHECK_RUN_CONCLUSIONS.get(plan["verdict"], "failure")


def build_check_run_payload(plan: dict, head_sha: str,
                            check_run_name: str) -> dict:
    """Build the create-check-run request body.  The title and summary
    contain only the verdict name and sanitized finding text — never
    any source excerpt."""
    return {
        "name": check_run_name or CHECK_RUN_TITLE_PREFIX,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": check_run_conclusion(plan),
        "output": {
            "title": f"{CHECK_RUN_TITLE_PREFIX}: {plan['verdict']}",
            "summary": plan["comment"] or plan["verdict"],
        },
    }


def apply_check_run(plan: dict, repo: str, head_sha: str,
                    check_run_name: str = "") -> bool:
    """Create the authoritative verdict artifacts on the PR head SHA:
    a check run and a commit status with the same context name.

    This is the fail-closed signal a branch-protection rule or ruleset
    can require: the artifacts are created only by trusted code, so a
    PR cannot fake them by editing its own workflow.  Returns whether
    BOTH were created; the caller exits non-zero otherwise so a missing
    gate is always visible.
    """
    if not head_sha or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        print("::error::refusing to create a check run for an invalid "
              "head SHA")
        return False
    name = check_run_name or CHECK_RUN_TITLE_PREFIX
    payload = build_check_run_payload(plan, head_sha, check_run_name)
    body_file = "/tmp/pymcbot-checkrun.json"
    with open(body_file, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    check_ok = _run_gh(["api", f"repos/{repo}/check-runs", "--input",
                        body_file])
    # The commit status is the reliable required-status-check signal:
    # statuses live outside check suites, so GitHub's "latest check
    # suite per workflow" evaluation cannot drop them.
    status_ok = _apply_commit_status(
        repo, head_sha, name, check_run_conclusion(plan),
        f"verdict: {plan['verdict']}")
    return check_ok and status_ok


def _apply_commit_status(repo: str, sha: str, context: str, state: str,
                         description: str) -> bool:
    """Create a commit status (state: success/failure) on ``sha``."""
    payload = {
        "state": state,
        "context": context or CHECK_RUN_TITLE_PREFIX,
        "description": sanitize(description, 130),
    }
    body_file = "/tmp/pymcbot-status.json"
    with open(body_file, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    return _run_gh(["api", f"repos/{repo}/statuses/{sha}", "--input",
                    body_file])


NOT_APPLICABLE_SUMMARY = (
    "No files under `pymc-bot/` were changed in this pull request, so "
    "no plugin scan was performed (other directories are never "
    "scanned). The authoritative verdict is recorded as passing so "
    "this check can be required on every pull request without blocking "
    "unrelated ones.")


def build_not_applicable_payload(head_sha: str,
                                 check_run_name: str) -> dict:
    """Check-run body for PRs that change nothing under pymc-bot/."""
    return {
        "name": check_run_name or CHECK_RUN_TITLE_PREFIX,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": "success",
        "output": {
            "title": f"{CHECK_RUN_TITLE_PREFIX}: not applicable",
            "summary": NOT_APPLICABLE_SUMMARY,
        },
    }


def apply_not_applicable(repo: str, head_sha: str,
                         check_run_name: str = "") -> bool:
    """Record an explicit passing verdict for PRs without pymc-bot/
    changes (check run + commit status, both success).  No scan runs
    for such PRs; nothing outside pymc-bot/ is ever scanned."""
    if not head_sha or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        print("::error::refusing to create a check run for an invalid "
              "head SHA")
        return False
    name = check_run_name or CHECK_RUN_TITLE_PREFIX
    payload = build_not_applicable_payload(head_sha, check_run_name)
    body_file = "/tmp/pymcbot-checkrun.json"
    with open(body_file, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    check_ok = _run_gh(["api", f"repos/{repo}/check-runs", "--input",
                        body_file])
    status_ok = _apply_commit_status(
        repo, head_sha, name, "success",
        "not applicable: no pymc-bot/ changes")
    return check_ok and status_ok


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate pymc-bot security reports into a "
                    "pull-request verdict (labels + explanatory "
                    "comment; never closes a PR).")
    parser.add_argument("--validate", help="path to validate.py report")
    parser.add_argument("--clamav", help="path to clamav_scan.py report")
    parser.add_argument("--yara", help="path to yara_scan.py report")
    parser.add_argument("--behavior", help="path to behavior_scan.py report")
    parser.add_argument("--pr-number", type=int, default=0)
    parser.add_argument("--repo",
                        default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--label-security-review",
                        default=DEFAULT_LABEL_SECURITY_REVIEW)
    parser.add_argument("--label-review", default=DEFAULT_LABEL_REVIEW)
    parser.add_argument("--execute", action="store_true",
                        help="apply labels/comment via gh (default: "
                             "print the plan only)")
    parser.add_argument("--head-sha", default="",
                        help="PR head SHA for the authoritative check "
                             "run (used with --check-run-name)")
    parser.add_argument("--check-run-name", default="",
                        help="create an authoritative check run with "
                             "this name on the PR head (requires "
                             "--execute and --head-sha)")
    parser.add_argument("--not-applicable", action="store_true",
                        help="record an explicit passing verdict for a "
                             "PR that changes nothing under pymc-bot/ "
                             "(no scan; requires --execute, "
                             "--head-sha, --check-run-name)")
    args = parser.parse_args(argv)

    if args.not_applicable:
        if not (args.execute and args.repo and args.head_sha):
            print("::error::--not-applicable requires --execute, "
                  "--repo and --head-sha")
            return 1
        created = apply_not_applicable(args.repo, args.head_sha,
                                       args.check_run_name)
        print(json.dumps({"verdict": "not-applicable",
                          "artifacts_created": created},
                         indent=2, sort_keys=True))
        if not created:
            print("::error::authoritative check run was not created; "
                  "failing closed")
            return 1
        return 0

    reports = {
        "validate": load_report(args.validate),
        "clamav": load_report(args.clamav),
        "yara": load_report(args.yara),
        "behavior": load_report(args.behavior),
    }
    plan = classify(reports)
    print(json.dumps({"verdict": plan["verdict"],
                      "labels": plan["labels"],
                      "findings": plan["findings"]}, indent=2,
                     sort_keys=True))
    if args.execute and args.pr_number and args.repo:
        apply_verdict(plan, args.repo, args.pr_number,
                      args.label_security_review, args.label_review)
        if args.check_run_name and args.head_sha:
            if not apply_check_run(plan, args.repo, args.head_sha,
                                   args.check_run_name):
                # Fail closed: a missing authoritative check must never
                # look like a passing verdict.
                print("::error::authoritative check run was not "
                      "created; failing closed")
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
