# pymc-bot plugins

This directory is the **only** directory in `plugins-store` governed by a
plugin submission format and automated antivirus checks. Everything below
applies exclusively to `pymc-bot/` — no other application directory in
this repository has any requirements imposed by it, and pull requests
that do not touch `pymc-bot/` are **not blocked** by its checks.

> **A clean scan does not prove safety.** ClamAV, YARA, and the
> behavioral analyzer catch
> known malware and generic heuristics; they cannot guarantee that plugin
> code is safe, honest, or bug-free. Review plugin submissions manually
> before trusting them.

---

## 1. Directory layout

```
pymc-bot/
  README.md                        this file (infrastructure, not a submission)
  tools/                           validation & scanning tools (infrastructure)
  tests/                           tool test suite (infrastructure)
  .gitkeep                         placeholder (infrastructure)
  <publisher>/
    publisher.json
    <plugin>/
      plugin.json
      <original-plugin-filename>.pymcbot
```

- `<publisher>` is the publisher's ID; the directory must equal the `id`
  in `publisher.json`.
- `<plugin>` is the plugin's ID; the directory must equal the `id` in
  `plugin.json`, and `plugin.json`'s `publisher` must equal the enclosing
  publisher directory.
- There is exactly **one** `.pymcbot` artifact per plugin, and its
  filename must be exactly the `artifact` value in `plugin.json`.
- IDs are 1–63 characters of lowercase ASCII: `^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$`
  (letters, digits, `-`, `_`; must start and end alphanumeric).
- The names `tools` and `tests` directly under `pymc-bot/` are reserved
  for infrastructure and can never be publisher IDs.

## 2. `publisher.json`

| Field          | Type   | Rules                                                     |
| -------------- | ------ | --------------------------------------------------------- |
| `id`           | string | publisher ID, must equal the directory name                |
| `display_name` | string | 1–100 characters                                          |
| `profile_url`  | string | `https://` URL, no embedded credentials, ≤ 2048 characters |

Example:

```json
{
  "id": "alice",
  "display_name": "Alice Example",
  "profile_url": "https://github.com/alice"
}
```

## 3. `plugin.json`

| Field          | Type   | Rules                                                     |
| -------------- | ------ | --------------------------------------------------------- |
| `id`           | string | plugin ID, must equal the directory name                   |
| `name`         | string | 1–100 characters                                          |
| `description`  | string | 1–2000 characters                                         |
| `version`      | string | semantic version `X.Y.Z` with optional `-prerelease` / `+build` |
| `publisher`    | string | must equal the enclosing publisher directory (and that publisher's `publisher.json` must exist) |
| `license`      | string | 1–100 characters (SPDX identifier recommended, e.g. `MIT`) |
| `artifact`     | string | plain safe filename ending in `.pymcbot`, must exist, ≤ 100 characters |
| `sha256`       | string | lowercase 64-hex SHA-256 of the artifact file — verified against actual content |
| `dependencies` | list   | *optional*; informational only                             |

`dependencies` entries are objects with exactly `type` (`"application"`
or `"plugin"`), `id`, and `version`. **Dependencies are informational
only: the repository tooling and CI never install, execute, or resolve
them.**

Example:

```json
{
  "id": "greeter",
  "name": "Greeter",
  "description": "Says hello to nearby players.",
  "version": "1.0.0",
  "publisher": "alice",
  "license": "MIT",
  "artifact": "greeter-1.0.0.py.pymcbot",
  "sha256": "…64 lowercase hex characters…",
  "dependencies": [
    { "type": "application", "id": "pymc-bot", "version": ">=1.0.0" }
  ]
}
```

## 4. `.pymcbot` artifacts

- **UTF-8 JSON object** (top level must be an object), **at most
  64 KiB** (65,536 bytes).
- The plugin's code lives in JSON string values (typically a `source`
  field). Every string value in the document is decoded and individually
  handed to the antivirus engines, so nothing can hide inside JSON
  strings.
- Duplicate JSON keys, a UTF-8 BOM, invalid UTF-8, unpaired surrogates,
  or nesting deeper than 32 levels make the artifact invalid.
- Only `.pymcbot` artifacts may be declared. Archives (`.zip`, `.tar`,
  `.7z`, …), binaries, and executables are **rejected, not skipped** —
  both by the format validator (undeclared or non-JSON artifacts) and by
  ClamAV's `--alert-encrypted` (encrypted archives fail the scan).

## 5. What validation rejects

The validator (`pymc-bot/tools/validate.py`) walks the whole `pymc-bot/`
tree of a PR head and rejects:

- unsafe paths (absolute paths, `..` traversal, backslashes, NUL or
  control characters, Windows drive prefixes),
- symlinks (including `pymc-bot/` itself), FIFOs/special files, and git
  submodules/gitlinks; only regular files (git modes `100644`/`100755`)
  are accepted,
- invalid IDs, metadata, versions, licenses, URLs, and publisher
  references,
- SHA-256 mismatches between `plugin.json` and the actual artifact,
- oversized files (artifacts > 64 KiB, manifests > 16 KiB, more than
  5000 files or 64 MiB in total under `pymc-bot/`),
- duplicate JSON keys and non-UTF-8 documents,
- **undeclared artifacts** — any file in `pymc-bot/` that is not exactly
  `publisher.json`, `plugin.json`, the declared artifact, or reserved
  infrastructure (`README.md`, `.gitkeep`, `tools/`, `tests/`).

## 6. CI checks (`.github/workflows/pymc-bot-check.yml` + `.github/workflows/pymc-bot-verdict.yml`)

GitHub Actions blocks the `pull_request_target` event by default in
public repositories (since 2026-12-02), so the pipeline is split across
two workflows:

- **`pymc-bot-check.yml`** — triggers on `pull_request`, strictly
  **read-only** (`contents: read`). It performs the actual scans and
  reports a check on the PR head. Its own file comes from the PR, so a
  PR could in principle edit it to skip scanning for itself; the
  trusted verdict workflow below closes that hole.
- **`pymc-bot-verdict.yml`** — triggers on `workflow_run` when the scan
  workflow completes. Its file always comes from the **default branch**
  (a PR can never weaken it). It re-runs the full scan set with trusted
  default-branch tooling against the exact PR head (fetched as inert
  Git objects, re-verified SHA), then applies the verdict: labels +
  explanatory PR comment (**never closes**), and creates the
  authoritative **`pymc-bot security verdict`** artifacts (check run +
  commit status) on the PR head SHA — the fail-closed gate a
  branch-protection rule or ruleset can require, because only trusted
  code can create them.
- **PRs that change nothing under `pymc-bot/` are never scanned** (no
  other directory is ever touched) but still receive an explicit
  successful `pymc-bot security verdict` ("not applicable") — so the
  check can be required on every PR without blocking unrelated ones.

Both workflows do real work **only when the PR changes files under
`pymc-bot/`**; otherwise they pass without scanning anything, so PRs
that don't touch `pymc-bot/` are unblocked.

| Step | What it does |
| ---- | ------------ |
| Test suite | Runs the `unittest` suite in `pymc-bot/tests/` (harmless fixtures, mocked ClamAV/YARA). |
| Format validation | Validates the **entire `pymc-bot/` tree at the PR head** (not just changed files). |
| ClamAV | Updates signatures with `freshclam` (must succeed — no stale signatures; the auto-started `clamav-freshclam` daemon is stopped first so it cannot lock the log), then scans **all changed `pymc-bot/` files plus every decoded string inside changed `.pymcbot` artifacts** with `--alert-encrypted` and hard bounds (`--max-scantime`, `--max-filesize`, `--max-files`, `--max-recursion`, step-level timeouts, file-count and byte caps). |
| YARA | Downloads two pinned community rule sets — the **YARA-Forge `extended`** pack (release tag `20261129` of `YARAHQ/yara-forge`; release commit recorded in the workflow) plus **`Neo23x0/signature-base`** (pinned by full commit SHA) — compile-filters them with `yarac` (individual files that fail to compile are excluded; the run **fails closed** if fewer than 100 rule files survive or none download), and scans the same staged raw files and decoded `.pymcbot` strings offline with a `yara --timeout` bound. Catches obfuscated scripts, webshells, packers, exploit kits, and malware-family patterns that signature AV misses. **Any rule match is a blocking detection** — there is deliberately no rule allowlisting, so a false positive is resolved by maintainer review, never by silence. |
| Behavior | **Capability-catalog behavioral analysis** (`pymc-bot/tools/behavior_scan.py`) of every decoded source string. The analyzer never executes content. It combines (1) AST analysis of parseable Python (process execution, dynamic code, outbound networking, unsafe deserialization, deobfuscation chains, destructive file operations, credential/identity access), (2) literal/regex patterns for any language (download-pipe-shell one-liners, PowerShell `-enc`, raw-IP endpoints, tunneling tools), and (3) the **capability catalog** (`pymc-bot/tools/behavior_rules.py`): **391 curated capabilities** (dangerous APIs, offensive tools, credential/exe/path artifacts, exfiltration endpoints, persistence locations) deterministically expanded into **over 338,000 distinct detection patterns** — direct/quoted forms, path prefixes, Windows/Unix case renderings, and hex/base64/url-safe-base64/ROT13 encodings — each classified **HIGH**, **MEDIUM**, or **LOW**. The generated space is detected by `pymc-bot/tools/behavior_match.py` form-class matchers (bounded case-insensitive core regexes, `from M import A` / `getattr` / `__import__` / `import_module` shape parsing, and decode-then-rescan of encoded blobs); a regression test verifies **every generated pattern is detectable**. Severity semantics: **HIGH** = execution/exfiltration/credential theft/destructive; **MEDIUM** = review-worthy recon/env/dynamic-import/remote services; **LOW** = informational fingerprinting/screen/clipboard/audio (LOW never blocks alone at the default threshold). MEDIUM+ **blocks** by default (`--min-severity` tunes it); internal analyzer errors fail closed. |
| Verdict | Aggregates all reports (`pymc-bot/tools/verdict.py`) and labels the PR accordingly — see the next section. |

Fail-closed rule: any detection (ClamAV, YARA, or behavioral), any
missing/invalid rule set, any unexpected scanner output, or any timeout
**fails the check**. Nothing is silently skipped.

### Verdict labels: findings → human security review (never auto-closed)

After every scan, the verdict step classifies the pull request and acts
on it (`always()` — it also runs when a scan step failed). The
pipeline **never closes a pull request and never labels one
"malicious"**: scanner findings can be false positives, so only a human
maintainer decides the outcome. The security *check* still fails
(red job, fail closed), but the PR itself stays open.

| Verdict | When | Actions |
| ------- | ---- | ------- |
| `security-review-required` | Any scanner reported a finding (ClamAV signature, YARA rule, or blocked behavior at/above the threshold) | Applies the **`security-review-required`** label (orange) and comments with what was flagged (sanitized rule names, signatures, and file paths only) plus an explicit note that **findings can be false positives** and that a maintainer security review decides the outcome. |
| `review-required` | Every check ran and **no malicious behaviors found** | Applies the **`review-required`** label and comments that all scans passed and that **maintainer review is required** — a clean scan does not prove safety. The PR stays open. |
| `format-invalid` | Only the submission-format validation failed | Comments that the format must be fixed; **not** a security verdict, no label. |
| `infra-failure` | A check crashed, was skipped, or produced no usable report | Comments that no security verdict was made and the checks must re-run. The job stays red (fail closed) and the PR stays open. |

The labels are created on first use (`security-review-required` in
orange, `review-required` in yellow).
Labeling, commenting, and the authoritative check run are created only
by the **trusted default-branch verdict workflow**, which holds minimal
`pull-requests: write` / `issues: write` / `checks: write` permissions;
`contents` stays `read`, and no repository code or settings can be
modified. The scan workflow itself is strictly read-only. All comment
text is built from **sanitized** values only (PR-controlled strings are
restricted to a safe character set and length-capped, so they cannot
inject markdown, links, or commands into comments), and reports never
contain source excerpts — only rule/signature names, severities, and
safe file identifiers. PRs that do not
touch `pymc-bot/` never receive a verdict, label, or comment.

### End-to-end verification (2026-11-29/30, observed on CI)

Harmless fixture PRs exercised the pipeline on real runners: format
validation ✅, `freshclam` signature update ✅ (after stopping the
auto-started `clamav-freshclam` daemon that locks the shared log), YARA
rules download + scan of raw and decoded content ✅ clean, ClamAV scan of
raw and decoded content ✅ clean. The VirusTotal step that previously
failed closed on a missing API key was **removed entirely** in favor of
fully local analysis. Pass-through was verified separately: a PR touching
only files outside `pymc-bot/` passed in ~9 s with every scan step
skipped.

### Security model

- The workflow uses `pull_request_target` — even though **no repository
  secrets are involved at all** — so that it always runs **only trusted
  base-branch code**: it checks out the base commit and *never* checks
  out the PR head. PR authors therefore cannot weaken or bypass the
  checks by editing the workflow in their PR.
- The exact PR head commit is fetched as Git objects (`refs/pull/N/head`)
  and read with `git ls-tree` / `git cat-file` as **inert data**. The
  fetched SHA must equal the event's head SHA or the job fails. PR
  content is never executed, installed, or run.
- The job has `permissions: contents: read` for everything except the
  final verdict step's minimal `pull-requests: write` / `issues: write`
  (label/comment/close only — no repository content or settings can be
  changed); actions are pinned by full commit SHA, and
  `persist-credentials: false` keeps the token out of
  git config.

### Privacy: nothing ever leaves the runner

**The entire pipeline is 100% local.** No file, hash, log, or metadata is
ever uploaded to any external service — there is no VirusTotal (or any
other) submission step. The only outbound network traffic is the CI
runner *downloading* scanner engines and pinned rule sets (ClamAV
signatures via `freshclam`, YARA-Forge and signature-base rules). PR
content never leaves GitHub's infrastructure.

> **Note:** GitHub itself still hosts the public pull request and the
> workflow logs. Everything the pipeline prints (JSON reports,
> annotations) is visible to anyone who can see the repository — which
> is exactly why reports are restricted to rule/signature names,
> severities, and safe file identifiers, with no source excerpts and no
> secret values.

### Report hygiene

Scanner reports and CI logs never contain plugin source excerpts,
secret values, or text surrounding a match. Each finding is reported as
exactly three fields: the rule or signature **name**, the **severity**,
and the **safe file identifier** (repository path, optionally with a
decoded-string index). This is enforced by construction in the tools
and covered by regression tests.

### Scanner limits (read before trusting a clean scan)

- **Clean does not mean safe.** All of these are pattern- and
  behavior-based detectors. They miss novel logic, subtle backdoors,
  logic bombs, and anything crafted to avoid known patterns. Human
  review is always required (`review-required` on every clean PR).
- **Behavioral analysis is Python-first.** The AST analyzer
  (`behavior_scan.py`) understands Python source deeply; for **Rust,
  C, and other non-Python languages** it applies the literal/regex
  patterns and the capability catalog (whose token/phrase/encoded
  signatures are language-agnostic), but it cannot parse
  non-Python control flow, which is substantially weaker coverage.
  Prefer submitting Python source; treat non-Python submissions with
  extra manual scrutiny.
- **Signatures only catch known things.** ClamAV and YARA reflect
  their rule sets' coverage (and YARA community rules can also produce
  false positives — that is why findings trigger review, not closure).
- **Decoded-string scanning is only as good as the JSON structure.**
  Source hidden in unusual encodings inside strings (beyond what the
  format allows) could evade the literal patterns.

## 7. Repository setup (required once)

**No secret is needed** — the pipeline is fully local and touches no
repository secrets. The only required step is making the check mandatory
(§8 below).

## 8. Making the check required (branch protection / ruleset)

The workflow runs on **every** pull request, so the check always reports
a status and can be made required with no path filters (a path-filtered
required check would leave unmatched PRs mergeable forever):

1. **Settings → Rules → Rulesets → New ruleset → "Require a pull request
   before merging"** (or classic *Settings → Branches → Branch protection
   rules*) targeting the default branch (`main`).
2. Enable **Require status checks to pass before merging**, and add:

   ```
   pymc-bot security verdict
   ```

   That is the context of the **authoritative verdict artifacts** (a
   check run and a commit status, both created by the trusted
   default-branch workflow `pymc-bot-verdict.yml`). The commit status is
   the reliable required-check signal (statuses are not part of check
   suites). The PR-facing scan check
   `pymc-bot format validation & antivirus checks` is optional to
   require as well; the verdict workflow re-runs the full scan set, so
   the verdict alone is sufficient.
3. Recommended companions: **Require a pull request before merging**
   (≥1 approval), **block force pushes and deletions**, and optionally a
   `CODEOWNERS` entry such as `pymc-bot/ @codero-sus` so submissions need
   an owner review.
4. Recommended hardening: **Settings → Actions → General → Workflow
   permissions → Read repository contents** (read-only default
   GITHUB_TOKEN). This caps PR-triggered workflows' tokens at read-only,
   so a malicious PR cannot use its (PR-editable) workflow to forge
   check runs or commit statuses.

With this in place: PRs touching `pymc-bot/` must pass validation,
ClamAV, YARA, and behavioral analysis — the verdict artifacts are
created by trusted code only after those scans succeed or a human-review
verdict is recorded (findings fail the gate; only humans approve the
PR). PRs touching only other directories are never scanned and receive
an explicit passing `pymc-bot security verdict` ("not applicable"), so
requiring the check globally never blocks unrelated PRs. Stale verdicts
(PR moved on since the scan) are skipped and re-reported by the fresh
run; a verdict is published only for the PR's exact current head.

**Residual risks to know about:** (1) if an admin grants PR workflows
write-level default GITHUB_TOKEN permissions, a PR-editable workflow
could forge same-named check runs/statuses — that is why the read-only
default (step 4) is recommended; (2) fork PRs whose workflows are
awaiting maintainer approval report no check and stay blocked until
approved (fail closed).

## 9. Running the tools locally

```sh
# Validate a checkout (whole pymc-bot/ tree)
python3 pymc-bot/tools/validate.py --mode local-dir --dir .

# Validate the tree of any commit without checking it out
python3 pymc-bot/tools/validate.py --mode git-tree --repo . --ref <sha>

# ClamAV scan (freshclam + clamscan must be installed)
python3 pymc-bot/tools/clamav_scan.py --mode local-dir --dir .

# YARA scan (yara must be installed; point --rules-dir at YARA-Forge rules)
python3 pymc-bot/tools/yara_scan.py --mode local-dir --dir . --rules-dir /tmp/yara-rules

# Behavioral analysis (pure stdlib; fully offline)
python3 pymc-bot/tools/behavior_scan.py --mode local-dir --dir .

# Capability-catalog stats (capabilities + generated pattern count, JSON)
python3 pymc-bot/tools/behavior_rules.py

# Test suite (no dependencies; mocked ClamAV/YARA)
python3 -m unittest discover -s pymc-bot/tests -v
```

All tools print a JSON report and use exit code `0` = pass, `1` = failures
(detections/validation), `2` = internal error. They never execute plugin
content, never install dependencies, and treat all scanned files as
untrusted bytes.
