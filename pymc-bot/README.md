# pymc-bot plugins

This directory is the **only** directory in `plugins-store` governed by a
plugin submission format and automated antivirus checks. Everything below
applies exclusively to `pymc-bot/` — no other application directory in
this repository has any requirements imposed by it, and pull requests
that do not touch `pymc-bot/` are **not blocked** by its checks.

> **A clean scan does not prove safety.** ClamAV and VirusTotal catch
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

## 6. CI checks (`.github/workflows/pymc-bot-check.yml`)

The workflow runs on every pull request (so it can be a required check)
but does real work **only when the PR changes files under `pymc-bot/`**;
otherwise it exits successfully without scanning anything.

| Step | What it does |
| ---- | ------------ |
| Test suite | Runs the `unittest` suite in `pymc-bot/tests/` (harmless fixtures, mocked ClamAV/YARA/VirusTotal). |
| Format validation | Validates the **entire `pymc-bot/` tree at the PR head** (not just changed files). |
| ClamAV | Updates signatures with `freshclam` (must succeed — no stale signatures; the auto-started `clamav-freshclam` daemon is stopped first so it cannot lock the log), then scans **all changed `pymc-bot/` files plus every decoded string inside changed `.pymcbot` artifacts** with `--alert-encrypted` and hard bounds (`--max-scantime`, `--max-filesize`, `--max-files`, `--max-recursion`, step-level timeouts, file-count and byte caps). |
| YARA | Downloads the quality-filtered **YARA-Forge `core`** community rules pack (pinned to the immutable release tag `20261129` of `YARAHQ/yara-forge`; bump the pin deliberately, with review) and scans the same staged raw files and decoded `.pymcbot` strings offline, with a `yara --timeout` bound. Catches obfuscated scripts, webshells, and malware-family patterns that signature AV misses. **Any rule match is a blocking detection** — there is deliberately no rule allowlisting, so a false positive is resolved by maintainer review, never by silence. |
| VirusTotal | For each changed `.pymcbot` artifact **and each decoded source string inside it**: query by SHA-256 first; if unknown (or no engine verdict yet), upload and poll until the analysis completes. |

Fail-closed rule: any detection (ClamAV or YARA), missing API key,
authentication error, quota/rate limit, unexpected response, network
error, missing/invalid YARA rules, timeout, or an analysis that does not
complete in time **fails the check**. Nothing is silently skipped.

### End-to-end verification (2026-11-29, observed on CI)

A harmless JSON fixture PR was used to exercise the pipeline on real
runners (results from the `pull_request_target` run on the hardened
workflow): format validation ✅, `freshclam` signature update ✅ (after
stopping the auto-started `clamav-freshclam` daemon that locks the shared
log), YARA rules download + scan of raw and decoded content ✅ clean,
ClamAV scan of raw and decoded content ✅ clean, VirusTotal step
**failed closed with "missing VirusTotal API key"** because the
`VIRUSTOTAL_API_KEY` repository secret was not configured — the expected
fail-closed behavior, with no secret value ever exposed. Pass-through
was verified separately: a PR touching only files outside `pymc-bot/`
passed in ~9 s with every scan step skipped.

### Security model

- The workflow uses `pull_request_target` to reach the VirusTotal
  secret, so it runs **only trusted base-branch code**: it checks out the
  base commit and *never* checks out the PR head.
- The exact PR head commit is fetched as Git objects (`refs/pull/N/head`)
  and read with `git ls-tree` / `git cat-file` as **inert data**. The
  fetched SHA must equal the event's head SHA or the job fails. PR
  content is never executed, installed, or run.
- The job has `permissions: contents: read`, actions are pinned by full
  commit SHA, and `persist-credentials: false` keeps the token out of git
  config.
- The `VIRUSTOTAL_API_KEY` secret is passed to exactly one step as an
  environment variable and is never printed or logged.

### Privacy: what is (and is never) sent to VirusTotal

**Uploaded/queried:** only the public pull request's `.pymcbot` plugin
artifacts and the decoded string payloads inside them — content that is
already public in the PR.

**Never uploaded:** private files, logs, training data, process
information, environment variables, other repositories, or anything
outside the changed `pymc-bot/` artifacts. Only files explicitly selected
for scanning (bounded counts/sizes) are ever considered.

> **VirusTotal retention & sharing disclosure:** content submitted to
> VirusTotal may be **retained indefinitely and shared publicly** with
> VirusTotal users, security researchers, and antivirus vendors under
> VirusTotal's [Terms of Service](https://docs.virustotal.com/docs/terms-of-service).
> Submitting plugin artifacts and decoded source makes that content
> broadly available. Hash lookups of content already known to VirusTotal
> do not re-upload anything. Do not put anything in a plugin you would
> not want publicly distributed.

## 7. Repository setup (required once)

1. **Create a VirusTotal API key** — request a free API key at
   <https://developers.virustotal.com/reference/getting-started>.
2. **Store it as a repository secret:**

   ```sh
   gh secret set VIRUSTOTAL_API_KEY --repo codero-sus/plugins-store
   ```

   (or via *Settings → Secrets and variables → Actions → New repository
   secret*). The key is stored encrypted and masked in logs; the tooling
   only reads it from the `VIRUSTOTAL_API_KEY` environment variable and
   never prints it.
3. Without the secret, any PR that touches `pymc-bot/` **fails** the
   VirusTotal step (fail closed). PRs that do not touch `pymc-bot/` are
   unaffected.

## 8. Making the check required (branch protection / ruleset)

The workflow runs on **every** pull request, so the check always reports
a status and can be made required with no path filters (a path-filtered
required check would leave unmatched PRs mergeable forever):

1. **Settings → Rules → Rulesets → New ruleset → "Require a pull request
   before merging"** (or classic *Settings → Branches → Branch protection
   rules*) targeting the default branch (`main`).
2. Enable **Require status checks to pass before merging**, and add:

   ```
   pymc-bot plugin checks / pymc-bot format validation & antivirus checks
   ```

   (the workflow name `/` job name as it appears on the PR Checks page).
   The underlying required-check *context* is the job name
   `pymc-bot format validation & antivirus checks` — use exactly that
   string when configuring via the REST API.
3. Recommended companions: **Require a pull request before merging**
   (≥1 approval), **block force pushes and deletions**, and optionally a
   `CODEOWNERS` entry such as `pymc-bot/ @codero-sus` so submissions need
   an owner review.

With this in place: PRs touching `pymc-bot/` must pass validation,
ClamAV, and VirusTotal; PRs touching only other directories still run the
workflow but pass immediately (nothing is scanned, no secret is touched).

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

# VirusTotal check
VIRUSTOTAL_API_KEY=… python3 pymc-bot/tools/virustotal_scan.py --mode local-dir --dir .

# Test suite (no dependencies; mocked ClamAV/YARA/VirusTotal)
python3 -m unittest discover -s pymc-bot/tests -v
```

All tools print a JSON report and use exit code `0` = pass, `1` = failures
(detections/validation), `2` = internal error. They never execute plugin
content, never install dependencies, and treat all scanned files as
untrusted bytes.
