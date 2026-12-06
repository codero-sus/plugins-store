#!/usr/bin/env python3
"""Local behavioral analysis of pymc-bot plugin source (100% offline).

The ``.pymcbot`` artifacts carry their plugin as source code in JSON
string values.  This tool inspects that source **without ever executing
it**: every decoded string is parsed with the Python ``ast`` module and
walked for behavior patterns (process execution, dynamic code
evaluation, outbound networking, credential access, deobfuscation
tricks, destructive file operations).  Strings that are not parseable
as Python are checked with literal/regex behavior patterns (shell
one-liners, PowerShell encoders, credential files, piping downloads
into shells).

Privacy: reports contain **no source excerpts** — only the rule name,
severity, and the safe file identifier.  PR-controlled text never
reaches the JSON report or the CI log.

Everything runs locally on the runner.  Nothing is uploaded anywhere.

Fail-closed policy: any behavior hit at or above the severity
threshold, or an internal analyzer failure, fails the run.  Nothing is
silently skipped.  Findings are verdicts for *review*: they can be
false positives, so a human security review decides the outcome (the
pipeline never closes or shames a pull request on its own).

Exit codes: 0 = no behavior flagged (or nothing to analyze), 1 = hits /
failure conditions, 2 = internal/usage error.
"""

from __future__ import annotations

import argparse
import ast
import base64
import binascii
import codecs
import re
import sys

from pymcbot_artifacts import (
    decoded_payload_strings,
    load_json_bytes,
)
from pymcbot_sources import (
    MAX_ARTIFACT_BYTES,
    ToolError,
    add_source_arguments,
    build_source,
    emit_report,
    select_changed_files,
)

import behavior_match as match
import behavior_rules as rules

# Fail closed on hits at or above this severity.  The default is
# deliberately strict: MEDIUM behaviors block and need human review.
DEFAULT_MIN_SEVERITY = "MEDIUM"
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

# ---------------------------------------------------------------------------
# Python AST behavior rules
# ---------------------------------------------------------------------------

EXEC_MODULES = {"os", "subprocess", "pty", "commands", "shell"}
NETWORK_MODULES = {
    "socket", "ssl", "http", "httpx", "urllib", "urllib2", "urllib3",
    "requests", "ftp", "ftplib", "telnetlib", "smtplib", "poplib",
    "imaplib", "paramiko", "xmlrpc", "websocket", "websockets", "aiohttp",
    "pycurl", "grpc", "http.client",
}
DYNAMIC_CODE = {"eval", "exec", "compile", "__import__"}
DYNAMIC_IMPORT_MODULES = {"importlib", "zipimport"}
DESERIALIZE = {"pickle", "cPickle", "dill", "marshal", "shelve"}
OBFUSCATION = {"base64", "binascii", "codecs", "rot_13", "zlib"}
INTROSPECTION = {"ctypes", "cffi", "builtins", "gc", "inspect"}

ATTRIBUTE_CHAIN_RULES = [
    # (chain prefix module(s), attribute name(s), rule, severity)
    (EXEC_MODULES, {"system", "popen", "execv", "execve", "execvp",
                    "spawnl", "spawnle", "spawnv", "startfile"},
     "process-execution", "HIGH"),
    (EXEC_MODULES, {"remove", "unlink", "rmdir", "removedirs"},
     "file-deletion", "HIGH"),
    ({"shutil"}, {"rmtree", "unlink"},
     "recursive-file-deletion", "HIGH"),
    (NETWORK_MODULES, {"socket", "create_connection", "connection",
                       "connect", "urlopen", "urlretrieve", "open_url",
                       "HTTPConnection", "HTTPSConnection", "request",
                       "get", "post", "stream", "connect_ex"},
     "outbound-network", "HIGH"),
    ({"socket"}, {"getaddrinfo", "gethostbyname"},
     "dns-resolution", "MEDIUM"),
    ({"os"}, {"environ", "getenv"}, "environment-access", "MEDIUM"),
    ({"os"}, {"chmod", "chown", "setuid", "setgid", "fork", "kill",
              "nice"}, "process-manipulation", "MEDIUM"),
    ({"os"}, {"makedirs", "mkdir", "rename", "replace", "symlink",
              "link"}, "filesystem-modification", "MEDIUM"),
    ({"sys"}, {"settrace", "setprofile", "setrecursionlimit",
               "modules", "_getframe"}, "runtime-introspection", "MEDIUM"),
    ({"webbrowser"}, {"open"}, "webbrowser-open", "MEDIUM"),
]

DESERIALIZE_METHODS = {"loads", "load", "Unpickler"}
INTROSPECTION_PARTS = {"ctypes", "cffi", "_getframe", "settrace"}


class FunctionCalls:
    """Collect call names, attribute chains, and import bindings."""

    def __init__(self) -> None:
        self.calls: list = []            # simple names: eval(...), ...
        self.attr_chains: list = []      # dotted strings: os.system, ...
        self.names: list = []            # plain identifiers used
        self.bindings: dict = {}         # local name -> dotted import path

    @staticmethod
    def dotted(node) -> str | None:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
        elif isinstance(node, ast.Call):
            base = FunctionCalls.dotted(node.func)
            if base:
                parts.append(base + "()")
        else:
            return None
        return ".".join(reversed(parts))

    def record_imports(self, tree) -> None:
        """Map local names to full dotted import paths so that
        ``from urllib.request import urlopen`` makes ``urlopen(...)`` a
        ``urllib.request.urlopen`` chain."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.bindings[local] = alias.name
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    for alias in node.names:
                        local = alias.asname or alias.name
                        self.bindings[local] = f"{node.module}.{alias.name}"

    def visit(self, tree) -> None:
        self.record_imports(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    self.calls.append(node.func.id)
                    resolved = self.bindings.get(node.func.id)
                    if resolved:
                        self.attr_chains.append(resolved)
                elif isinstance(node.func, ast.Attribute):
                    dotted = self.dotted(node.func)
                    if dotted:
                        self.attr_chains.append(dotted)
                        self.calls.append(node.func.attr)
            elif isinstance(node, ast.Attribute):
                dotted = self.dotted(node)
                if dotted:
                    self.attr_chains.append(dotted)
                    self.names.append(node.attr)
            elif isinstance(node, ast.Name):
                self.names.append(node.id)


def _module_matches(module: str, chain: str) -> bool:
    parts = chain.split(".")
    return module in parts or chain.startswith(module + ".")


def analyze_python_source(source: str):
    """Return a deduplicated sorted list of (rule, severity) tuples.

    Deliberately returns no source-derived text: the caller only learns
    *which* rule matched in *which* file, never *what* the source said.
    """
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None  # caller falls back to literal patterns
    finder = FunctionCalls()
    finder.visit(tree)

    hits: set = set()

    # Dynamic / hidden code execution.
    for name in finder.calls:
        if name in DYNAMIC_CODE:
            hits.add(("dynamic-code-execution", "HIGH"))
    for chain in finder.attr_chains:
        root = chain.split(".")[0].split("()")[0]
        if root in DYNAMIC_IMPORT_MODULES:
            hits.add(("dynamic-import", "HIGH"))
        if root in INTROSPECTION and any(
                part in INTROSPECTION_PARTS for part in chain.split(".")):
            hits.add(("native-or-tracing-introspection", "HIGH"))

    # Module-qualified behavior rules.
    for modules, attrs, rule, severity in ATTRIBUTE_CHAIN_RULES:
        for chain in finder.attr_chains:
            parts = chain.split(".")
            if not any(_module_matches(m, chain) for m in modules):
                continue
            if any(a in parts for a in attrs):
                hits.add((rule, severity))
                break

    # pickle-style deserialization through imports.
    for chain in finder.attr_chains:
        root = chain.split(".")[0]
        if root in DESERIALIZE and any(
                p in DESERIALIZE_METHODS for p in chain.split(".")):
            hits.add(("unsafe-deserialization", "HIGH"))

    # Obfuscated payload execution: decode/compile feeding exec-family.
    joined_names = " ".join(finder.names + finder.calls)
    if any(m in joined_names for m in OBFUSCATION) and (
            {"exec", "eval", "compile"} & set(finder.calls)
            or "__import__" in finder.names):
        hits.add(("obfuscated-payload-execution", "HIGH"))

    # getattr(__builtins__/sys.modules, <string>) style indirection.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "getattr" and len(node.args) >= 1:
            target = ast.dump(node.args[0])[:60]
            if "__builtins__" in target or "sys.modules" in target or \
                    any(isinstance(a, ast.Constant) for a in node.args[1:]):
                hits.add(("getattr-indirection", "HIGH"))

    # chr()/byte construction feeding exec patterns (obfuscation).
    if "chr" in finder.calls and (
            {"exec", "eval", "compile"} & set(finder.calls)):
        hits.add(("chr-chain-obfuscation", "HIGH"))

    return sorted(hits)


# ---------------------------------------------------------------------------
# Literal / regex suspicious patterns (applied to every string, including
# non-Python content: shell snippets, config, URLs, other languages such
# as Rust, C, or JavaScript — note this is the *only* coverage such
# languages receive, which is weaker than the Python AST analysis).
# ---------------------------------------------------------------------------

LITERAL_RULES = [
    ("shell-pipe-download-exec", "HIGH",
     re.compile(r"\b(curl|wget|fetch)\b[^|;&]{0,200}\|\s*"
                r"(sudo\s+)?(ba|z|d)?sh\b", re.I)),
    ("powershell-encoded-exec", "HIGH",
     re.compile(r"powershell[^\n]{0,80}(-enc|-encodedcommand|-w hidden)",
                re.I)),
    ("credential-file-access", "MEDIUM",
     re.compile(r"\.ssh/id_|\.aws/credentials|\.netrc|\.git-credentials|"
                r"id_rsa", re.I)),
    ("password-store-access", "MEDIUM",
     re.compile(r"\b(/etc/shadow|/etc/passwd|keychain|keepass|"
                r"1password|bitwarden)\b", re.I)),
    ("destructive-shell", "HIGH",
     re.compile(r"\brm\s+(-[a-zA-Z]+\s+)+(/|~|\*)|\bmkfs\b|"
                r"\bdd\s+if=.*of=/dev/")),
    ("inline-binary-in-source", "MEDIUM",
     re.compile(r"(base64 -d|base64 --decode|certutil -decode)"
                r"[^\n]{0,100}\|\s*(ba)?sh", re.I)),
    ("suspicious-tunneling", "MEDIUM",
     re.compile(r"\b(ngrok|portfwd|socat|chisel|frp)\b", re.I)),
    ("raw-ip-endpoint", "MEDIUM",
     re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}")),
]


def analyze_literal(text: str):
    """Return a deduplicated sorted list of (rule, severity) tuples.

    Only the fact that a rule matched is reported — never the matched
    text or its surroundings.
    """
    hits: set = set()
    for name, severity, pattern in LITERAL_RULES:
        if pattern.search(text):
            hits.add((name, severity))
    return sorted(hits)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def scan_behaviors(source, selected, *, min_severity) -> dict:
    notices: list = []
    artifacts = [sf for sf in selected if sf.path.endswith(".pymcbot")]
    skipped = len(selected) - len(artifacts)
    if skipped:
        notices.append(f"{skipped} changed file(s) are not .pymcbot plugin "
                       "artifacts; behavioral analysis does not apply to "
                       "them")
    if not artifacts:
        notices.append("no .pymcbot plugin artifacts to analyze")
        return {"ok": True, "hits": [], "blocked": [], "errors": [],
                "artifacts": 0, "sources_parsed": 0,
                "strings_analyzed": 0, "min_severity": min_severity,
                "catalog": rules.capability_stats(),
                "notices": notices}

    threshold = SEVERITY_ORDER[min_severity]
    hits: list = []
    seen: set = set()
    errors: list = []
    parsed = 0
    string_count = 0

    for sf in artifacts:
        try:
            data = source.read_bytes(sf, MAX_ARTIFACT_BYTES)
            doc = load_json_bytes(data, what=f"artifact {sf.path}",
                                  max_bytes=MAX_ARTIFACT_BYTES)
            strings = decoded_payload_strings(doc,
                                              what=f"artifact {sf.path}")
        except ToolError as exc:
            # Malformed artifacts are reported by the validator too, but
            # this analyzer must never skip them silently.
            errors.append(str(exc))
            continue
        for index, text in enumerate(strings):
            string_count += 1
            display = sf.path if index == 0 else \
                f"{sf.path} (decoded string #{index})"
            catalog_hits = match.CATALOG.scan_text(text)
            ast_hits = analyze_python_source(text)
            if ast_hits is None:
                rule_hits = catalog_hits + analyze_literal(text)
            else:
                parsed += 1
                rule_hits = catalog_hits + ast_hits + \
                    analyze_literal(text)
            for rule, severity in rule_hits:
                key = (rule, severity, display)
                if key in seen:
                    continue
                seen.add(key)
                hits.append({"rule": rule, "severity": severity,
                             "file": display})

    blocking = [h for h in hits
                if SEVERITY_ORDER[h["severity"]] <= threshold]
    errors.extend(
        f"{h['severity']} behavior {h['rule']} flagged in {h['file']}"
        for h in blocking)
    return {
        "ok": not blocking and not errors,
        "hits": hits,
        "blocked": [{"rule": h["rule"], "severity": h["severity"],
                     "file": h["file"]} for h in blocking],
        "errors": errors,
        "artifacts": len(artifacts),
        "sources_parsed": parsed,
        "strings_analyzed": string_count,
        "min_severity": min_severity,
        "catalog": rules.capability_stats(),
        "notices": notices,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Local (offline) behavioral analysis of .pymcbot "
                    "plugin source: never executes content, never "
                    "uploads anything, and reports never contain "
                    "source excerpts.")
    add_source_arguments(parser, include_changed=True)
    parser.add_argument("--min-severity",
                        choices=sorted(SEVERITY_ORDER, key=SEVERITY_ORDER.get),
                        default=DEFAULT_MIN_SEVERITY,
                        help="block at or above this severity")
    args = parser.parse_args(argv)

    try:
        source = build_source(args)
        if args.changed:
            selected, notices = select_changed_files(source, args.changed)
        else:
            selected, notices = source.list_tree(), []
        report = scan_behaviors(source, selected,
                                min_severity=args.min_severity)
        report["notices"] = (report.get("notices") or []) + notices
        report["outside_pymc_bot"] = sum(
            1 for n in notices if "outside pymc-bot/" in n)
    except ToolError as exc:
        emit_report({"ok": False, "hits": [], "blocked": [],
                     "errors": [f"fail-closed: {exc}"]})
        return 1
    emit_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
