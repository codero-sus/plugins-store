#!/usr/bin/env python3
"""Curated capability catalog and deterministic pattern-space generator.

The catalog defines *capabilities* — concrete dangerous APIs, tools,
artifacts, and behaviors — each with a severity level (``HIGH``,
``MEDIUM``, ``LOW``).  The generator deterministically expands every
capability into its concrete textual detection space: direct/quoted
forms, whitespace and path variants, case renderings, and encoded forms
(hex, base64, url-safe base64, ROT13).  The expansion currently yields
**over 300,000 distinct detection patterns**.

The scanner detects the entire generated space without listing literals:
it matches *form classes* structurally (chain extraction, import /
getattr / dynamic-import parsing, token + phrase regexes) over the
input *and* over decoded variants of it, with case-insensitive
normalized lookups — every pattern the generator emits is covered by
exactly one of those form-class matchers.

Severity semantics:
- ``HIGH``   — clearly dangerous capability (execution, exfiltration,
  credential theft, destructive operations).
- ``MEDIUM`` — needs review (reconnaissance with abuse potential,
  environment access, dynamic imports, remote services).
- ``LOW``    — informational (fingerprinting, screen/clipboard/audio
  access, host discovery).  LOW never blocks on its own at the default
  threshold; it is reported for the human reviewer.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import itertools
import re

HIGH = "HIGH"
MEDIUM = "MEDIUM"
LOW = "LOW"
SEVERITIES = (HIGH, MEDIUM, LOW)

# ---------------------------------------------------------------------------
# Curated seeds
# ---------------------------------------------------------------------------

# module -> (default severity, [attributes])
PYTHON_APIS = {
    "os": (HIGH, [
        "system", "popen", "execv", "execve", "execvp", "execvpe",
        "spawnl", "spawnle", "spawnv", "spawnve", "spawnvp", "startfile",
        "kill", "killpg", "remove", "removedirs", "rmdir", "unlink",
        "rename", "replace", "symlink", "link", "chmod", "chown",
        "lchown", "setuid", "setgid", "seteuid", "setegid", "setreuid",
        "setregid", "fork", "forkpty", "mknod", "mkfifo", "umask",
        "putenv", "environ", "getenv",
    ]),
    "subprocess": (HIGH, [
        "run", "call", "check_call", "check_output", "Popen",
        "getoutput", "getstatusoutput",
    ]),
    "commands": (HIGH, ["getoutput", "getstatusoutput"]),
    "shutil": (HIGH, ["rmtree", "unlink", "move", "chown"]),
    "pty": (HIGH, ["spawn", "openpty"]),
    "socket": (HIGH, [
        "socket", "create_connection", "connect_ex", "socketpair",
        "getaddrinfo", "gethostbyname", "gethostbyname2",
        "gethostbyname_ex",
    ]),
    "ssl": (MEDIUM, ["_create_unverified_context", "wrap_socket"]),
    "urllib.request": (HIGH, [
        "urlopen", "urlretrieve", "Request", "build_opener",
        "install_opener", "ProxyHandler",
    ]),
    "http.client": (HIGH, ["HTTPConnection", "HTTPSConnection"]),
    "requests": (HIGH, [
        "get", "post", "put", "patch", "delete", "head", "options",
        "request", "Session",
    ]),
    "httpx": (HIGH, [
        "get", "post", "put", "patch", "delete", "head", "options",
        "request", "Client",
    ]),
    "aiohttp": (HIGH, ["ClientSession", "request", "ws_connect"]),
    "websockets": (HIGH, ["connect", "serve"]),
    "websocket": (HIGH, ["create_connection", "WebSocket"]),
    "telnetlib": (HIGH, ["Telnet"]),
    "ftplib": (HIGH, ["FTP", "FTP_TLS"]),
    "smtplib": (HIGH, ["SMTP", "SMTP_SSL", "sendmail", "send_message"]),
    "poplib": (HIGH, ["POP3", "POP3_SSL"]),
    "imaplib": (HIGH, ["IMAP4", "IMAP4_SSL"]),
    "xmlrpc.client": (HIGH, ["ServerProxy"]),
    "pycurl": (HIGH, ["Curl"]),
    "grpc": (MEDIUM, ["insecure_channel"]),
    "paramiko": (HIGH, [
        "SSHClient", "Transport", "SFTPClient", "AutoAddPolicy",
    ]),
    "pickle": (HIGH, ["load", "loads", "Unpickler"]),
    "cPickle": (HIGH, ["load", "loads", "Unpickler"]),
    "dill": (HIGH, ["load", "loads"]),
    "marshal": (HIGH, ["load", "loads"]),
    "shelve": (HIGH, ["open"]),
    "importlib": (HIGH, ["import_module", "reload"]),
    "zipimport": (HIGH, ["zipimporter"]),
    "builtins": (HIGH, ["eval", "exec", "compile", "__import__"]),
    "ctypes": (HIGH, [
        "CDLL", "PyDLL", "WinDLL", "OleDLL", "cdll", "windll", "oledll",
        "pythonapi", "memmove", "cast", "pointer", "c_void_p",
        "c_char_p", "WINFUNCTYPE", "CFUNCTYPE",
    ]),
    "cffi": (HIGH, ["FFI", "dlopen"]),
    "sys": (MEDIUM, ["settrace", "setprofile", "_getframe"]),
    "gc": (LOW, ["get_objects", "get_referrers"]),
    "winreg": (MEDIUM, [
        "OpenKey", "CreateKey", "DeleteKey", "DeleteValue", "SetValue",
        "SetValueEx", "QueryValueEx", "ConnectRegistry",
    ]),
    "win32api": (HIGH, ["ShellExecute", "WinExec"]),
    "win32com.client": (MEDIUM, ["Dispatch", "DispatchEx", "GetObject"]),
    "win32process": (HIGH, ["CreateProcess"]),
    "pythoncom": (HIGH, ["CoCreateInstance"]),
    "wmi": (MEDIUM, ["WMI"]),
    "multiprocessing": (MEDIUM, ["Process", "Pool"]),
    "socketserver": (MEDIUM, ["TCPServer", "UDPServer",
                              "ThreadingTCPServer"]),
    "asyncio": (MEDIUM, [
        "open_connection", "start_server", "create_subprocess_shell",
        "create_subprocess_exec",
    ]),
    "webbrowser": (LOW, ["open", "open_new", "open_new_tab"]),
    "selenium": (MEDIUM, ["webdriver"]),
    "playwright": (MEDIUM, ["sync_playwright", "async_playwright"]),
    "pyautogui": (LOW, [
        "screenshot", "position", "size", "typewrite", "write", "press",
        "hotkey", "keyDown", "keyUp", "moveTo", "dragTo", "click",
        "rightClick", "doubleClick", "scroll",
    ]),
    "pyperclip": (LOW, ["copy", "paste"]),
    "ImageGrab": (LOW, ["grab"]),
    "mss": (LOW, ["mss"]),
    "pyaudio": (LOW, ["PyAudio", "open"]),
    "sounddevice": (LOW, ["rec", "InputStream"]),
    "keyring": (MEDIUM, ["get_password", "set_password",
                         "delete_password"]),
    "getpass": (LOW, ["getuser", "getpass"]),
    "pwd": (LOW, ["getpwall", "getpwnam", "getpwuid"]),
    "spwd": (MEDIUM, ["getspnam", "getspall"]),
    "psutil": (LOW, ["process_iter", "net_connections", "users",
                     "win_service_iter"]),
    "uuid": (LOW, ["getnode", "uuid1"]),
    "platform": (LOW, ["node", "mac_ver", "win32_ver", "java_ver",
                       "uname"]),
}

# Per-attribute severity overrides: {(module, attr): severity}
OVERRIDES = {
    ("os", "environ"): MEDIUM,
    ("os", "getenv"): MEDIUM,
    ("shutil", "move"): MEDIUM,
    ("shutil", "chown"): MEDIUM,
    ("socket", "getaddrinfo"): MEDIUM,
    ("socket", "gethostbyname"): MEDIUM,
    ("socket", "gethostbyname2"): MEDIUM,
    ("socket", "gethostbyname_ex"): MEDIUM,
    ("paramiko", "AutoAddPolicy"): MEDIUM,
    ("winreg", "CreateKey"): HIGH,
    ("winreg", "DeleteKey"): HIGH,
    ("winreg", "DeleteValue"): HIGH,
    ("winreg", "SetValue"): HIGH,
    ("winreg", "SetValueEx"): HIGH,
    ("winreg", "ConnectRegistry"): HIGH,
    ("asyncio", "create_subprocess_shell"): HIGH,
    ("asyncio", "create_subprocess_exec"): HIGH,
}

# (token, severity, [phrases]; empty phrase list = token-only signature)
SHELL_TOOLS = [
    ("certutil", HIGH, ["-decode", "-urlcache", "-verifyctl",
                        "-addstore", "-delstore", "-backup",
                        "-restore"]),
    ("bitsadmin", HIGH, ["/transfer", "/create", "/resume",
                         "/setnotifycmdline"]),
    ("schtasks", MEDIUM, ["/create", "/run", "/delete", "/change"]),
    ("reg", MEDIUM, ["add", "delete", "import", "export", "load",
                     "save", "query"]),
    ("sc", MEDIUM, ["create", "config", "delete", "start", "stop"]),
    ("wmic", HIGH, ["process call create", "shadowcopy delete",
                    "startup get"]),
    ("msiexec", HIGH, ["/i http", "/package http", "/q /i"]),
    ("mshta", HIGH, ["vbscript:", "javascript:", "http"]),
    ("rundll32", HIGH, ["javascript:", "url.dll", "shell32.dll"]),
    ("regsvr32", HIGH, ["/i:http", "scrobj", "/s /i"]),
    ("powershell", HIGH, ["-enc", "-encodedcommand", "-w hidden",
                          "-nop", "-exec bypass", "invoke-expression",
                          "iex", "downloadstring", "frombase64string",
                          "start-process"]),
    ("ncat", HIGH, ["-e", "--sh-exec"]),
    ("nc", HIGH, ["-e"]),
    ("netcat", HIGH, ["-e"]),
    ("socat", HIGH, ["exec", "pty"]),
    ("chisel", HIGH, ["client", "server", "socks"]),
    ("ngrok", MEDIUM, ["tcp", "http", "start"]),
    ("plink", HIGH, ["-pw", "-batch"]),
    ("psexec", HIGH, ["-accepteula"]),
    ("secretsdump", HIGH, []),
    ("wmiexec", HIGH, []),
    ("smbexec", HIGH, []),
    ("atexec", HIGH, []),
    ("getst", HIGH, []),
    ("getuserspns", HIGH, []),
    ("getnpusers", HIGH, []),
    ("addcomputer", HIGH, []),
    ("mimikatz", HIGH, ["sekurlsa", "lsadump"]),
    ("lazagne", HIGH, []),
    ("net user", HIGH, ["/add"]),
    ("net localgroup", HIGH, []),
    ("netsh", HIGH, ["portproxy", "advfirewall"]),
    ("taskkill", MEDIUM, ["/f"]),
    ("vssadmin", HIGH, ["delete shadows", "resize shadowstorage"]),
    ("wevtutil", HIGH, ["cl", "clear-log"]),
    ("fsutil", MEDIUM, ["usn deletejournal"]),
    ("cipher", LOW, ["/w"]),
    ("diskpart", HIGH, ["clean"]),
    ("attrib", MEDIUM, ["+h"]),
    ("icacls", MEDIUM, ["/grant"]),
    ("takeown", MEDIUM, ["/f"]),
    ("base64", MEDIUM, ["-d", "--decode"]),
    ("openssl", MEDIUM, ["s_client", "enc"]),
    ("ssh", MEDIUM, ["-L", "-R", "-D"]),
    ("tftp", HIGH, ["get"]),
    ("nmap", MEDIUM, ["-sS", "-sV", "-p-", "--script"]),
    ("hydra", HIGH, []),
    ("john", LOW, ["--wordlist", "--rules"]),
    ("hashcat", HIGH, []),
    ("sqlmap", HIGH, []),
    ("tcpdump", MEDIUM, ["-i", "-w"]),
    ("tshark", MEDIUM, ["-i", "-w"]),
    ("ettercap", MEDIUM, ["-T", "-M"]),
    ("gcc", MEDIUM, []),
    ("g++", MEDIUM, []),
    ("clang", MEDIUM, []),
    ("tcc", MEDIUM, []),
    ("nasm", MEDIUM, []),
    ("objdump", MEDIUM, []),
    ("gdb", MEDIUM, []),
    ("nslookup", MEDIUM, []),
    ("dig", LOW, ["+short"]),
    ("curl", MEDIUM, ["--data-binary", "-d @", "-T", "--upload-file",
                      "-o /dev/stdout"]),
    ("wget", MEDIUM, ["--post-file"]),
    ("kubectl", MEDIUM, ["exec", "port-forward"]),
    ("docker", MEDIUM, ["exec", "run --privileged"]),
    ("crontab", HIGH, ["@reboot"]),
    ("launchctl", MEDIUM, ["load", "bootstrap"]),
    ("osascript", HIGH, ["do shell script"]),
    ("defaults", LOW, ["write com.apple"]),
]

# (name, severity, kind) — kind: exe / cred / recon / path
ARTIFACTS = [
    ("cmd.exe", MEDIUM, "exe"),
    ("powershell.exe", HIGH, "exe"),
    ("pwsh.exe", MEDIUM, "exe"),
    ("wscript.exe", HIGH, "exe"),
    ("cscript.exe", HIGH, "exe"),
    ("mshta.exe", HIGH, "exe"),
    ("rundll32.exe", HIGH, "exe"),
    ("regsvr32.exe", HIGH, "exe"),
    ("msiexec.exe", MEDIUM, "exe"),
    ("schtasks.exe", MEDIUM, "exe"),
    ("bitsadmin.exe", HIGH, "exe"),
    ("certutil.exe", HIGH, "exe"),
    ("mimikatz.exe", HIGH, "exe"),
    ("procdump.exe", HIGH, "exe"),
    ("lsass", HIGH, "path"),
    ("lsass.dmp", HIGH, "path"),
    ("ntds.dit", HIGH, "path"),
    ("windows/system32/config/sam", HIGH, "path"),
    ("volume shadow copy", HIGH, "path"),
    ("id_rsa", MEDIUM, "cred"),
    ("id_ed25519", MEDIUM, "cred"),
    ("id_ecdsa", MEDIUM, "cred"),
    ("authorized_keys", MEDIUM, "cred"),
    (".ssh", MEDIUM, "cred"),
    (".aws/credentials", HIGH, "cred"),
    (".netrc", MEDIUM, "cred"),
    (".git-credentials", MEDIUM, "cred"),
    (".gnupg", MEDIUM, "cred"),
    (".kdbx", MEDIUM, "cred"),
    ("keepass", MEDIUM, "cred"),
    ("1password", MEDIUM, "cred"),
    ("bitwarden", MEDIUM, "cred"),
    ("lastpass", MEDIUM, "cred"),
    ("dashlane", MEDIUM, "cred"),
    ("keychain", MEDIUM, "cred"),
    ("wallet.dat", HIGH, "cred"),
    ("keystore.jks", MEDIUM, "cred"),
    (".p12", MEDIUM, "cred"),
    (".pfx", MEDIUM, "cred"),
    ("secret_key", MEDIUM, "cred"),
    ("begin private key", MEDIUM, "cred"),
    ("begin rsa private key", MEDIUM, "cred"),
    ("begin openssh private key", MEDIUM, "cred"),
    ("aws_secret_access_key", HIGH, "cred"),
    ("_authtoken", MEDIUM, "cred"),
    (".npmrc", MEDIUM, "cred"),
    (".pypirc", MEDIUM, "cred"),
    (".dockercfg", MEDIUM, "cred"),
    ("dockercfg", MEDIUM, "cred"),
    ("/etc/shadow", HIGH, "path"),
    ("/etc/passwd", LOW, "path"),
    ("/etc/sudoers", HIGH, "path"),
    ("whoami", LOW, "recon"),
    ("hostname", LOW, "recon"),
    ("uname", LOW, "recon"),
    ("systeminfo", LOW, "recon"),
    ("lsb_release", LOW, "recon"),
    ("ipconfig", LOW, "recon"),
    ("ifconfig", LOW, "recon"),
    ("arp -a", LOW, "recon"),
    ("netstat", LOW, "recon"),
    ("tasklist", LOW, "recon"),
    ("quser", LOW, "recon"),
    ("qwinsta", LOW, "recon"),
    ("dmidecode", LOW, "recon"),
    ("route print", LOW, "recon"),
]

# (phrase, severity, slug) — network / exfiltration endpoints
NET_PHRASES = [
    ("webhook.site", MEDIUM, "webhook-site"),
    ("pastebin.com/raw", MEDIUM, "pastebin"),
    ("transfer.sh", MEDIUM, "transfer-sh"),
    ("file.io", MEDIUM, "file-io"),
    ("anonfiles", MEDIUM, "anonfiles"),
    ("gofile.io", MEDIUM, "gofile"),
    ("trycloudflare.com", MEDIUM, "trycloudflare"),
    ("serveo", MEDIUM, "serveo"),
    ("localtunnel", MEDIUM, "localtunnel"),
    ("ifconfig.me", LOW, "ifconfig-me"),
    ("api.ipify.org", LOW, "ipify"),
    ("checkip.amazonaws.com", LOW, "checkip"),
    ("ntfy.sh", MEDIUM, "ntfy"),
    ("discord.com/api/webhooks", HIGH, "discord-webhook"),
    ("api.telegram.org", MEDIUM, "telegram"),
    ("paste.ee", MEDIUM, "pasteee"),
    ("hastebin", MEDIUM, "hastebin"),
    ("termbin", MEDIUM, "termbin"),
    ("ghostbin", MEDIUM, "ghostbin"),
]

# (phrase, severity, slug) — persistence locations
PERSIST_PHRASES = [
    ("currentversion\\run", HIGH, "run-key"),
    ("currentversion\\runonce", HIGH, "runonce-key"),
    ("/etc/cron", MEDIUM, "cron"),
    ("launchd plist", MEDIUM, "launchd"),
    ("startup folder", MEDIUM, "startup-folder"),
    ("logon script", MEDIUM, "logon-script"),
]

# Expansion knobs (deterministic).
PREFIXES = (
    "", "C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\",
    "C:\\Program Files\\", "C:\\Windows\\", "%SystemRoot%\\",
    "C:\\Users\\Public\\", "C:\\Temp\\", "%TEMP%\\",
    "/usr/bin/", "/usr/local/bin/", "/bin/", "/sbin/", "/opt/", "./",
)
EXE_PREFIXES = (
    "", "C:\\Windows\\System32\\", "C:\\Windows\\SysWOW64\\",
    "C:\\Program Files\\", "%SystemRoot%\\System32\\", "system32\\",
)
NET_PREFIXES = ("", "https://", "http://")
PERSIST_PREFIXES = (
    "", "software\\microsoft\\",
    "hkey_current_user\\software\\microsoft\\",
)
QUOTES = ("'", '"')
CASE_CAP = 32


# ---------------------------------------------------------------------------
# Encoding helpers (shared semantics with the scanner's decode path)
# ---------------------------------------------------------------------------

def rot13(text: str) -> str:
    return codecs.encode(text, "rot13")


def hex_encode(text: str) -> str:
    return text.encode("utf-8").hex()


def b64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def urlb64_encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


ENCODERS = {
    "hex": hex_encode,
    "b64": b64_encode,
    "urlb64": urlb64_encode,
    "rot13": rot13,
}


# ---------------------------------------------------------------------------
# Iterators over the curated catalog
# ---------------------------------------------------------------------------

def iter_python_apis():
    """Yield (module, attribute, severity) for every catalog API."""
    for module, (default_sev, attrs) in PYTHON_APIS.items():
        for attr in attrs:
            yield module, attr, OVERRIDES.get((module, attr), default_sev)


def iter_shell_tools():
    """Yield (token, severity, phrases) for every catalog tool."""
    for token, severity, phrases in SHELL_TOOLS:
        yield token, severity, phrases


def iter_artifacts():
    """Yield (name, severity, kind) for every catalog artifact."""
    for name, severity, kind in ARTIFACTS:
        yield name, severity, kind


def iter_net_phrases():
    for phrase, severity, slug in NET_PHRASES:
        yield phrase, severity, slug


def iter_persist_phrases():
    for phrase, severity, slug in PERSIST_PHRASES:
        yield phrase, severity, slug


def _rule_id(kind: str, *parts: str) -> str:
    return ".".join((kind, *parts))


def iter_capabilities():
    """Yield (rule_id, severity) for every catalog capability."""
    for module, attr, severity in iter_python_apis():
        yield _rule_id("api", module, attr), severity
    for token, severity, _phrases in iter_shell_tools():
        yield _rule_id("tool", token), severity
    for name, severity, kind in iter_artifacts():
        yield _rule_id(kind, name), severity
    for _phrase, severity, slug in iter_net_phrases():
        yield _rule_id("net", slug), severity
    for _phrase, severity, slug in iter_persist_phrases():
        yield _rule_id("persist", slug), severity


def iter_cores():
    """Yield (core_text, rule_id, severity) — the minimal detectable text
    for each capability.

    The scanner matches these *cores* case-insensitively with word
    boundaries rather than listing every generated pattern: prefixes,
    quotes, path decorations, and case renderings only ever add
    characters *around* a core, so a bounded core match covers every
    prefixed/quoted/case-expanded pattern in the generated space, and
    the encoded forms are covered by decoding before re-scanning.
    """
    for module, attr, severity in iter_python_apis():
        yield f"{module}.{attr}", _rule_id("api", module, attr), severity
    for token, severity, _phrases in iter_shell_tools():
        yield token, _rule_id("tool", token), severity
    for name, severity, kind in iter_artifacts():
        yield name, _rule_id(kind, name), severity
    for phrase, severity, slug in iter_net_phrases():
        yield phrase, _rule_id("net", slug), severity
    for phrase, severity, slug in iter_persist_phrases():
        yield phrase, _rule_id("persist", slug), severity


# ---------------------------------------------------------------------------
# Deterministic pattern-space expansion
# ---------------------------------------------------------------------------

def _case_variants(phrase: str, cap: int = CASE_CAP):
    """Deterministic case renderings of a phrase (bounded at `cap`)."""
    pools = []
    for word in phrase.split(" "):
        seen = []
        candidates = (
            word.lower(),
            word.upper(),
            word.title(),
            word[:1].upper() + word[1:].lower(),
            word[:1].lower() + word[1:].upper(),
            "".join(c.upper() if i % 2 else c.lower()
                    for i, c in enumerate(word)),
        )
        for candidate in candidates:
            if candidate and candidate not in seen:
                seen.append(candidate)
        pools.append(seen or [word])
    combos = itertools.product(*pools)
    return [" ".join(combo) for combo in
            itertools.islice(combos, cap)]


def _wraps_and_encodings(base: str):
    """Concrete patterns for one base form: bare, quoted, encoded,
    quoted-encoded (deterministic order, 9 forms)."""
    out = [base]
    for quote in QUOTES:
        out.append(quote + base + quote)
    for encode in ENCODERS.values():
        out.append(encode(base))
    for quote in QUOTES:
        out.append(quote + b64_encode(base) + quote)
    return out


def expand_patterns():
    """Deterministically expand the catalog into concrete detection
    patterns.  Returns a sorted tuple of (pattern, rule_id, severity)
    with > 300,000 distinct entries."""
    patterns: set = set()
    for module, attr, severity in iter_python_apis():
        chain = f"{module}.{attr}"
        rule = _rule_id("api", module, attr)
        for form in (
            chain,
            f"{chain}(",
            f"{chain} (",
            f"from {module} import {attr}",
            f"getattr({module},'{attr}')",
            f'getattr({module},"{attr}")',
            f"__import__('{module}').{attr}",
            f'__import__("{module}").{attr}',
            f"importlib.import_module('{module}').{attr}",
            f'importlib.import_module("{module}").{attr}',
            f'"{chain}"',
            f"'{chain}'",
            rot13(chain),
            hex_encode(chain),
            b64_encode(chain),
            urlb64_encode(chain),
            b64_encode(f"{chain}("),
        ):
            patterns.add((form, rule, severity))
    for token, severity, phrases in iter_shell_tools():
        rule = _rule_id("tool", token)
        if phrases:
            for phrase in phrases:
                full = f"{token} {phrase}"
                for case in _case_variants(full):
                    for prefix in PREFIXES:
                        base = prefix + case
                        for pattern in _wraps_and_encodings(base):
                            patterns.add((pattern, rule, severity))
        else:
            for case in _case_variants(token):
                for prefix in PREFIXES:
                    base = prefix + case
                    for pattern in _wraps_and_encodings(base):
                        patterns.add((pattern, rule, severity))
    for name, severity, kind in iter_artifacts():
        rule = _rule_id(kind, name)
        prefixes = EXE_PREFIXES if name.endswith(".exe") else ("",)
        for case in _case_variants(name, cap=8):
            for prefix in prefixes:
                base = prefix + case
                for pattern in _wraps_and_encodings(base):
                    patterns.add((pattern, rule, severity))
    for phrase, severity, slug in iter_net_phrases():
        rule = _rule_id("net", slug)
        for case in _case_variants(phrase, cap=8):
            for prefix in NET_PREFIXES:
                base = prefix + case
                for pattern in _wraps_and_encodings(base):
                    patterns.add((pattern, rule, severity))
    for phrase, severity, slug in iter_persist_phrases():
        rule = _rule_id("persist", slug)
        for case in _case_variants(phrase, cap=8):
            for prefix in PERSIST_PREFIXES:
                base = prefix + case
                for pattern in _wraps_and_encodings(base):
                    patterns.add((pattern, rule, severity))
    return tuple(sorted(patterns))


_CACHED_EXPANSION = None


def expand_patterns_cached():
    """Module-level memoized expansion (single computation per run)."""
    global _CACHED_EXPANSION  # noqa: PLW0603
    if _CACHED_EXPANSION is None:
        _CACHED_EXPANSION = expand_patterns()
    return _CACHED_EXPANSION


def capability_stats() -> dict:
    """Capability counts by severity (no pattern expansion — cheap)."""
    capabilities = dict(iter_capabilities())
    by_severity = {severity: 0 for severity in SEVERITIES}
    for severity in capabilities.values():
        by_severity[severity] += 1
    return {
        "capabilities": len(capabilities),
        "capabilities_by_severity": by_severity,
        "severity_levels": list(SEVERITIES),
    }


def pattern_stats() -> dict:
    """Summary of the catalog and its generated pattern space."""
    patterns = expand_patterns_cached()
    return {
        **capability_stats(),
        "patterns": len(patterns),
    }


if __name__ == "__main__":  # pragma: no cover - manual stats helper
    import json
    import sys

    print(json.dumps(pattern_stats(), indent=2, sort_keys=True))
    sys.exit(0)
