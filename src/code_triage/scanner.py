"""Standalone static triage scanner for reviewing untrusted code.

This module uses only the Python standard library and has no internal imports,
so it can be copied anywhere and run directly with `python scanner.py <path>`.

It never outputs a "safe" or "infected" verdict. Every finding points to a line
or blind spot worth checking manually, with a short reason explaining the rule.
Legitimate apps and malware share many APIs (files, paths, network), so false
positives are expected.
"""

from __future__ import annotations

import argparse
import ast
import ipaddress
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from enum import IntEnum
from pathlib import Path
from typing import Final

MAX_TEXT_BYTES: Final = 2 * 1024 * 1024
LONG_LINE_LIMIT: Final = 300
SNIPPET_LIMIT: Final = 120

DISCLAIMER: Final = (
    "NOTE: 0 findings does NOT mean code is safe, and hits do NOT prove malware "
    "(legitimate apps also use files, OS paths, and network calls). Static rules "
    "cannot catch every obfuscation trick, runtime payload fetch, or bad dependency. "
    "Tip: you can paste this report (without secrets) into an AI assistant to help "
    "judge flagged lines, and always run untrusted code in isolation without keys."
)

SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".astro",
        ".turbo",
        ".cache",
        ".svelte-kit",
        ".output",
        "target",
        "dist",
        "build",
        "coverage",
        "htmlcov",
        "vendor",
    }
)

BINARY_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".exe",
        ".dll",
        ".pyd",
        ".so",
        ".dylib",
        ".node",
        ".pyc",
        ".pyo",
        ".whl",
        ".zip",
        ".rar",
        ".7z",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".jar",
        ".class",
        ".wasm",
        ".bin",
        ".msi",
        ".cab",
        ".apk",
        ".deb",
        ".rpm",
    }
)

MEDIA_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".ico",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".wav",
        ".ogg",
        ".mp4",
        ".webm",
        ".pdf",
    }
)

LONG_LINE_SKIP_NAMES: Final[frozenset[str]] = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.lock",
        "poetry.lock",
    }
)

PROSE_DATA_EXTS: Final[frozenset[str]] = frozenset(
    {".md", ".txt", ".html", ".htm", ".json", ".csv"}
)

LONG_LINE_SKIP_EXTS: Final[frozenset[str]] = frozenset(
    {".json", ".svg", ".css", ".map", ".lock", ".xml", ".html", ".md"}
)

PY_EXTS: Final[frozenset[str]] = frozenset({".py", ".pyw", ".pyi"})
JS_EXTS: Final[frozenset[str]] = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
)
SH_EXTS: Final[frozenset[str]] = frozenset(
    {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd"}
)

# Trojan Source bidirectional override/isolate controls.
BIDI_CHARS: Final[frozenset[str]] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

ZERO_WIDTH_CHARS: Final[frozenset[str]] = frozenset(
    {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
)

IPV4_RE: Final = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
TOKEN_RE: Final = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
WORD_SCRIPT_RE: Final = re.compile(r"[A-Za-z\u0370-\u052f]{2,}")
ESCAPE_PREFIX_RE: Final = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[ntr\"'\\])")
CHAR_CLASS_RE: Final = re.compile(r"\[[^\[\]\s]{1,12}\]")
SLUG_TOKEN_RE: Final = re.compile(r"^/?[a-z0-9]+(?:[/_-][a-z0-9]+){3,}$")
ESCAPE_SEQ_RE: Final = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3})")
BYTES_LIST_RE: Final = re.compile(r"\bbytes\s*\(\s*\[\s*(?:\d{1,3}\s*,\s*){11,}\d{1,3}")
LOCAL_STATE_CTX_RE: Final = re.compile(
    r"(?:[\\/]+Local State\b|"
    r"(?:User Data|Chrome|Edge|Brave|Opera|Yandex|Chromium|AppData).*Local State\b)"
)
NPM_HOOK_KEYS: Final[frozenset[str]] = frozenset(
    {"preinstall", "install", "postinstall", "prepare"}
)
PYTEST_HOOK_NAMES: Final[frozenset[str]] = frozenset(
    {
        "pytest_sessionstart",
        "pytest_configure",
        "pytest_collection_modifyitems",
        "pytest_runtest_setup",
    }
)
PY_STARTUP_NAMES: Final[frozenset[str]] = frozenset({"sitecustomize.py", "usercustomize.py"})
REQ_EXTERNAL_RE: Final = re.compile(r"(?i)(?:git\+|https?://|@\s*file:)")

# RFC 5737 documentation/example ranges are skipped to avoid noisy README hits.
DOC_NETWORKS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

PY_EXEC_NAMES: Final[frozenset[str]] = frozenset({"exec", "eval", "compile", "__import__"})
PY_DECODE_CALLS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("base64", "b64decode"),
        ("base64", "b85decode"),
        ("base64", "a85decode"),
        ("codecs", "decode"),
        ("marshal", "loads"),
        ("pickle", "loads"),
        ("zlib", "decompress"),
        ("lzma", "decompress"),
        ("bz2", "decompress"),
        ("gzip", "decompress"),
    }
)
PY_DECODE_ATTRS: Final[frozenset[str]] = frozenset(
    {"b64decode", "b85decode", "a85decode", "decompress"}
)
PY_NATIVE_MODULES: Final[frozenset[str]] = frozenset({"subprocess", "ctypes", "winreg"})
PY_OS_EXEC_ATTRS: Final[frozenset[str]] = frozenset({"system", "popen"})


class Severity(IntEnum):
    """Triage review priority (not a clean/infected verdict)."""

    LOW = 1
    MED = 2
    HIGH = 3


@dataclass(frozen=True)
class Signature:
    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    reason: str


@dataclass(frozen=True)
class Finding:
    severity: Severity
    rule_id: str
    path: str
    line: int
    reason: str
    snippet: str

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


@dataclass(frozen=True)
class ScanReport:
    target: str
    scanned_files: int
    skipped_dirs: int
    skipped_media: int
    findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, object]:
        counts = Counter(f.severity.name for f in self.findings)
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "skipped_dirs": self.skipped_dirs,
            "skipped_media": self.skipped_media,
            "summary": {
                "HIGH": counts.get("HIGH", 0),
                "MED": counts.get("MED", 0),
                "LOW": counts.get("LOW", 0),
                "total": len(self.findings),
            },
            "disclaimer": DISCLAIMER,
            "findings": [f.to_dict() for f in self.findings],
        }


COMMON_SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature(
        "NET_WEBHOOK",
        Severity.HIGH,
        re.compile(
            r"(?i)(?:discord(?:app)?\.com/api/webhooks/\S+|"
            r"api\.telegram\.org/bot\S+|"
            r"webhook\.site|requestbin\.|oastify\.com|"
            r"ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|serveo\.net|loca\.lt)"
        ),
        "Webhook, bot API, or tunnel endpoint: common channel for exfiltrating data.",
    ),
    Signature(
        "NET_PASTE",
        Severity.MED,
        re.compile(
            r"(?i)(?:pastebin\.com/raw|hastebin\.|raw\.githubusercontent\.com|"
            r"gist\.githubusercontent\.com|gofile\.io|transfer\.sh|catbox\.moe|0x0\.st)"
        ),
        "Raw file or paste host: often used to fetch second-stage payloads or configs.",
    ),
    Signature(
        "DATA_SENSITIVE_PATH",
        Severity.HIGH,
        re.compile(
            r"(?i)(?:\btdata\b|Login Data|cookies\.sqlite|key4\.db|logins\.json|"
            r"wallet\.dat|CryptUnprotectData|"
            r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|"
            r"egjidjbpglichdcondbcbdnbeeppgdph|"
            r"id_rsa\b|id_ed25519\b|\.aws[\\/]+credentials|\.kube[\\/]+config|"
            r"\.docker[\\/]+config\.json|\.git-credentials|\.pypirc|\.npmrc|"
            r"FileZilla[\\/]+(?:sitemanager|recentservers)\.xml|"
            r"discord(?:canary|ptb)?[\\/]+Local Storage[\\/]+leveldb|"
            r"(?:Google[\\/]+Chrome|Microsoft[\\/]+Edge|Brave-Browser|YandexBrowser)"
            r"[\\/]+User Data|"
            r"Opera Software[\\/]+Opera|Mozilla[\\/]+Firefox[\\/]+Profiles|"
            r"Exodus[\\/]+exodus\.wallet|Electrum[\\/]+wallets|"
            r"NTDS\.dit|System32[\\/]+drivers[\\/]+etc[\\/]+hosts|"
            r"['\"/]Web Data['\"])"
        ),
        "Path to browser credentials, Telegram tdata, crypto wallets, or SSH/cloud keys.",
    ),
    Signature(
        "PATH_INTERESTING",
        Severity.LOW,
        re.compile(
            r"(?i)(?:%APPDATA%|%LOCALAPPDATA%|%USERPROFILE%|%TEMP%|"
            r"AppData[\\/]+(?:Roaming|Local)|"
            r"(?:HKCU|HKEY_CURRENT_USER)[\\/]+Software[\\/]+Microsoft[\\/]+Windows[\\/]+CurrentVersion[\\/]+Run|"
            r"CurrentVersion[\\/]+Run\b|Path\.home\s*\(|os\.path\.expanduser|"
            r"/etc/passwd|/etc/shadow|\.ssh[\\/])"
        ),
        "General OS/user profile or autorun path: verify why this program accesses it.",
    ),
)

# Used only as an explicit fallback when Python source fails ast.parse().
PYTHON_FALLBACK_SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature(
        "PY_DYNAMIC_EXEC",
        Severity.HIGH,
        re.compile(
            r"(?<![.\w])(?:exec|eval|compile|__import__)\s*\(|importlib\.import_module\s*\("
        ),
        "Dynamic code execution or import: commonly used to run decoded payloads.",
    ),
    Signature(
        "PY_DECODE_LOAD",
        Severity.MED,
        re.compile(
            r"\b(?:b64decode|b85decode|a85decode|codecs\.decode|marshal\.loads|"
            r"pickle\.loads|zlib\.decompress|lzma\.decompress|bz2\.decompress|"
            r"gzip\.decompress)\s*\("
        ),
        "Decoding or deserialization call: check what data is unpacked and where it goes.",
    ),
    Signature(
        "PY_GETATTR_BUILTIN",
        Severity.MED,
        re.compile(r"getattr\s*\(\s*__builtins__|builtins\.__dict__|vars\s*\(\s*__builtins__"),
        "Indirect builtin lookup: can hide calls like exec/eval from naive keyword checks.",
    ),
    Signature(
        "PY_PROC_NATIVE",
        Severity.LOW,
        re.compile(
            r"\b(?:subprocess\.|os\.system\s*\(|os\.popen\s*\(|ctypes\.|winreg|"
            r"powershell(?:\.exe)?|cmd\.exe)"
        ),
        "Shell, process, or native API call: verify the exact command and arguments.",
    ),
)

JS_SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature(
        "JS_DYNAMIC_EXEC",
        Severity.HIGH,
        re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bchild_process\b|vm\.runIn"),
        "Dynamic code execution or process spawn in JS/TS: verify what runs.",
    ),
    Signature(
        "JS_DECODE",
        Severity.MED,
        re.compile(r"\batob\s*\(|Buffer\.from\([^)]*base64|String\.fromCharCode\s*\("),
        "Base64 or char-code decoding in JS/TS: check whether it builds hidden code or URLs.",
    ),
)

SHELL_SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature(
        "SH_PIPE_EXEC",
        Severity.HIGH,
        re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]+\|\s*(?:sh|bash|zsh|python\d*|perl)\b"),
        "Remote script piped straight into an interpreter without inspection.",
    ),
    Signature(
        "PS_EXEC",
        Severity.HIGH,
        re.compile(
            r"(?i)(?:-enc(?:odedcommand)?\b|invoke-expression|\biex\b|"
            r"frombase64string|downloadstring|downloadfile)"
        ),
        "Encoded or dynamic PowerShell download/execution pattern.",
    ),
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def sanitize_snippet(text: str, limit: int = SNIPPET_LIMIT) -> str:
    """Escape control/bidi chars and collapse space-padding so hidden payloads stay visible."""
    out: list[str] = []
    for ch in text.strip():
        code = ord(ch)
        if ch in BIDI_CHARS or ch in ZERO_WIDTH_CHARS or (code < 0x20 and ch != "\t"):
            out.append(f"\\u{code:04x}")
        elif ch == "\t":
            out.append(" ")
        else:
            out.append(ch)
    rendered = re.sub(
        r" {4,}",
        lambda m: f" [..{len(m.group(0))} spaces..] ",
        "".join(out),
    )
    if len(rendered) > limit:
        return rendered[: limit - 3] + "..."
    return rendered


def _is_public_ipv4(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    return not any(addr in net for net in DOC_NETWORKS)


def _is_probable_identifier(token: str) -> bool:
    """Ignore plain names, slugs, or multi-segment snake_case tokens that are not encoded blobs."""
    if SLUG_TOKEN_RE.match(token):
        return True
    has_digit = any(ch.isdigit() for ch in token)
    has_alpha = any(ch.isalpha() for ch in token)
    return not (has_digit and has_alpha)


def _has_mixed_script(word: str) -> bool:
    """Detect Latin mixed with Cyrillic/Greek inside a single token (homoglyph trick)."""
    has_latin = False
    has_other = False
    for ch in word:
        cp = ord(ch)
        if 0x41 <= cp <= 0x5A or 0x61 <= cp <= 0x7A:
            has_latin = True
        elif 0x0370 <= cp <= 0x052F:
            has_other = True
        if has_latin and has_other:
            return True
    return False


def _scan_python_ast(
    rel_path: str,
    text: str,
    lines: list[str],
    is_conftest: bool,
    findings: list[Finding],
) -> bool:
    """Parse Python AST to catch real calls without noisy hits on comments or re.compile.

    Returns False on SyntaxError so the caller can fall back to line regex checks.
    """
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError as err:
        line_no = err.lineno or 1
        snippet = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        findings.append(
            Finding(
                Severity.LOW,
                "PY_SYNTAX_ERROR",
                rel_path,
                line_no,
                f"Python syntax error ({err.msg}); fell back to regex line checks.",
                sanitize_snippet(snippet),
            )
        )
        return False

    seen: set[tuple[int, str]] = set()

    def add(severity: Severity, rule_id: str, line_no: int, reason: str) -> None:
        key = (line_no, rule_id)
        if key in seen:
            return
        seen.add(key)
        snippet = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        findings.append(
            Finding(severity, rule_id, rel_path, line_no, reason, sanitize_snippet(snippet))
        )

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if is_conftest and node.name in PYTEST_HOOK_NAMES:
                add(
                    Severity.MED,
                    "PY_CONFTEST_HOOK",
                    node.lineno,
                    f"pytest hook '{node.name}' runs automatically when pytest starts.",
                )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod in PY_NATIVE_MODULES:
                    add(
                        Severity.LOW,
                        "PY_PROC_NATIVE",
                        node.lineno,
                        f"Imports '{root_mod}' (process, native memory, or Windows registry API).",
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if root_mod in PY_NATIVE_MODULES:
                add(
                    Severity.LOW,
                    "PY_PROC_NATIVE",
                    node.lineno,
                    f"Imports from '{root_mod}' (process, native memory, or Windows registry API).",
                )
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id in PY_EXEC_NAMES:
                    add(
                        Severity.HIGH,
                        "PY_DYNAMIC_EXEC",
                        node.lineno,
                        f"Calls '{fn.id}()': dynamic code execution or import.",
                    )
                elif fn.id in PY_DECODE_ATTRS:
                    add(
                        Severity.MED,
                        "PY_DECODE_LOAD",
                        node.lineno,
                        f"Calls '{fn.id}()': verify what data is decoded or decompressed.",
                    )
                elif fn.id == "getattr" and node.args:
                    first = node.args[0]
                    if isinstance(first, ast.Name) and first.id in {"__builtins__", "builtins"}:
                        add(
                            Severity.MED,
                            "PY_GETATTR_BUILTIN",
                            node.lineno,
                            "Indirect builtin lookup via getattr(): can hide exec/eval calls.",
                        )
            elif isinstance(fn, ast.Attribute):
                owner = fn.value.id if isinstance(fn.value, ast.Name) else ""
                pair = (owner, fn.attr)
                if pair == ("importlib", "import_module"):
                    add(
                        Severity.HIGH,
                        "PY_DYNAMIC_EXEC",
                        node.lineno,
                        "Dynamic import via importlib.import_module(): check module source.",
                    )
                elif pair in PY_DECODE_CALLS or fn.attr in PY_DECODE_ATTRS:
                    label = f"{owner}.{fn.attr}" if owner else fn.attr
                    add(
                        Severity.MED,
                        "PY_DECODE_LOAD",
                        node.lineno,
                        f"Calls '{label}()': verify what data is unpacked and where it goes.",
                    )
                elif owner == "os" and fn.attr in PY_OS_EXEC_ATTRS:
                    add(
                        Severity.LOW,
                        "PY_PROC_NATIVE",
                        node.lineno,
                        f"Calls 'os.{fn.attr}()': verify the command executed.",
                    )
                elif owner in PY_NATIVE_MODULES:
                    add(
                        Severity.LOW,
                        "PY_PROC_NATIVE",
                        node.lineno,
                        f"Calls '{owner}.{fn.attr}()': verify process, native, or registry action.",
                    )
    return True


def _scan_text_line(
    rel_path: str,
    line_no: int,
    line: str,
    ext: str,
    file_name_lower: str,
    use_python_regex_fallback: bool,
    findings: list[Finding],
) -> None:
    # Ignore a standard UTF-8 BOM at byte 0 on Windows files.
    check_line = line[1:] if line_no == 1 and line.startswith("\ufeff") else line
    if any(ch in BIDI_CHARS for ch in check_line):
        findings.append(
            Finding(
                Severity.HIGH,
                "UNI_BIDI",
                rel_path,
                line_no,
                "Bidirectional Unicode control char: can visually reorder code (Trojan Source).",
                sanitize_snippet(line),
            )
        )
    elif any(ch in ZERO_WIDTH_CHARS for ch in check_line):
        findings.append(
            Finding(
                Severity.MED,
                "UNI_ZERO_WIDTH",
                rel_path,
                line_no,
                "Zero-width invisible Unicode char: verify why it is inside source text.",
                sanitize_snippet(line),
            )
        )

    if ext not in PROSE_DATA_EXTS:
        cleaned_line = CHAR_CLASS_RE.sub(" ", ESCAPE_PREFIX_RE.sub(" ", line))
        for word_match in WORD_SCRIPT_RE.finditer(cleaned_line):
            if _has_mixed_script(word_match.group(0)):
                findings.append(
                    Finding(
                        Severity.HIGH,
                        "UNI_HOMOGLYPH",
                        rel_path,
                        line_no,
                        "Mixed Latin and Cyrillic/Greek inside one token (homoglyph risk).",
                        sanitize_snippet(line),
                    )
                )
                break

    # Payload padded past the right edge of an editor viewport.
    if (
        len(line) > LONG_LINE_LIMIT
        and ext not in LONG_LINE_SKIP_EXTS
        and file_name_lower not in LONG_LINE_SKIP_NAMES
    ):
        findings.append(
            Finding(
                Severity.MED,
                "OBF_LONG_LINE",
                rel_path,
                line_no,
                f"Line length is {len(line)} chars: check right edge for hidden statements.",
                sanitize_snippet(line),
            )
        )

    if (
        file_name_lower not in LONG_LINE_SKIP_NAMES
        and "http://" not in line
        and "https://" not in line
    ):
        for match in TOKEN_RE.finditer(line):
            token = match.group(0)
            if _is_probable_identifier(token):
                continue
            entropy = shannon_entropy(token)
            if len(token) >= 120 and entropy >= 4.8:
                findings.append(
                    Finding(
                        Severity.HIGH,
                        "OBF_ENTROPY",
                        rel_path,
                        line_no,
                        (
                            f"Long high-entropy string (len={len(token)}, entropy={entropy:.2f}): "
                            "likely encoded or encrypted payload."
                        ),
                        sanitize_snippet(token),
                    )
                )
                break
            if entropy >= 4.45:
                findings.append(
                    Finding(
                        Severity.MED,
                        "OBF_ENTROPY",
                        rel_path,
                        line_no,
                        (
                            f"High-entropy string (len={len(token)}, entropy={entropy:.2f}): "
                            "could be base64, a secret token, or a packed blob."
                        ),
                        sanitize_snippet(token),
                    )
                )
                break

    sensitive_path_flagged = False
    for sig in COMMON_SIGNATURES:
        if sig.pattern.search(line):
            if sig.rule_id == "DATA_SENSITIVE_PATH":
                sensitive_path_flagged = True
            findings.append(
                Finding(
                    sig.severity,
                    sig.rule_id,
                    rel_path,
                    line_no,
                    sig.reason,
                    sanitize_snippet(line),
                )
            )

    # Gate "Local State" by browser/path context so UI "local state" text does not fire.
    if not sensitive_path_flagged and LOCAL_STATE_CTX_RE.search(line):
        findings.append(
            Finding(
                Severity.HIGH,
                "DATA_SENSITIVE_PATH",
                rel_path,
                line_no,
                "Browser 'Local State' file: stores encryption key for cookies/passwords.",
                sanitize_snippet(line),
            )
        )

    for ip_match in IPV4_RE.finditer(line):
        ip_str = ip_match.group(1)
        if _is_public_ipv4(ip_str):
            findings.append(
                Finding(
                    Severity.MED,
                    "NET_PUBLIC_IP",
                    rel_path,
                    line_no,
                    f"Hardcoded public IPv4 ({ip_str}): verify its owner and purpose.",
                    sanitize_snippet(line),
                )
            )
            break

    if ext in PY_EXTS:
        if use_python_regex_fallback:
            for sig in PYTHON_FALLBACK_SIGNATURES:
                if sig.pattern.search(line):
                    findings.append(
                        Finding(
                            sig.severity,
                            sig.rule_id,
                            rel_path,
                            line_no,
                            sig.reason,
                            sanitize_snippet(line),
                        )
                    )
        if len(ESCAPE_SEQ_RE.findall(line)) >= 6 or BYTES_LIST_RE.search(line):
            findings.append(
                Finding(
                    Severity.MED,
                    "PY_ESCAPE_BLOB",
                    rel_path,
                    line_no,
                    "Dense escape sequence or byte list: often used to hide strings or imports.",
                    sanitize_snippet(line),
                )
            )
    elif ext in JS_EXTS:
        for sig in JS_SIGNATURES:
            if sig.pattern.search(line):
                findings.append(
                    Finding(
                        sig.severity,
                        sig.rule_id,
                        rel_path,
                        line_no,
                        sig.reason,
                        sanitize_snippet(line),
                    )
                )
    elif ext in SH_EXTS:
        for sig in SHELL_SIGNATURES:
            if sig.pattern.search(line):
                findings.append(
                    Finding(
                        sig.severity,
                        sig.rule_id,
                        rel_path,
                        line_no,
                        sig.reason,
                        sanitize_snippet(line),
                    )
                )


def _check_special_file(path: Path, rel_path: str, text: str, findings: list[Finding]) -> None:
    name_lower = path.name.lower()
    parts_lower = [p.lower() for p in path.parts]

    if name_lower == "setup.py":
        findings.append(
            Finding(
                Severity.MED,
                "PKG_SETUP_PY",
                rel_path,
                1,
                "setup.py executes arbitrary Python during install: read it before installing.",
                "setup.py",
            )
        )
    elif name_lower in PY_STARTUP_NAMES:
        findings.append(
            Finding(
                Severity.HIGH,
                "PY_STARTUP_HOOK",
                rel_path,
                1,
                (
                    f"{path.name} runs on Python startup if importable from sys.path"
                    " (skipped with -S)."
                ),
                path.name,
            )
        )
    elif path.suffix.lower() == ".pth" and not path.name.startswith("."):
        # site.addpackage() skips hidden .pth files and passes lines starting with
        # `import ` or `import\t` (after UTF-8 BOM handling) straight to exec().
        for line_no, line in enumerate(text.splitlines(), start=1):
            clean = line.lstrip("\ufeff") if line_no == 1 else line
            if clean.startswith(("import ", "import\t")):
                findings.append(
                    Finding(
                        Severity.HIGH,
                        "PY_PTH_IMPORT",
                        rel_path,
                        line_no,
                        (
                            ".pth line starting with 'import' runs via exec()"
                            " if loaded from site-packages."
                        ),
                        sanitize_snippet(clean.strip()),
                    )
                )
    elif name_lower == "tasks.json" and ".vscode" in parts_lower:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    Severity.LOW,
                    "PKG_JSON_INVALID",
                    rel_path,
                    1,
                    "Invalid .vscode/tasks.json: could not inspect auto-run tasks.",
                    ".vscode/tasks.json",
                )
            )
            return
        tasks = data.get("tasks") if isinstance(data, dict) else None
        if isinstance(tasks, list):
            for task in tasks:
                if not isinstance(task, dict):
                    continue
                run_opts = task.get("runOptions")
                if isinstance(run_opts, dict) and run_opts.get("runOn") == "folderOpen":
                    label = task.get("label", "unnamed")
                    findings.append(
                        Finding(
                            Severity.HIGH,
                            "IDE_TASK_AUTORUN",
                            rel_path,
                            1,
                            (
                                "VS Code task runs on folder open when trusted"
                                " and automatic tasks are allowed."
                            ),
                            sanitize_snippet(f"task={label} runOn=folderOpen"),
                        )
                    )
    elif name_lower == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    Severity.LOW,
                    "PKG_JSON_INVALID",
                    rel_path,
                    1,
                    "Invalid package.json: could not inspect lifecycle scripts.",
                    "package.json",
                )
            )
            return
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if isinstance(scripts, dict):
            for key, value in scripts.items():
                if key in NPM_HOOK_KEYS and isinstance(value, str):
                    findings.append(
                        Finding(
                            Severity.HIGH,
                            "PKG_NPM_HOOK",
                            rel_path,
                            1,
                            f"npm lifecycle hook '{key}' runs automatically on install.",
                            sanitize_snippet(f"{key}: {value}"),
                        )
                    )
    elif name_lower.startswith("requirements") and path.suffix.lower() == ".txt":
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if REQ_EXTERNAL_RE.search(stripped):
                findings.append(
                    Finding(
                        Severity.MED,
                        "DEP_EXTERNAL_REF",
                        rel_path,
                        line_no,
                        "External URL/VCS dependency bypasses package index review: verify source.",
                        sanitize_snippet(stripped),
                    )
                )


def _scan_file(path: Path, root: Path, findings: list[Finding]) -> str:
    """Scan a single file. Returns 'scanned' or 'media'."""
    try:
        rel_path = path.relative_to(root).as_posix() if root.is_dir() else path.name
    except ValueError:
        rel_path = str(path)

    ext = path.suffix.lower()
    if ext in MEDIA_EXTENSIONS:
        return "media"

    # Active git hooks run automatically on git commit/checkout.
    parts_lower = [p.lower() for p in path.parts]
    if (
        len(parts_lower) >= 3
        and ".git" in parts_lower
        and "hooks" in parts_lower
        and ext != ".sample"
    ):
        findings.append(
            Finding(
                Severity.MED,
                "HOOK_GIT",
                rel_path,
                1,
                (
                    "Active .git/hooks script runs on git commands"
                    " (not copied by git clone; watch archives)."
                ),
                path.name,
            )
        )

    if ext in BINARY_EXTENSIONS:
        findings.append(
            Finding(
                Severity.MED,
                "BIN_OPAQUE",
                rel_path,
                1,
                "Binary or archive file: cannot verify with text signatures; inspect separately.",
                path.name,
            )
        )
        return "scanned"

    try:
        size = path.stat().st_size
    except OSError as err:
        findings.append(
            Finding(
                Severity.LOW,
                "READ_ERROR",
                rel_path,
                1,
                f"Could not stat file: {type(err).__name__}: {err}",
                path.name,
            )
        )
        return "scanned"

    if size > MAX_TEXT_BYTES:
        findings.append(
            Finding(
                Severity.LOW,
                "SKIP_LARGE",
                rel_path,
                1,
                f"File size is {size} bytes (> {MAX_TEXT_BYTES}); skipped text scan.",
                path.name,
            )
        )
        return "scanned"

    try:
        raw = path.read_bytes()
    except OSError as err:
        findings.append(
            Finding(
                Severity.LOW,
                "READ_ERROR",
                rel_path,
                1,
                f"Could not read file: {type(err).__name__}: {err}",
                path.name,
            )
        )
        return "scanned"

    if b"\x00" in raw:
        findings.append(
            Finding(
                Severity.MED,
                "BIN_OPAQUE",
                rel_path,
                1,
                "File contains null bytes (likely binary): cannot verify with text signatures.",
                path.name,
            )
        )
        return "scanned"

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        findings.append(
            Finding(
                Severity.LOW,
                "SKIP_DECODE",
                rel_path,
                1,
                "Non-UTF-8 text detected: scanned with replacement characters.",
                path.name,
            )
        )
        text = raw.decode("utf-8", errors="replace")

    file_name_lower = path.name.lower()
    lines = text.splitlines()
    _check_special_file(path, rel_path, text, findings)

    use_python_fallback = False
    if ext in PY_EXTS:
        ast_ok = _scan_python_ast(rel_path, text, lines, file_name_lower == "conftest.py", findings)
        use_python_fallback = not ast_ok

    for line_no, line in enumerate(lines, start=1):
        _scan_text_line(
            rel_path, line_no, line, ext, file_name_lower, use_python_fallback, findings
        )
    return "scanned"


def _iter_files(target: Path) -> tuple[list[Path], int]:
    """Collect target files while skipping noisy dirs (keeping .git/hooks visible)."""
    if target.is_file():
        return [target], 0

    files: list[Path] = []
    skipped_dirs = 0
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            if name in SKIP_DIRS:
                skipped_dirs += 1
                continue
            if name == ".git":
                hooks_dir = current / ".git" / "hooks"
                if hooks_dir.is_dir():
                    for hook in sorted(hooks_dir.iterdir()):
                        if hook.is_file() and hook.suffix.lower() != ".sample":
                            files.append(hook)
                skipped_dirs += 1
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            files.append(current / fname)
    return files, skipped_dirs


def scan_path(target: Path) -> ScanReport:
    """Scan a file or directory and return structured triage findings."""
    resolved = target.expanduser()
    if not resolved.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    files, skipped_dirs = _iter_files(resolved)
    findings: list[Finding] = []
    scanned_files = 0
    skipped_media = 0

    for file_path in files:
        status = _scan_file(file_path, resolved, findings)
        if status == "media":
            skipped_media += 1
        else:
            scanned_files += 1

    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule_id))
    return ScanReport(
        target=str(target),
        scanned_files=scanned_files,
        skipped_dirs=skipped_dirs,
        skipped_media=skipped_media,
        findings=tuple(findings),
    )


def format_report(report: ScanReport, limit: int = 0) -> str:
    """Render a readable plain-text triage report."""
    counts = Counter(f.severity for f in report.findings)
    lines = [
        f"Target: {report.target}",
        (
            f"Scanned: {report.scanned_files} files | "
            f"Skipped dirs: {report.skipped_dirs} | "
            f"Skipped media: {report.skipped_media}"
        ),
        (
            f"Findings: {counts.get(Severity.HIGH, 0)} HIGH, "
            f"{counts.get(Severity.MED, 0)} MED, "
            f"{counts.get(Severity.LOW, 0)} LOW "
            f"(total {len(report.findings)})"
        ),
        "",
    ]

    shown = report.findings[:limit] if limit > 0 else report.findings
    for f in shown:
        lines.append(f"[{f.severity.name}] {f.path}:{f.line} ({f.rule_id})")
        lines.append(f"  why:  {f.reason}")
        lines.append(f"  code: {f.snippet}")

    if limit > 0 and len(report.findings) > limit:
        lines.append("")
        lines.append(f"... showing first {limit} of {len(report.findings)} findings.")

    if not report.findings:
        lines.append("No signatures matched.")

    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="code-triage",
        description=(
            "Zero-dependency static triage scanner that highlights lines and blind spots "
            "for manual code review."
        ),
    )
    parser.add_argument("target", help="File or directory path to inspect.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Maximum number of findings to display in text mode (0 = all).",
    )
    parser.add_argument(
        "--pause",
        action="store_true",
        help="Wait for Enter before exiting (useful for Windows drag-and-drop).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.limit < 0:
        print("Error: --limit must be >= 0", file=sys.stderr)
        return 2
    try:
        report = scan_path(Path(args.target))
    except OSError as err:
        print(f"Error: {err}", file=sys.stderr)
        if args.pause:
            input("\nPress Enter to exit...")
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(format_report(report, limit=args.limit))

    if args.pause:
        input("\nPress Enter to exit...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
