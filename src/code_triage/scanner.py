"""Standalone static triage scanner for reviewing untrusted code.

This file uses only the Python standard library and has no internal imports,
so it can be copied and run directly with `python scanner.py <path>`.

It never outputs a "safe" or "infected" verdict. Every finding identifies a
line or blind spot worth inspecting manually.
"""

from __future__ import annotations

import argparse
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
    "NOTE: 0 findings does NOT mean code is safe. Static signatures cannot catch "
    "all obfuscation, runtime payload fetching, compromised dependencies, or logic bugs. "
    "Inspect entry points manually and run untrusted code in isolation without secrets."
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
        "target",
        "dist",
        "build",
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

LONG_LINE_SKIP_EXTS: Final[frozenset[str]] = frozenset(
    {".json", ".svg", ".css", ".map", ".lock", ".xml", ".html"}
)

PY_EXTS: Final[frozenset[str]] = frozenset({".py", ".pyw", ".pyi"})
JS_EXTS: Final[frozenset[str]] = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"}
)
SH_EXTS: Final[frozenset[str]] = frozenset(
    {".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd"}
)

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
ESCAPE_SEQ_RE: Final = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3})")
BYTES_LIST_RE: Final = re.compile(r"\bbytes\s*\(\s*\[\s*(?:\d{1,3}\s*,\s*){11,}\d{1,3}")
NPM_HOOK_KEYS: Final[frozenset[str]] = frozenset(
    {"preinstall", "install", "postinstall", "prepare"}
)
DOC_NETWORKS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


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
            r"(?i)(?:\btdata\b|Login Data|Local State|Web Data|cookies\.sqlite|"
            r"key4\.db|logins\.json|wallet\.dat|\bExodus\b|nkbihfbeogaeaoehlefnkodbefgpgknn|"
            r"id_rsa|id_ed25519|\.aws/credentials|\.kube/config)"
        ),
        "Reference to credentials, browser profiles, Telegram tdata, or crypto wallets.",
    ),
)

PYTHON_SIGNATURES: Final[tuple[Signature, ...]] = (
    Signature(
        "PY_DYNAMIC_EXEC",
        Severity.HIGH,
        re.compile(r"\b(?:exec|eval|compile|__import__)\s*\(|importlib\.import_module\s*\("),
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

REQ_EXTERNAL_RE: Final = re.compile(r"(?i)(?:git\+|https?://|@\s*file:)")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def sanitize_snippet(text: str, limit: int = SNIPPET_LIMIT) -> str:
    """Escape control, zero-width, and bidi chars so output cannot spoof terminals."""
    out: list[str] = []
    for ch in text.strip():
        code = ord(ch)
        if ch in BIDI_CHARS or ch in ZERO_WIDTH_CHARS or (code < 0x20 and ch != "\t"):
            out.append(f"\\u{code:04x}")
        elif ch == "\t":
            out.append(" ")
        else:
            out.append(ch)
    rendered = "".join(out)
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
    """Ignore plain lowercase/snake_case names or dashed slugs that are not encoded blobs."""
    has_digit = any(ch.isdigit() for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    return not (has_digit and (has_upper or has_lower))


def _scan_text_line(
    rel_path: str,
    line_no: int,
    line: str,
    ext: str,
    file_name_lower: str,
    findings: list[Finding],
) -> None:
    # 1. Invisible and bidi Unicode characters (Trojan Source).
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

    # 2. Long lines (payload pushed off the right edge of an editor).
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

    # 3. High-entropy long tokens (base64, hex, encrypted blobs).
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

    # 4. Universal regex signatures.
    for sig in COMMON_SIGNATURES:
        if sig.pattern.search(line):
            findings.append(
                Finding(
                    sig.severity, sig.rule_id, rel_path, line_no, sig.reason, sanitize_snippet(line)
                )
            )

    # 5. Public IPv4 literals.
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

    # 6. Language-specific signatures.
    if ext in PY_EXTS:
        for sig in PYTHON_SIGNATURES:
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

    # Active git hooks run automatically on git operations.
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
                "Active .git/hooks script executes automatically during git commands.",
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
    _check_special_file(path, rel_path, text, findings)
    for line_no, line in enumerate(text.splitlines(), start=1):
        _scan_text_line(rel_path, line_no, line, ext, file_name_lower, findings)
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
