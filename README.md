# code-triage

Zero-dependency static triage scanner for reviewing untrusted scripts, bots, and repositories.

It does **not** issue a "clean" or "infected" verdict. It highlights specific lines and blind spots (network endpoints, high-entropy strings, hidden Unicode, dynamic execution, install hooks, and opaque binaries) so you know where to look first.

> **Important:** `0 findings` never proves code is safe. Static signatures cannot catch every obfuscation trick, runtime payload download, compromised dependency, or logic bug. Always review entry points manually and run untrusted code in an isolated environment without secrets.

## Requirements

- Standalone mode: Python 3.10+ (standard library only, no packages to install).
- Project mode: `uv` with Python 3.13+.

## Usage

### Run with `uv`

```bash
uv run code-triage path/to/file_or_folder
uv run code-triage path/to/folder --json
```

### Run standalone (no `uv` needed)

Copy `src/code_triage/scanner.py` anywhere and run it directly:

```bash
python scanner.py path/to/file_or_folder
python scanner.py path/to/folder --pause
```

### Windows drag-and-drop

Place `check.bat` next to `src/code_triage/scanner.py` (or adjust the path inside `check.bat`), then drag any file or folder onto `check.bat`. It runs the scanner with `--pause` so the console window stays open.

Dragging a file directly onto a `.py` file works only if your Windows `.py` association forwards arguments through `py.exe`, and the console window closes immediately when the script exits. Using `check.bat` avoids both issues.

## What it checks

- **Unicode / visual spoofing (all text files):** bidi control characters (`UNI_BIDI`, Trojan Source) and zero-width invisible characters (`UNI_ZERO_WIDTH`).
- **Obfuscation signals (all text files):** very long lines (`OBF_LONG_LINE`, payload pushed off-screen) and high-entropy long strings (`OBF_ENTROPY`, base64/hex/packed blobs).
- **Network / exfiltration targets (all text files):** Discord webhooks, Telegram Bot API URLs, tunnels and webhook bins (`NET_WEBHOOK`), paste/raw file hosts (`NET_PASTE`), and public IPv4 literals (`NET_PUBLIC_IP`).
- **Sensitive local paths (all text files):** references to browser credential stores, Telegram `tdata`, crypto wallets, SSH/cloud credentials (`DATA_SENSITIVE_PATH`).
- **Language-specific patterns:**
  - Python: `exec`/`eval`/`compile`/`__import__`, decode+decompress loaders, dense escape sequences or byte arrays, `getattr(__builtins__, ...)`, subprocess/native calls.
  - JS/TS: `eval`, `new Function`, `child_process`, `vm.runIn*`, `atob`, base64 `Buffer.from`, `fromCharCode`.
  - Shell / PowerShell / Batch: `curl|sh`, `wget|bash`, `iex`, `-EncodedCommand`, `FromBase64String`, `DownloadString`.
- **Supply-chain / install hooks:** `setup.py` presence, `package.json` install lifecycle scripts, VCS/URL entries in `requirements*.txt`, and active `.git/hooks` files.
- **Blind spots (never silently skipped):** binary/archive files (`BIN_OPAQUE`), files larger than 2 MiB (`SKIP_LARGE`), and non-UTF-8 files (`SKIP_DECODE`).

Snippets escape control, invisible, and bidi characters before printing so malicious text cannot spoof terminal output.

## Exit codes

- `0`: scan completed (findings are triage hints, not a pass/fail gate).
- `2`: invalid target path or CLI usage error.

## Local checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run pytest
```
