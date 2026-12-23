# code-triage

Zero-dependency static triage scanner for reviewing untrusted scripts, bots, and repositories.

It does **not** print "safe" or "infected". It highlights specific lines and blind spots (`file:line`, rule ID, reason, and sanitized snippet) so you know where to look first.

> **Important:** `0 findings` never proves code is safe, and hits do not prove malware. Legitimate apps and stealers both read files, touch OS paths, and call the network. You can paste the report (without secrets) into an AI assistant to help inspect flagged lines, and always run untrusted code in isolation without keys or browser profiles.

## Usage

### With `uv`

```bash
uv run code-triage path/to/file_or_folder
uv run code-triage path/to/folder --json --limit 30
```

### Standalone (Python 3.10+, zero packages)

Copy `src/code_triage/scanner.py` anywhere and run it directly:

```bash
python scanner.py path/to/file_or_folder
python scanner.py path/to/folder --pause
```

### Windows drag-and-drop

Drag any file or folder onto `check.bat`. It locates `scanner.py` (either in `src\code_triage\` or next to `check.bat`) and runs with `--pause` so the console stays open.

## Coverage levels

- **Python (`.py`, `.pyw`, `.pyi`):** deepest support via built-in `ast` (with regex fallback on `SyntaxError`), plus `.pth`, `sitecustomize.py`/`usercustomize.py`, `conftest.py`, `setup.py`, `requirements*.txt`, and escape/byte-array checks.
- **JS/TS & Shell/PowerShell/Batch:** lightweight line regexes only (no AST), plus `package.json` install lifecycle hooks.
- **All other languages (Go, Rust, C/C++, C#, PHP, Lua, etc.):** universal text triage only (Unicode tricks, long lines, entropy, webhooks/paste hosts/IPv4, sensitive paths, and binary/large/encoding blind spots).

## What it checks

| Category | Rules | Examples |
|---|---|---|
| Unicode & visual tricks | `UNI_BIDI`, `UNI_ZERO_WIDTH`, `UNI_HOMOGLYPH` | Trojan Source bidi controls, zero-width chars, Latin + Cyrillic/Greek mixed inside one token |
| Obfuscation | `OBF_LONG_LINE`, `OBF_ENTROPY`, `PY_ESCAPE_BLOB` | Lines > 300 chars, high-entropy strings (base64/encrypted blobs), dense `\x..` or `bytes([...])` |
| Network | `NET_WEBHOOK`, `NET_PASTE`, `NET_PUBLIC_IP` | Discord webhooks, Telegram Bot API, tunnels, paste hosts, public IPv4 literals |
| Paths & credentials | `DATA_SENSITIVE_PATH`, `PATH_INTERESTING` | Browser `User Data`/`Login Data`/`Local State` (context-gated), `tdata`, wallets, SSH/cloud keys, `%APPDATA%`, Run registry keys |
| Python (via AST) | `PY_DYNAMIC_EXEC`, `PY_DECODE_LOAD`, `PY_GETATTR_BUILTIN`, `PY_PROC_NATIVE`, `PY_SYNTAX_ERROR` | Real `exec`/`eval`/`compile`/`__import__` calls (ignores `re.compile` and comments), decode/decompress loaders, native/process calls |
| JS/TS & Shell | `JS_DYNAMIC_EXEC`, `JS_DECODE`, `SH_PIPE_EXEC`, `PS_EXEC` | `eval`, `child_process`, `atob`, `curl \| bash`, PowerShell `-EncodedCommand` / `iex` |
| Auto-run & supply chain | `PY_PTH_IMPORT`, `PY_STARTUP_HOOK`, `PY_CONFTEST_HOOK`, `IDE_TASK_AUTORUN`, `PKG_SETUP_PY`, `PKG_NPM_HOOK`, `DEP_EXTERNAL_REF`, `HOOK_GIT` | `.pth` startup imports, `sitecustomize.py`, `conftest.py` pytest hooks, `.vscode/tasks.json` `folderOpen`, `setup.py`, npm lifecycle hooks, git URL deps, active `.git/hooks` |
| Blind spots | `BIN_OPAQUE`, `SKIP_LARGE`, `SKIP_DECODE`, `READ_ERROR` | Binaries/archives, null-byte files, files > 2 MiB, non-UTF-8 files, stat/read failures |

Snippets escape control, zero-width, and bidi characters before printing so malicious text cannot spoof terminal output.

Noisy cache/vendor directories (`.venv`, `node_modules`, `.next`, `dist`, `build`, `target`, etc.) are skipped automatically and counted in `Skipped dirs`. `.git/hooks` is still inspected.

## Exit codes

- `0`: scan finished (triage output, not a pass/fail gate).
- `2`: invalid path or CLI usage error.

## Local checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run pytest
```
