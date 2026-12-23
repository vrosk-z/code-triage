"""Module entrypoint for `python -m code_triage`."""

from .scanner import main

if __name__ == "__main__":
    raise SystemExit(main())
