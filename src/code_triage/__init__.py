"""Zero-dependency static triage scanner for untrusted code."""

from .scanner import (
    Finding,
    ScanReport,
    Severity,
    main,
    sanitize_snippet,
    scan_path,
    shannon_entropy,
)

__all__ = [
    "Finding",
    "ScanReport",
    "Severity",
    "main",
    "sanitize_snippet",
    "scan_path",
    "shannon_entropy",
]
