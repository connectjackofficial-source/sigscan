"""sigscan: fingerprint packers, compilers and runtimes from raw bytes.

A tiny YARA-style signature engine: a signature is a list of byte
patterns (plain, hex-escaped, or case-insensitive ASCII), each with an
optional offset hint and a display name + version hint. `identify`
loads a file, runs every signature, and reports which toolchain
produced it — the first question any malware / RE analyst asks.

No third-party deps. Signatures live in sigscan/sigs.py so the engine
is stable and the database is the thing that grows.
"""
from __future__ import annotations

from pathlib import Path


class Signature:
    """One toolchain fingerprint.

    patterns: list of (bytes_or_str, offset_or_None).
    """
    def __init__(self, name: str, patterns: list, version: str = "",
                 family: str = "packer"):
        self.name = name
        self.patterns = patterns
        self.version = version
        self.family = family

    def match(self, data: bytes) -> bool:
        for pat, offset in self.patterns:
            blob = pat if isinstance(pat, bytes) else pat.encode("latin-1")
            if offset is None:
                if blob not in data:
                    return False
            else:
                if not data.startswith(blob, offset):
                    return False
        return True


def identify(data: bytes) -> list:
    """Run all signatures over *data*. Returns matching [Signature, ...]
    in database order."""
    from .sigs import SIGNATURES
    return [s for s in SIGNATURES if s.match(data)]


def identify_file(path) -> list:
    """Load *path* and identify it. Handles path-like and str."""
    data = Path(path).read_bytes()
    return identify(data)


def summarize(data: bytes) -> dict:
    """One-call summary: type, entropy, matched toolchains."""
    from .entropy import shannon_entropy
    hits = identify(data)
    return {
        "matches": [{"name": s.name, "family": s.family,
                     "version": s.version} for s in hits],
        "shannon_entropy": round(shannon_entropy(data), 4),
        "size": len(data),
    }
