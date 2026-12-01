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


def search_blob(data: bytes, blob, family: str = "packer") -> list:
    """Find every occurrence of a byte pattern in *data*.

    Returns [{"family", "offset", "context_hex"}] sorted by offset —
    the analyst workflow for "where exactly does this signature land".
    """
    pat = blob if isinstance(blob, bytes) else blob.encode("latin-1")
    out = []
    start = 0
    while True:
        idx = data.find(pat, start)
        if idx < 0:
            break
        ctx = data[max(0, idx - 4): idx + len(pat) + 4].hex(" ")
        out.append({"family": family, "offset": idx, "context_hex": ctx})
        start = idx + len(pat)
    return out


def suspicion_score(data: bytes, base: float = 25.0) -> dict:
    """A 0-100 "looks suspicious" score from signals, not semantics.

    Heuristic: starts at *base*, adds per-signature weight, and adds a
    boost when entropy is high (packed/encrypted payloads). Returns the
    score plus the breakdown so the number is explainable.
    """
    from .entropy import shannon_entropy
    hits = identify(data)
    ent = shannon_entropy(data)
    score = base + 15.0 * len(hits)
    reasons = []
    if hits:
        reasons.append(f"{len(hits)} toolchain signature(s)")
    if ent > 7.0:
        score += 20.0
        reasons.append(f"high entropy ({ent:.2f})")
    if ent > 6.0:
        score += 10.0
        reasons.append(f"elevated entropy ({ent:.2f})")
    score = max(0.0, min(100.0, score))
    return {"score": round(score, 1), "signals": reasons,
            "matches": len(hits), "entropy": round(ent, 4)}


def scan_patterns(data: bytes, patterns: list) -> list:
    """Scan *data* against a whole pattern pack in one pass.

    *patterns* is [(blob, family), ...]. Returns every hit sorted by
    (offset, family) with duplicates collapsed — the same blob listed
    twice under one family yields one row, which keeps triage lists
    readable when a DB has overlapping entries.
    """
    hits = []
    for blob, family in patterns:
        hits.extend(search_blob(data, blob, family))
    seen = {}
    for h in hits:
        seen[(h["offset"], h["family"])] = h
    return [seen[k] for k in sorted(seen)]


MATCH_FIELDS = ("offset", "family", "context_hex")


def matches_csv(matches: list, path) -> int:
    """Write matches to a CSV triage sheet. Returns rows written.

    Offsets are decimal and context is hex-with-spaces, which is what
    spreadsheets and hex editors both accept without massaging.
    """
    import csv
    path = Path(path)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["offset", "family", "context_hex"])
        for m in matches:
            w.writerow([m.get("offset", 0), m.get("family", ""),
                        m.get("context_hex", "")])
    return len(matches)


def family_summary(matches: list) -> dict:
    """Group hits by family and rank them.

    Returns {"total", "families": [{"family", "hits", "first_offset"}]}
    sorted by hit count then name. Several hits from one family is the
    signal that matters: one stray hit is often a false positive, five
    in the same region is a packer.
    """
    agg: dict = {}
    for m in matches:
        f = m.get("family", "")
        a = agg.setdefault(f, {"hits": 0, "first_offset": m.get("offset", 0)})
        a["hits"] += 1
        a["first_offset"] = min(a["first_offset"], m.get("offset", 0))
    rows = [{"family": f, "hits": a["hits"],
             "first_offset": a["first_offset"]} for f, a in agg.items()]
    rows.sort(key=lambda r: (-r["hits"], r["family"]))
    return {"total": len(matches), "families": rows}


def annotate_hex(data: bytes, matches: list, width: int = 16) -> list:
    """Hexdump the buffer with hit offsets flagged per row.

    Returns [{"offset", "hex", "ascii", "hits"}] where *hits* holds the
    families that start inside that row. Rendering this instead of raw
    hex is the difference between "there is a hit at 0x2c" and seeing it
    in place.
    """
    starts: dict = {}
    for m in matches:
        starts.setdefault(int(m.get("offset", 0)), []).append(
            m.get("family", ""))
    out = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        ascii_repr = "".join(
            chr(b) if 32 <= b < 127 else "." for b in chunk)
        fams = []
        for o, fs in starts.items():
            if off <= o < off + width:
                fams.extend(fs)
        out.append({"offset": off,
                    "hex": " ".join(f"{b:02x}" for b in chunk),
                    "ascii": ascii_repr, "hits": fams})
    return out
