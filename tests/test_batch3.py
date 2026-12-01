"""sigscan batch 3: pattern-pack scanning and CSV triage export."""
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from sigscan.engine import scan_patterns, matches_csv


def test_scan_patterns_merges_and_sorts():
    data = b"\x00" * 6 + b"UPX!" + b"\x00\x01" + b"UPX!" + b"\x00"
    pats = [(b"UPX!", "packer"), (b"UPX!", "packer"), (b"\x00\x01", "marker")]
    hits = scan_patterns(data, pats)
    # duplicate (blob, family) pairs collapse; two UPX offsets survive
    assert len(hits) == 3
    assert [h["offset"] for h in hits] == [6, 10, 12]
    assert hits[0]["family"] == "packer"
    assert hits[1]["family"] == "marker"
    assert hits[2]["family"] == "packer"
    print("test_scan_patterns_merges_and_sorts: ok")


def test_matches_csv_roundtrip(tmp_path):
    hits = [{"offset": 0x40, "family": "packer",
             "context_hex": "55 50 58 21"}]
    p = tmp_path / "hits.csv"
    n = matches_csv(hits, p)
    assert n == 1
    rows = p.read_text(encoding="utf-8").strip().splitlines()
    assert rows[0] == "offset,family,context_hex"
    assert rows[1] == "64,packer,55 50 58 21"
    print("test_matches_csv_roundtrip: ok")


if __name__ == "__main__":
    test_scan_patterns_merges_and_sorts()
    d = tempfile.mkdtemp()
    try:
        test_matches_csv_roundtrip(Path(d))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print("sigscan batch3 tests passed")
