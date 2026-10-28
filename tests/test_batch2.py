"""Tests for sigscan batch 2: blob search and suspicion scoring."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from sigscan.engine import search_blob, suspicion_score
from sigscan.sigs import SIGNATURES


def test_search_blob_finds_offsets():
    data = b"\x00abc\x11abc\x22abc"
    hits = search_blob(data, b"abc")
    assert [h["offset"] for h in hits] == [1, 5, 9]
    assert hits[0]["context_hex"] == "00 61 62 63 11 61 62 63"
    assert search_blob(data, b"zzz") == []
    print("test_search_blob_finds_offsets: ok")


def test_suspicion_score_reflects_signals():
    low = suspicion_score(b"hello world, this is plain text", base=0.0)
    assert low["score"] < 30.0
    # find a signature pattern and embed it
    any_pat = SIGNATURES[0].patterns[0][0]
    blob = any_pat if isinstance(any_pat, bytes) else any_pat.encode("latin-1")
    data = blob * 40  # repeated signature pattern, high entropy-ish
    high = suspicion_score(data, base=0.0)
    assert high["matches"] >= 1
    assert high["score"] > low["score"]
    assert "signals" in high and high["entropy"] > 0
    print("test_suspicion_score_reflects_signals: ok")


if __name__ == "__main__":
    test_search_blob_finds_offsets()
    test_suspicion_score_reflects_signals()
    print("sigscan batch2 tests passed")
