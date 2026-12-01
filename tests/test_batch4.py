"""sigscan batch 4: family ranking and annotated hexdumps."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from sigscan.engine import annotate_hex, family_summary, search_blob

DATA = b"MZ\x90\x00" + b"UPX!" + b"\x00" * 7 + b"ASPack"


def test_family_summary_ranks_and_tracks_first_offset():
    hits = (search_blob(DATA, b"UPX!", "upx")
            + search_blob(DATA, b"UPX!", "upx")
            + search_blob(DATA, b"ASPack", "aspack"))
    s = family_summary(hits)
    assert s["total"] == 3
    assert s["families"][0] == {"family": "upx", "hits": 2,
                               "first_offset": 4}
    assert s["families"][1] == {"family": "aspack", "hits": 1,
                                "first_offset": 15}
    print("test_family_summary_ranks_and_tracks_first_offset: ok")


def test_annotate_hex_flags_rows():
    hits = search_blob(DATA, b"UPX!", "upx")
    rows = annotate_hex(DATA, hits, width=8)
    assert len(rows) == 3
    assert rows[0]["offset"] == 0
    assert rows[0]["hex"] == "4d 5a 90 00 55 50 58 21"
    assert rows[0]["ascii"] == "MZ..UPX!"
    assert rows[0]["hits"] == ["upx"]
    assert rows[1]["offset"] == 8
    assert rows[1]["hits"] == []
    assert rows[2]["ascii"] == "SPack"  # partial last row
    print("test_annotate_hex_flags_rows: ok")


def test_annotate_hex_empty():
    assert annotate_hex(b"", []) == []
    assert family_summary([]) == {"total": 0, "families": []}
    print("test_annotate_hex_empty: ok")


if __name__ == "__main__":
    test_family_summary_ranks_and_tracks_first_offset()
    test_annotate_hex_flags_rows()
    test_annotate_hex_empty()
    print("sigscan batch4 tests passed")
