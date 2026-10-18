"""Tests for sigscan: signature engine, file identification."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from sigscan import identify, identify_file, summarize, Signature


def _mz_upx():
    # minimal PE-ish blob: MZ header + PE marker + UPX! signature
    return b"MZ\x90\x00" + b"\x00" * 0x74 + b"PE\x00\x00" + b"UPX!demo"


def test_identify_finds_upx_pe():
    hits = identify(_mz_upx())
    names = [s.name for s in hits]
    assert "PE32+" in names, names
    assert "UPX" in names, names
    print("test_identify_finds_upx_pe: ok")


def test_identify_elf():
    hits = identify(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    assert any(s.name == "ELF" for s in hits)
    print("test_identify_elf: ok")


def test_identify_file_path():
    tmp = Path(tempfile.mkdtemp())
    p = tmp / "sample.bin"
    p.write_bytes(_mz_upx())
    names = [s.name for s in identify_file(p)]
    assert "UPX" in names
    print("test_identify_file_path: ok")


def test_custom_signature():
    s = Signature("custom", [(b"c0ffee", None)], family="test")
    assert s.match(b"xx c0ffee yy")
    assert not s.match(b"xx c0ff ee")
    print("test_custom_signature: ok")


def test_summarize_shape():
    out = summarize(_mz_upx())
    assert out["size"] == len(_mz_upx())
    assert 0 <= out["shannon_entropy"] <= 8
    assert any(m["name"] == "UPX" for m in out["matches"])
    print("test_summarize_shape: ok")


if __name__ == "__main__":
    test_identify_finds_upx_pe()
    test_identify_elf()
    test_identify_file_path()
    test_custom_signature()
    test_summarize_shape()
    print("sigscan tests passed")
