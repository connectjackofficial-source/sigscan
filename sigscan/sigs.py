"""Built-in signature database for sigscan.

Each entry: Signature(name, [(pattern, offset_hint)], version, family).
A pattern is a str (ASCII, matched case-insensitively) or bytes.
offset_hint is an absolute offset (e.g. MZ header at 0) or None for
"anywhere in file".
"""
from .engine import Signature


def _t(tool: str, patterns, version: str = "", family: str = "packer"):
    return Signature(tool, patterns, version=version, family=family)


SIGNATURES = [
    # ---- container / file-type anchors -------------------------------
    _t("PE32", [(b"MZ", 0)], family="container"),
    _t("PE32+", [(b"MZ", 0), (b"PE\x00\x00", 0x78)], family="container"),
    _t("ELF", [(b"\x7fELF", 0)], family="container"),
    _t("Mach-O", [(b"\xfe\xed\xfa\xcf", 0)], family="container"),

    # ---- packers (reversing bread-and-butter) ------------------------
    _t("UPX", [(b"UPX!", None)], version="1.x"),
    _t("ASPack", [(b"ASPack", None)]),
    _t("MPRESS", [(b"MPRESS", None)]),
    _t("Themida", [(b"Themida", None)]),
    _t("VMProtect", [(b"VMProtect", None)]),

    # ---- language runtimes / toolchains ------------------------------
    _t("Go", [(b"Go build ID:", None), (b"\xff Go buildinf:", None)],
       family="runtime"),
    _t("Rust", [(b"rustc", None)], family="runtime"),
    _t("GCC", [(b"GCC: (", None)], family="runtime"),
    _t("MSVC", [(b"Rich", None)], family="runtime"),

    # ---- scripts embedded in binaries --------------------------------
    _t("Python zipapp", [(b"PK\x03\x04", None), (b"__main__.py", None)],
       family="runtime"),
]
