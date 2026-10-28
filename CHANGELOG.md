# Changelog

## 0.2.0 - 2026-10-28

- `search_blob()` — locate every occurrence of a byte pattern with
  hex context (analyst workflow for "where does this land")
- `suspicion_score()` — explainable 0-100 heuristic score from
  signature hits and entropy signals

## 0.1.0 - 2026-10-18

- Initial release
- `identify()` / `identify_file()` / `summarize()` API
- YARA-style `Signature` engine with offset hints
- Built-in database: PE32/PE32+/ELF/Mach-O anchors, UPX/ASPack/
  MPRESS/Themida/VMProtect packers, Go/Rust/GCC/MSVC runtimes
- `python -m sigscan` CLI
