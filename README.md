# sigscan

Zero-dependency binary toolchain fingerprinting. Feed it a file, get
back which packers, compilers or runtimes produced it — the first
question any reverse engineer asks about an unknown binary.

```
sigscan sample.bin
# PE32+  (container)
# UPX   (packer, version 1.x)
# shannon_entropy 6.4, size 4096
```

## Why

Malware analysts triage hundreds of samples a day. Before you open a
binary in a disassembler you want to know: is it packed (UPX, ASPack,
MPRESS, Themida, VMProtect)? Is it Go, Rust, GCC or MSVC? sigscan gives
the instant answer with a tiny YARA-style signature engine and no
third-party dependencies.

## Use

```python
from sigscan import identify, summarize

data = open("sample.bin", "rb").read()
for sig in identify(data):
    print(sig.name, sig.family, sig.version)

print(summarize(data))
```

Or from the CLI:

```
python -m sigscan sample.bin --summary
```

## Adding signatures

Signatures live in `sigscan/sigs.py`. A signature is a name, a list of
`(pattern, offset_hint)` pairs, an optional version and a family:

```python
_t("MyTool", [(b"\x90\x90\x90", None)], version="2.0", family="packer")
```

`None` offset means "anywhere in the file"; an integer anchors the
pattern at that byte offset (e.g. the MZ header at 0).

## Scope

- [x] PE32 / PE32+ / ELF / Mach-O anchors
- [x] UPX, ASPack, MPRESS, Themida, VMProtect
- [x] Go, Rust, GCC, MSVC runtimes
- [x] custom signatures, CLI, entropy summary

See [ROADMAP.md](ROADMAP.md) for what is next.

## License

MIT — see [LICENSE](LICENSE).
