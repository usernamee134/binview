# Binview

![Binview inspecting an ELF64 binary with the default Omarchy theme](docs/screenshot.png)

Native ELF and PE binary format inspector, Shannon entropy analyzer, string extractor, and virtualized `mmap` hex viewer built for Omarchy Linux (C++17 + Qt Quick).

No shelling out to `file`, `readelf`, or `checksec`: `binview` maps the target file directly into memory and parses ELF32/ELF64 (little- and big-endian), PE32/PE32+ (`.exe`/`.dll`), and raw binary files natively in C++.

## Features

- **Native Binary Parsing (`mmap`)**: Parses ELF headers, program headers, section headers, `PT_DYNAMIC`, `.dynsym`/`.symtab`, and PE DOS/COFF/Optional headers, sections, Import Directory Table, and Export Directory Table with strict bounds checking.
- **First-Principles Security Mitigations**: Computes `PIE`, `NX`, `RELRO` (Full/Partial/None), `Stack Canary`, `FORTIFY`, `RPATH/RUNPATH` for ELF and `ASLR`, `HighEntropyVA`, `DEP/NX`, `CFG`, `NoSEH`, `Authenticode`, `.NET/CLR` for PE directly from binary structures.
- **Shannon Entropy & Section Map**: Calculates overall and per-section entropy, renders a 128-bucket entropy graph with a `7.2` packed/encrypted threshold line, and provides a clickable proportional section map.
- **Fast Filterable Symbols & Strings**: Extracts ASCII and UTF-16LE strings with section and virtual-address mapping; filters imports, exports, and symbols interactively.
- **Virtualized `mmap` Hex Viewer**: Zero-copy 16-bytes-per-row hex + ASCII viewer with `Ctrl+G` jump by virtual address (`VA`) or file offset, section jump chips, and one-click copy as Hex, C array, or Python `bytes`.
- **Omarchy Native**: Follows Omarchy's active accent color, Hyprland corner radius, and language (`en`, `ru`, `da`) live; opens files via `xdg-desktop-portal`, drag-and-drop, or CLI argument, and auto-reloads on recompile.

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+O` | Open binary file (via xdg-desktop-portal) |
| `1` – `5` | Switch tabs (Overview / Sections / Symbols / Strings / Hex) |
| `Ctrl+G` | Jump to file offset or virtual address (`VA`) in Hex |
| `R` | Reload current file |
| `J` | Copy JSON summary to clipboard |
| `?` | Toggle shortcut overlay |
| `Q` | Quit |

## CLI

```sh
binview [file]                         # Launch GUI (optionally opening file)
binview inspect <file> [--json]        # Inspect headers, mitigations, sections, triage
binview sections <file>                # List sections with addresses, permissions, entropy
binview strings <file> [--min N]       # Extract ASCII & UTF-16LE strings
```

## Build, Test, Install

```sh
./bin/build                # Compile build/binview with qmake6 + make
./bin/test                 # Run offscreen Qt Test suite
./bin/install              # Build and install Arch package (launcher + icon)
```

## License

MIT — see [LICENSE](LICENSE).
