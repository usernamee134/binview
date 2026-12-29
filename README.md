# Binview

![Binview inspecting an ELF64 binary with the default Omarchy theme](docs/screenshot.png)

Native ELF, PE and Mach-O binary format inspector, Shannon entropy analyzer, string extractor, and virtualized hex viewer built for Omarchy Linux (C++17 + Qt Quick).

No shelling out to `file`, `readelf`, or `checksec`: `binview` reads the target file into memory (files over 512 MiB are mapped instead) and parses ELF32/ELF64 (little- and big-endian), PE32/PE32+ (`.exe`/`.dll`), Mach-O, and raw binary files natively in C++.

## Features

- **Native Binary Parsing**: Parses ELF32/ELF64 (LE/BE), PE32/PE32+ (`.exe`/`.dll`), Mach-O (32/64-bit and universal), and raw binaries natively in C++ with strict bounds checking. Extracts GNU Build ID, ABI tag, x86-64 ISA level, PE compile timestamp, and PE **imphash** (compatible with pefile, including imports by ordinal).
- **Toolchain & Packer Identification**: Reports what produced the file as `Toolchain` — **Go** with its version from `.go.buildinfo`, **Rust** with its version, **UPX** (flagged as a triage finding, since a packed file's sections and symbols describe the stub and not the program), **PyInstaller**, `.NET/CLR`, and the GCC / Clang / rustc banners in `.comment`. A verdict resting only on supporting signals is labelled `(likely)`. Every signature is read from already-parsed names or from a fixed-size window, never from a pass over the file.
- **First-Principles Security Hardening Audit**: Computes `PIE`, `NX`, `RELRO` (Full/Partial/None), `Stack Canary`, `FORTIFY`, **Intel CET (`IBT` + `SHSTK`)**, **ARM64 (`BTI` + `PAC`)**, `TEXTREL`, `RPATH/RUNPATH` for ELF; `ASLR`, `HighEntropyVA`, `DEP/NX`, `CFG`, `CET: SHSTK`, `NoSEH`, `Authenticode`, `.NET/CLR` for PE; and `PIE` / `NX Stack` / `NX Heap` / `Stack Canary` / `FORTIFY` for Mach-O.
- **Shannon Entropy & Section Map**: Calculates overall and per-section entropy, renders a 128-bucket entropy graph with a `7.2` packed/encrypted threshold line, and provides a clickable proportional section map.
- **C++ Demangling & Fast Filtering**: Lists ELF (also without section headers), PE and Mach-O symbols with the library each PE and Mach-O import comes from, demangles C++ symbols natively with a bound on the output size, extracts ASCII and UTF-16LE strings with section and VA mapping, and filters interactively in GUI or via `--filter` in CLI.
- **Made for CTF**: PLT and GOT addresses next to every ELF import, the functions of a `.exe` or `.dll` even without symbols (64-bit) and the stubs its imports are called through, what calls or uses any function, import or string (`--xrefs`, or the **Used by** button in the window), the code that uses each string, a disassembler that names calls and strings (`--disasm`, x86 and ARM64), ROP gadgets (`--gadgets`), marks on imports such as `gets` and `system`, and a comparison of two versions of a file (`--diff`).
- **Virtualized Hex Viewer & Data Inspector**: Hex + ASCII viewer with `Ctrl+G` jump by VA/offset, `Ctrl+F` hex wildcard (`7f 45 ?? 46`) or text search, `Offset / VA` column toggle, live LE/BE Data Inspector (`uint8`–`uint64`, `float32`/`float64`), and copy as Hex, C array, or Python `bytes`.
- **Safe on Untrusted Files**: Control and bidi characters in names are escaped before they reach the terminal, the GUI shows them as plain text and makes no network requests, and rebuilding or truncating an open file (up to 512 MiB) does not crash the viewer.
- **Omarchy Native**: Follows Omarchy's active accent color, Hyprland corner radius, and language (`en`, `ru`, `da`) live; opens via `xdg-desktop-portal`, drag-and-drop, persistent recent files, or CLI, and auto-reloads on recompile.

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+O` | Open binary file (via xdg-desktop-portal) |
| `1` – `6` | Switch tabs (Overview / Sections / Symbols / Strings / Hex / Disasm) |
| `Ctrl+G` | Jump to file offset or virtual address (`VA`) in Hex |
| `Ctrl+F` | Search hex bytes (`7f 45 ?? 46`) or text in Hex |
| `R` | Reload current file |
| `J` | Copy JSON summary to clipboard |
| `?` | Toggle shortcut overlay |
| `Q` | Quit |

## CLI & Desktop Behavior

- **From a terminal**: `binview <file>` prints the compact inspection report directly to the terminal. Long outputs (`--json`, `--sections`, `--symbols`, `--strings`, `--all`) automatically open in `less -R` (alternate screen, leaving your terminal scrollback clean) when attached to a TTY — pass `-P` / `--no-pager` / `--stdout` to print them straight to the terminal instead (and `-p` / `--pager` to page the default summary).
- **From the desktop launcher / file manager**: `binview.desktop` runs `binview --gui %f` to open the Qt Quick interface (you can also force GUI from a terminal with `binview --gui [file]` or `binview open [file]`).

```sh
binview ./chall                        # Compact report directly in terminal
binview ./chall --all                  # Full symbols + strings in pager (less -R)
binview ./chall --strings --filter http # Filtered strings in pager
binview ./chall --hex 0x1000 128       # Hex + ASCII dump from VA or offset
binview ./chall --disasm main          # Disassemble a function, calls and strings named
binview ./chall --xrefs system       # Everything that calls or reaches system
binview ./chall --gadgets -f 'pop rdi'  # ROP gadgets
binview ./new --diff ./old             # What changed between two versions
binview ./chall --json                 # JSON report in pager (pipes raw automatically)
binview ./chall --json --symbols       # JSON report with the symbol list
binview ./chall --json -P              # Force JSON straight to terminal stdout
binview --gui ./chall                  # Force Qt Quick GUI window from terminal
```

## Build, Test, Install

```sh
./bin/build                # Compile build/binview with qmake6 + make
./bin/test                 # Run offscreen Qt Test suite
./bin/install              # Build and install Arch package (launcher + icon)
```

## License

MIT — see [LICENSE](LICENSE).
