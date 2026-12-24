# pe-lens

**PE32+ binary analyzer & interactive visual workstation** in Rust.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/releases/latest)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square)](#build--test)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Cross-platform desktop GUI workstation, CLI, standalone offline HTML report generator, and Rust library (`#![forbid(unsafe_code)]`) for analyzing Windows PE32 / PE32+ binaries. Double-clicking `pe-lens.exe` launches the interactive workstation window immediately with multi-file drag-and-drop, sliding-window entropy curves, clickable DLL-to-API capability graphs, packer/compiler signature detection, PE data directory & Rich header decoding, hex previews, and side-by-side binary diffing.

Prebuilt binaries are available on [Releases](https://github.com/Kxwie-Studios/pe-lens/releases/latest). See [CHANGELOG.md](./CHANGELOG.md) and [SECURITY.md](./SECURITY.md).

## Features

- **Instant Desktop GUI Workstation**: Running `pe-lens` with no arguments (or double-clicking `pe-lens-windows-x86_64.exe`) launches a standalone app window (`127.0.0.1`) with multi-file drag-and-drop, sample tabs, radial triage gauge, proportional PE memory map, hoverable 160-point entropy curve, clickable **DLL → Capability → API** SVG graph, inline entropy bars, hex/ASCII viewer, binary diffing, one-click `Export HTML` / `Export JSON`, and `Quit`.
- **Packer, Protector & Compiler Signatures**: Detects `UPX`, `VMProtect`, `Themida / WinLicense`, `Enigma`, `ASPack`, `MPRESS`, `Kiwi Shield`, `.NET / CLR`, `Rust`, `Go`, `PyInstaller`, `NSIS`, `Inno Setup`, `MSVC`, and `MinGW / GCC`.
- **Deep Memory-Safe PE32 / PE32+ Parser**: DOS/COFF/Optional headers, all 16 PE Data Directories, DLL mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `FORCE_INTEGRITY`, `NO_SEH`), standard & delay-load imports, exports, base relocations (`DIR64`/`HIGHLOW`/`ABSOLUTE`), TLS callbacks, `RSDS` PDB paths, Authenticode, and overlays.
- **MSVC Rich Header & Imphash**: Decrypts Rich headers and maps `prod_id` values to human-readable MSVC toolset names alongside Mandiant-compatible `imphash`, SHA-256, and BLAKE3 digests.
- **9-Bucket API Capability & Packing Triage**: Tags Win32/NT imports across `anti_debug`, `process_injection`, `dynamic_resolution`, `memory_protection`, `evasion_hooks`, `crypto`, `networking`, `persistence`, and `execution`, plus RWX/entropy/minimal-IAT/overlay scoring (`0–100`).
- **PE-to-PE Binary Diff & Offline HTML Reports**: Compare binaries via `pe-lens diff base.exe target.exe` (or drop two files into the GUI), render terminal Unicode entropy sparklines (`--graph`), and export single-file interactive HTML reports (`--html report.html`).

## Usage

### Interactive GUI Workstation

```bash
# Double-click pe-lens-windows-x86_64.exe or run with no arguments
pe-lens

# Open a binary directly in the standalone workstation window
pe-lens ui path/to/binary.exe
pe-lens path/to/binary.exe --ui

# Open in a regular browser tab instead of standalone app window
pe-lens ui --browser

# Export a standalone offline interactive HTML report
pe-lens path/to/binary.exe --html report.html
```

### CLI & Diffing

```bash
pe-lens path/to/binary.exe --graph
pe-lens path/to/binary.exe --imports --strings
pe-lens path/to/binary.exe --json > report.json
pe-lens diff baseline.exe protected.exe
```

### Library

```toml
[dependencies]
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.1.0" }
```

```rust
use pe_lens::{analyze_file, AnalyzeOptions};

let report = analyze_file("sample.exe", &AnalyzeOptions::default())?;
println!("score={}/100 ({}) sigs={}", report.triage.score, report.triage.verdict, report.triage.signatures.len());
```

## Build & Test

Requires Rust stable (`1.80+`). Runs on Windows, Linux, and macOS.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT — see [LICENSE](LICENSE).
