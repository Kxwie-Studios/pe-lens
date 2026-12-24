# pe-lens

**PE32+ binary analyzer & interactive visual workstation** in Rust.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/releases/latest)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square)](#build--test)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Cross-platform desktop GUI workstation, CLI, standalone offline HTML report generator, and Rust library (`#![forbid(unsafe_code)]`) for analyzing Windows PE32 / PE32+ binaries. Double-clicking `pe-lens.exe` launches the interactive workstation window immediately with multi-file drag-and-drop, EntryPoint x86/x64/ARM64 disassembly with IAT call resolution & CFG graph, `.NET` CLR `BSJB` metadata parsing, crypto constant scanning, sliding-window entropy & 256-bin byte histogram / Chi-Square analysis, clickable DLL-to-API capability graphs, PE resources/manifests/Authenticode inspection, live binary pattern search & hex paging, YARA rule generation, batch scanning, and side-by-side binary diffing.

Prebuilt binaries are available on [Releases](https://github.com/Kxwie-Studios/pe-lens/releases/latest). See [CHANGELOG.md](./CHANGELOG.md) and [SECURITY.md](./SECURITY.md).

## Features

- **Instant Desktop GUI Workstation**: Running `pe-lens` with no arguments (or `pe-lens ui a.exe b.exe`) launches a standalone app window (`127.0.0.1`) protected by a per-session CSRF token with multi-file drag-and-drop, sample tabs, radial triage gauge, proportional PE memory map, hoverable/clickable entropy curve + 256-bin byte histogram (`χ²`), clickable **DLL → Capability → API** SVG graph, live wildcard hex/ASCII/UTF-16 search (`GET /api/search`) and paged hex browser (`GET /api/hex`), EntryPoint disassembly + interactive SVG CFG graph, binary diffing, interactive YARA generator, `Export HTML`/`Export JSON`, and `Quit`.
- **EntryPoint Disassembler (x86/x64/ARM64), CFG & Crypto Scanner**: Zero-unsafe pure-Rust decoder inspecting up to 64 EntryPoint instructions (512 bytes) with IAT symbol resolution (`DLL!Func`), basic-block CFG construction, and RE annotations (`PEB`/`TEB` access, `syscall`, `rdtsc`, `cpuid`, `endbr64`), plus binary scanner for AES S-Box/Inv-S-Box, SHA-256/SHA-512/BLAKE3/MD5 IVs & round tables, ChaCha20/Salsa20, Blowfish, and CRC32/CRC32C.
- **Deep Memory-Safe PE32 / PE32+ & `.NET` CLR Parser**: DOS/COFF/Optional headers, COFF `/N` long section names, Optional Header CheckSum verification, UTC COFF timestamps (`REPRO`-aware), all 16 Data Directories, mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `CET`, `GS`, `FORCE_INTEGRITY`, `NO_SEH`), `LoadConfig`, standard & delay-load imports, full/forwarded/aliased exports (up to 16,384), base relocations, TLS callbacks, `RSDS` PDB path + GUID + age, `.NET` `IMAGE_COR20_HEADER` + `BSJB` metadata (`#~`/`#-`, `Assembly`, `AssemblyRef`, `TypeDef`/`MethodDef`), `WIN_CERTIFICATE` Authenticode signer hints, `DIR_RESOURCE` (`VS_VERSION_INFO`, `RT_MANIFEST`, UAC level), and EOF + pre-Authenticode hidden overlays.
- **MSVC Rich Header Verification, Mandiant Imphash & Signatures**: Decrypts and Rol32-verifies Rich headers alongside Mandiant `imphash` (including `ws2_32`/`wsock32`/`oleaut32` ordinal resolution), SHA-256, BLAKE3, and packer/runtime/compiler signatures (`UPX`, `VMProtect`, `Themida`, `Enigma`, `ASPack`, `MPRESS`, `Kiwi Shield`, `.NET`, `Rust`, `Go`, `PyInstaller`, `NSIS`, `Inno Setup`, `MSVC`, `MinGW`).
- **10-Bucket API Capability Triage, Batch CLI & YARA Generation**: Scores Win32/NT API capabilities, crypto constants, `.NET` `#-` uncompressed metadata, O(N) peak-window entropy, and section expansion; scans directories with `pe-lens batch`; attributes IOCs (`url`, `ipv4`, `registry`, `pipe`, `unc`, `script`, `pdb`); and generates entrypoint-anchored YARA rules (`$ep at pe.entry_point` with rel32 wildcards).

## Usage

### Interactive GUI Workstation

```bash
# Double-click pe-lens-windows-x86_64.exe or run with no arguments
pe-lens

# Open one or more binaries directly in the standalone workstation window
pe-lens ui path/to/binary.exe
pe-lens ui baseline.exe protected.exe
pe-lens path/to/binary.exe --ui

# Open in a regular browser tab instead of standalone app window
pe-lens ui --browser

# Export a standalone offline interactive HTML report
pe-lens path/to/binary.exe --html report.html
```

### CLI, Disassembly, YARA & Diffing

```bash
pe-lens path/to/binary.exe --graph --disasm
pe-lens path/to/binary.exe --yara > rule.yar
pe-lens path/to/binary.exe --imports --strings
pe-lens path/to/binary.exe --json > report.json
pe-lens diff baseline.exe protected.exe
pe-lens batch path/to/samples --recursive --json
```

### Library

```toml
[dependencies]
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.3.0" }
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
