# pe-lens

**PE32+ binary analyzer & interactive visual workstation** in Rust.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/releases/latest)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square)](#build--test)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Cross-platform desktop GUI workstation, CLI, standalone offline HTML report generator, and Rust library (`#![forbid(unsafe_code)]`) for analyzing Windows PE32 / PE32+ binaries. Double-clicking `pe-lens.exe` launches the interactive workstation window immediately with multi-file drag-and-drop, EntryPoint x86/x86_64 disassembly, crypto constant scanning, sliding-window entropy & 256-bin byte histogram / Chi-Square analysis, clickable DLL-to-API capability graphs, PE resources/manifests/Authenticode inspection, live full-file hex paging, YARA rule generation, and side-by-side binary diffing.

Prebuilt binaries are available on [Releases](https://github.com/Kxwie-Studios/pe-lens/releases/latest). See [CHANGELOG.md](./CHANGELOG.md) and [SECURITY.md](./SECURITY.md).

## Features

- **Instant Desktop GUI Workstation**: Running `pe-lens` with no arguments (or double-clicking `pe-lens-windows-x86_64.exe`) launches a standalone app window (`127.0.0.1`) with multi-file drag-and-drop, sample tabs, radial triage gauge, proportional PE memory map, hoverable/clickable entropy curve + 256-bin byte histogram (`χ²`), clickable **DLL → Capability → API** SVG graph, live paged hex browser (`GET /api/hex`), EntryPoint disassembly, binary diffing, interactive YARA generator, `Export HTML`/`Export JSON`, and `Quit`.
- **EntryPoint Disassembler & Crypto Constant Scanner**: Zero-unsafe pure-Rust x86/x86_64 decoder for the first 32 EntryPoint instructions (`endbr64`, RIP-relative targets, `PEB`/`TEB` access, `syscall`, `rdtsc`, `cpuid`) plus binary scanner for AES S-Box/Inv-S-Box, SHA-256/SHA-512/BLAKE3/MD5 IVs & round tables, ChaCha20/Salsa20, Blowfish, and CRC32/CRC32C.
- **Deep Memory-Safe PE32 / PE32+ Parser**: DOS/COFF/Optional headers, COFF `/N` long section names, Optional Header CheckSum verification, UTC COFF timestamps (`REPRO`-aware), all 16 Data Directories, mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `CET`, `GS`, `FORCE_INTEGRITY`, `NO_SEH`), `LoadConfig`, standard & delay-load imports, full/forwarded exports, base relocations, TLS callbacks, `RSDS` PDB paths, `WIN_CERTIFICATE` Authenticode signer hints, `DIR_RESOURCE` (`VS_VERSION_INFO`, `RT_MANIFEST`, UAC level), and EOF + pre-Authenticode hidden overlays.
- **MSVC Rich Header Verification, Imphash & Signatures**: Decrypts and Rol32-verifies Rich headers (up to VS 2022) alongside Mandiant `imphash`, SHA-256, BLAKE3, and packer/runtime/compiler signatures (`UPX`, `VMProtect`, `Themida`, `Enigma`, `ASPack`, `MPRESS`, `Kiwi Shield`, `.NET`, `Rust`, `Go`, `PyInstaller`, `NSIS`, `Inno Setup`, `MSVC`, `MinGW`).
- **10-Bucket API Capability Triage & YARA Generation**: Tags Win32/NT APIs across 10 capability buckets (including `privilege_creds`), runs O(N) peak-window entropy and section-expansion checks, attributes IOCs (`url`, `ipv4`, `registry`, `pipe`, `unc`, `script`, `pdb`) with file offset and section, and generates ready-to-use YARA rules (`--yara` or GUI tab).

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

### CLI, Disassembly, YARA & Diffing

```bash
pe-lens path/to/binary.exe --graph --disasm
pe-lens path/to/binary.exe --yara > rule.yar
pe-lens path/to/binary.exe --imports --strings
pe-lens path/to/binary.exe --json > report.json
pe-lens diff baseline.exe protected.exe
```

### Library

```toml
[dependencies]
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.2.0" }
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
