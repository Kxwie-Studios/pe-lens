<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="pe-lens logo" />
  <h1>pe-lens</h1>
  <p><strong>Memory-safe PE32+ binary inspector and local desktop UI in Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/pe-lens/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Standalone GUI, CLI, offline HTML reporter, and Rust crate (<code>#![forbid(unsafe_code)]</code>) for inspecting Windows PE32 and PE32+ binaries. Drop any <code>.exe</code>, <code>.dll</code>, or <code>.sys</code> into the window for x86/x64/ARM64 entry-point disasm, CFG graphs, .NET CLR metadata, wildcard byte search, diffing, and YARA export.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## Features

- **Instant Desktop GUI Workstation**: Running `pe-lens` with no arguments (or `pe-lens ui a.exe b.exe`) launches a standalone app window (`127.0.0.1`) protected by a per-session CSRF token and loopback `Host` allowlist with multi-file drag-and-drop, sample tabs, radial triage gauge, proportional PE memory map, hoverable/clickable entropy curve + 256-bin byte histogram (`χ²`), clickable **DLL -> Capability -> API** SVG graph, `.pdata` / Export / TLS function explorer with on-demand `/api/disasm` disassembly + interactive SVG CFG graph, live wildcard hex/ASCII/UTF-16 search (`GET /api/search`) and paged hex browser (`GET /api/hex`), binary diffing, interactive YARA generator, `Export HTML`/`Export JSON`, and `Quit`.
- **Function & EntryPoint Disassembler (x86/x64/ARM64), CFG & Crypto Scanner**: Zero-unsafe pure-Rust decoder inspecting EntryPoint and on-demand `.pdata`/Export/TLS functions with exact IAT slot resolution (`DLL!Func`), basic-block CFG construction (`branch_taken`, `jump`, `fallthrough`, `backedge`), and RE annotations (`PEB`/`TEB` access, `syscall`, `rdtsc`, `cpuid`, `endbr64`), plus binary scanner for AES S-Box/Inv-S-Box, SHA-256/SHA-512/BLAKE3/MD5 IVs & round tables, ChaCha20/Salsa20, Blowfish, and CRC32/CRC32C.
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
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.4.0" }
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

MIT, see [LICENSE](LICENSE).
