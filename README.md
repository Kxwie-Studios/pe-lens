<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="pe-lens logo" />
  <h1>pe-lens</h1>
  <p><strong>Memory-safe PE, ELF, and Mach-O binary inspector, MCP server, and local workbench in Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/pe-lens/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Standalone desktop workbench, CLI, stdio MCP server, offline HTML reporter, and Rust crate (<code>#![forbid(unsafe_code)]</code>) for inspecting Windows PE32/PE32+, Linux ELF32/ELF64, and macOS Mach-O/Universal binaries. Powered by <code>iced-x86</code> for full x86/x64 disassembly (including AVX2/AVX-512, VEX/EVEX, AES-NI, SHA-NI) alongside ARM64 disassembly, recursive-descent CFG with jump-table detection, local MSF 7.00 PDB symbol loading, .NET CLR metadata, wildcard byte search, binary diffing, and YARA export.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## What it does

- **Local desktop workbench (`pe-lens` / `pe-lens ui`)**: Launches a standalone app window on `127.0.0.1` protected by a per-session CSRF token, loopback `Host` allowlist, and `X-Frame-Options: DENY` / CSP headers. Includes a searchable left rail for Functions (full paginated `/api/functions`), Sections, Imports, and Strings; a main viewport for Disasm & CFG, Capabilities flow graph, Sliding-Window Entropy Curve & byte histogram (`χ²`), PE Internals, YARA export, and Binary Diff (`/api/diff`); plus a collapsible bottom dock for paged Hex (`/api/hex`), wildcard Search (`/api/search`), and live Code Xrefs (`/api/xrefs`).
- **Full x86/x64 (`iced-x86`) and ARM64 disassembler, recursive CFG & PDB symbols**: Uses `iced-x86` for complete x86/x64 instruction decoding (SSE/AVX2/AVX-512, VEX/EVEX, AES-NI, SHA-NI, `SYSCALL`, `RDTSC`, `CPUID`) plus an ARM64 decoder. Runs recursive-descent CFG construction with switch jump-table recovery, auto-loads matching sibling `.pdb` files (MSF 7.00 DBI public and procedure symbols in pure safe Rust), and annotates IAT (`DLL!Func`), data-section strings, crypto constants, and code cross-references.
- **PE32/PE32+, ELF32/ELF64, Mach-O/Universal & `.NET` CLR parsers**: Parses Windows PE headers, all 16 Data Directories, Authentihash (SHA-256), exploit mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `CET`, `GS`, `FORCE_INTEGRITY`, `NO_SEH`), `LoadConfig`, imports, exports, relocations, TLS callbacks, `RSDS` PDB metadata, `.NET` `BSJB` tables, Authenticode signer hints, resources, and overlays. Automatically detects and inspects Linux ELF32/ELF64 (segments, sections, `DT_NEEDED`, symbols, `PIE`/`NX`/`RELRO`/`Canary`/`Fortify`) and macOS Mach-O 64 / Universal Fat binaries (`LC_SEGMENT_64`, `LC_LOAD_DYLIB`, `LC_MAIN`, `LC_SYMTAB`, `LC_UUID`, `LC_CODE_SIGNATURE`).
- **Stdio MCP server (`pe-lens mcp`)**: Exposes `analyze_binary`, `disassemble_function`, `get_xrefs`, `search_bytes`, and `diff_binaries` over JSON-RPC 2.0 stdio so AI coding and reversing agents can inspect PE, ELF, and Mach-O targets directly.
- **Signatures, crypto scanner & binary diffing**: Rol32-verifies MSVC Rich headers (through VS2022/14.40), computes Mandiant `imphash` (with `ws2_32`/`wsock32`/`oleaut32` ordinal mapping), scans for AES/SHA/BLAKE3/ChaCha20/MD5/Blowfish/CRC32 tables, flags packers/runtimes/compilers (`UPX`, `VMProtect`, `Themida`, `Enigma`, `ASPack`, `MPRESS`, `Kiwi Pack`, `Kiwi Shield`, `.NET`, `ConfuserEx`, `Rust`, `Go`, `Nim`, `Zig`, `PyInstaller`, `AutoIt`, `NSIS`, `Inno Setup`, `MSVC`, `Clang / LLVM`, `MinGW`), and diffs two PEs down to mitigations, EntryPoint disassembly, and section byte hunks.

## Usage

### Desktop workbench

```bash
# Double-click pe-lens-windows-x86_64.exe or run with no arguments
pe-lens

# Open one or more binaries directly in the standalone window
pe-lens ui path/to/binary.exe
pe-lens ui baseline.exe protected.exe

# Open in a regular browser tab instead of an app window
pe-lens ui --browser

# Export a single-file offline HTML report
pe-lens path/to/binary.exe --html report.html
```

### CLI, MCP server, disassembly, YARA & diffing

```bash
pe-lens path/to/binary.exe --graph --disasm
pe-lens path/to/linux_elf --json > elf.json
pe-lens path/to/macos_bin --json > macho.json
pe-lens path/to/binary.exe --yara > rule.yar
pe-lens path/to/binary.exe --imports --strings
pe-lens diff baseline.exe protected.exe
pe-lens batch path/to/samples --recursive --json
pe-lens mcp
```

### Library

```toml
[dependencies]
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.6.0" }
```

```rust
use pe_lens::{analyze_file, AnalyzeOptions};

let report = analyze_file("sample.exe", &AnalyzeOptions::default())?;
println!("score={}/100 ({}) auth={:?}", report.triage.score, report.triage.verdict, report.pe.authentihash);
```

## Build & test

Requires Rust stable (`1.80+`). Runs on Windows, Linux, and macOS.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## License

MIT, see [LICENSE](LICENSE).
