<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="pe-lens logo" />
  <h1>pe-lens</h1>
  <p><strong>Memory-safe PE32+ binary inspector and local desktop workbench in Rust</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/pe-lens/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#build--test"><img src="https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square" alt="Rust 1.80+" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Standalone desktop workbench, CLI, offline HTML reporter, and Rust crate (<code>#![forbid(unsafe_code)]</code>) for inspecting Windows PE32 and PE32+ binaries. Drop any <code>.exe</code>, <code>.dll</code>, or <code>.sys</code> into the window for function-bounded x86/x64/ARM64 disassembly, CFG graphs, code xrefs, .NET CLR metadata, wildcard byte search, binary diffing, and YARA rules.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/pe-lens/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a>
  </p>
</div>

## What it does

- **Local desktop workbench (`pe-lens` / `pe-lens ui`)**: Launches a standalone app window on `127.0.0.1` protected by a per-session CSRF token, loopback `Host` allowlist, and `X-Frame-Options: DENY` / CSP headers. Includes a searchable left rail for Functions (full paginated `/api/functions`), Sections, Imports, and Strings; a main viewport for Disasm & CFG, Capabilities flow graph, Sliding-Window Entropy Curve & byte histogram (`χ²`), PE Internals, YARA export, and Binary Diff (`/api/diff`); plus a collapsible bottom dock for paged Hex (`/api/hex`), wildcard Search (`/api/search`), and live Code Xrefs (`/api/xrefs`).
- **Pure-Rust x86/x64/ARM64 disassembler, CFG & xrefs**: Decodes EntryPoint and `.pdata`/Export/TLS functions clamped to `.pdata` bounds with inline IAT (`DLL!Func`), data-section string, crypto constant, and function-name annotations. Covers everyday x64/SSE2/bit-test/AES-NI/CRC32 and Windows ARM64 PAC/BTI/literal/shifted-register ops, builds clickable basic-block CFGs, and scans executable sections for cross-references to any RVA.
- **PE32/PE32+ & `.NET` CLR parser**: Reads DOS/COFF/Optional headers, COFF `/N` long section names, Optional Header CheckSum, Authentihash (SHA-256), UTC timestamps (`REPRO`-aware), all 16 Data Directories, exploit mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `CET`, `GS`, `FORCE_INTEGRITY`, `NO_SEH`), `LoadConfig`, standard & delay-load imports, full/forwarded exports, base relocations, TLS callbacks, `RSDS` PDB path/GUID/age, `.NET` `BSJB` metadata (`#~`/`#-`, `Assembly`, `AssemblyRef`, `TypeDef`/`MethodDef`), Authenticode signer CN hints, `VS_VERSION_INFO`/`RT_MANIFEST` resources, and both pre-Authenticode and EOF overlays.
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

### CLI, disassembly, YARA & diffing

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
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.5.0" }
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
