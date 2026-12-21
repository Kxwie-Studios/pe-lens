# pe-lens

**PE32+ binary analyzer & interactive visual workstation** in Rust.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/releases/latest)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square)](#build--test)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Cross-platform CLI, local visual GUI workstation, standalone interactive HTML report generator, and Rust library (`#![forbid(unsafe_code)]`) for analyzing Windows PE32 / PE32+ binaries. Inspects sliding-window entropy curves, interactive DLL-to-API capability graphs, PE memory maps, entrypoint/section hex dumps, decoded MSVC Rich headers, delay-load imports, base relocations, imphash, TLS callbacks, and side-by-side binary diffs.

Prebuilt binaries are available on [Releases](https://github.com/Kxwie-Studios/pe-lens/releases/latest). See [CHANGELOG.md](./CHANGELOG.md) and [SECURITY.md](./SECURITY.md).

## Features

- **Interactive Visual Workstation GUI (`pe-lens ui`)**: Zero-dependency local web workstation (`127.0.0.1`) with drag-and-drop PE upload, multi-binary switcher, radial triage gauge, proportional PE section memory map, hoverable sliding-window entropy curve chart, interactive **DLL → Capability → API** SVG relationship graph, formatted hex/ASCII viewer, and side-by-side binary diffing.
- **Standalone Offline HTML Reports (`--html report.html`)**: Exports a single self-contained HTML file with all interactive graphs, tables, and hex dumps (zero external CDNs).
- **Deep Memory-Safe PE32 / PE32+ Parser**: DOS/COFF/Optional headers, DLL mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `FORCE_INTEGRITY`, `NO_SEH`), standard & delay-load imports, exports, base relocations (`DIR64`/`HIGHLOW`/`ABSOLUTE`), TLS callbacks, `RSDS` PDB paths, Authenticode, and overlays.
- **MSVC Rich Header & Imphash**: Decrypts Rich headers and maps `prod_id` values to human-readable MSVC toolset names (`Utc1900_CPP`, `Linker1400`, `Masm1400`, etc.) alongside Mandiant-compatible `imphash`, SHA-256, and BLAKE3 digests.
- **9-Bucket API Capability & Packing Triage**: Tags Win32/NT imports across `anti_debug`, `process_injection`, `dynamic_resolution`, `memory_protection`, `evasion_hooks`, `crypto`, `networking`, `persistence`, and `execution`, plus RWX/entropy/minimal-IAT/overlay scoring (`0–100`).
- **PE-to-PE Binary Diff & Terminal Sparklines**: Compare two binaries via `pe-lens diff base.exe target.exe` and render Unicode entropy sparklines + section bars right in the terminal (`--graph`).

## Usage

### Interactive GUI Workstation

```bash
# Launch empty drag-and-drop workstation in your browser
pe-lens ui

# Open a binary directly in the visual GUI
pe-lens ui path/to/binary.exe
pe-lens path/to/binary.exe --ui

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
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v2.0.0" }
```

```rust
use pe_lens::{analyze_file, AnalyzeOptions};

let report = analyze_file("sample.exe", &AnalyzeOptions::default())?;
println!("score={}/100 ({}) links={}", report.triage.score, report.triage.verdict, report.triage.api_graph.links.len());
```

## Build & Test

Requires Rust stable (`1.80+`). Runs on Windows, Linux, and macOS.

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release
```

## License

MIT — see [LICENSE](LICENSE).
