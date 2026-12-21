# pe-lens

**PE32+ binary & obfuscation analyzer** in Rust.

[![CI](https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/pe-lens/ci.yml?branch=main&style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/actions)
[![Release](https://img.shields.io/github/v/release/Kxwie-Studios/pe-lens?style=flat-square)](https://github.com/Kxwie-Studios/pe-lens/releases/latest)
[![Rust 1.80+](https://img.shields.io/badge/Rust-1.80%2B-informational?style=flat-square)](#build--test)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)](./LICENSE)

Cross-platform CLI and Rust library (`#![forbid(unsafe_code)]`) for inspecting Windows PE32 / PE32+ binaries. Computes section and sliding-window Shannon entropy, decodes MSVC Rich headers, calculates Imphash, extracts TLS callbacks and CodeView PDB paths, flags packing/anti-tamper heuristics, and emits clean terminal summaries or structured JSON for automated and LLM triage pipelines.

See [Releases](https://github.com/Kxwie-Studios/pe-lens/releases/latest), [CHANGELOG.md](./CHANGELOG.md), and [SECURITY.md](./SECURITY.md).

## Features

- **Memory-safe PE32 / PE32+ parser**: Bounds-checked DOS, COFF, Optional Header, data directories, DLL mitigations (`ASLR`, `HIGH_ENTROPY_VA`, `DEP`, `CFG`, `FORCE_INTEGRITY`), Authenticode presence, and overlay extraction.
- **Entropy & packing detection**: Per-section Shannon entropy, 256-byte sliding-window peak entropy, virtual-vs-raw expansion checks, RWX section detection, and entrypoint anomaly scoring (`0–100`).
- **Reverse-engineering artifacts**: MSVC Rich Header XOR decoding (`prod_id`, `build_id`, count), Mandiant-compatible `imphash`, SHA-256 and BLAKE3 digests, TLS callback RVAs, export tables, and `RSDS` PDB path extraction.
- **API capability triage**: Maps imported Win32/NT APIs into capability buckets (`anti_debug`, `process_injection`, `dynamic_resolution`, `memory_protection`, `evasion_hooks`, `crypto`) and detects zero/minimal-IAT loaders.
- **String & indicator scan**: Extracts ASCII and UTF-16LE strings with URL, IPv4, registry path, and Windows path triage.
- **Structured `--json` output**: Machine-readable reports designed for CI checks and automated reverse-engineering benchmarks (such as [evalspec](https://github.com/Kxwie-Studios/evalspec)).

## Usage

### CLI

```bash
pe-lens path/to/binary.exe
pe-lens path/to/binary.exe --imports --strings
pe-lens path/to/binary.exe --json
pe-lens path/to/binary.exe --json --min-str 6 > report.json
```

### Library

```toml
[dependencies]
pe-lens = { git = "https://github.com/Kxwie-Studios/pe-lens.git", tag = "v1.0.0" }
```

```rust
use pe_lens::{analyze_file, AnalyzeOptions};

let report = analyze_file("sample.exe", &AnalyzeOptions::default())?;
println!("imphash={:?} score={}/100 ({})", report.imphash, report.triage.score, report.triage.verdict);
for finding in &report.triage.findings {
    println!("[{}] {}: {}", finding.severity, finding.id, finding.detail);
}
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
