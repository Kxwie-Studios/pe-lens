# Changelog

## v1.0.0

- Initial cross-platform Rust library and CLI release (`#![forbid(unsafe_code)]`).
- Added PE32 and PE32+ parser covering DOS/COFF/Optional headers, DLL mitigations (ASLR, DEP, CFG, ForceIntegrity), Rich Header decryption, sections, imports, exports, TLS callbacks, CodeView RSDS PDB extraction, Authenticode security directory, and PE overlays.
- Added exact Shannon entropy, 256-byte sliding-window entropy peak detection, SHA-256/BLAKE3 file fingerprints, and Mandiant-compatible Imphash calculation.
- Added static obfuscation and packing triage engine scoring RWX sections, high entropy, zero/minimal IAT stubs, TLS callbacks, anomalous entrypoints, overlays, and Win32/NT API capability buckets.
- Added ASCII/UTF-16LE string extraction with indicator triage and `--json` output for CI and LLM triage pipelines.
