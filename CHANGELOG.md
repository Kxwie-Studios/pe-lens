# Changelog

## v2.0.0

### Added
- Built-in interactive local web GUI workstation (`pe-lens ui [file]` / `--ui`) with drag-and-drop PE upload, multi-binary tab switching, and zero external dependencies (`#![forbid(unsafe_code)]`).
- Standalone single-file offline interactive HTML report export (`pe-lens <file> --html report.html`).
- Interactive SVG visualizations: radial triage score gauge, proportional PE section memory map bar, hoverable 160-point sliding-window entropy curve with section bands and thresholds, and clickable **DLL → Capability → API** relationship graph.
- Entrypoint (128B) and per-section (256B) formatted hex + ASCII inspector.
- Delay-load import table (`DIR_DELAY_IMPORT`) parsing, Base Relocation (`DIR_BASERELOC`) breakdown (`DIR64`/`HIGHLOW`/`ABSOLUTE`), `NO_SEH` mitigation flag, and MSVC Rich Header product-ID toolset decoding.
- Expanded Win32/NT API capability triage to 9 buckets (`networking`, `persistence`, `execution` added alongside `anti_debug`, `process_injection`, `dynamic_resolution`, `memory_protection`, `evasion_hooks`, `crypto`) plus structured `api_graph` JSON output.
- PE-to-PE binary diffing (`pe-lens diff <baseline> <candidate> [--json]`) and terminal Unicode entropy sparklines / section bars (`--graph`).

## v1.0.0

- Initial cross-platform Rust PE32/PE32+ analyzer library and CLI with Shannon entropy, Rich headers, imphash, TLS callbacks, PDB extraction, API triage, and `--json` output.
