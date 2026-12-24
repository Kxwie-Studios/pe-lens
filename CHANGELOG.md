# Changelog

## v2.1.0

### Added
- Double-clicking `pe-lens` (launching with zero arguments) now starts the visual workstation GUI directly instead of printing CLI help and exiting.
- Standalone desktop app window launch on Windows (`msedge --app` / `chrome --app` with automatic fallback to the default browser; `--browser` opens a standard browser tab).
- Packer, protector, runtime, and compiler signature detection (`UPX`, `VMProtect`, `Themida / WinLicense`, `Enigma`, `ASPack`, `MPRESS`, `Kiwi Shield`, `.NET / CLR`, `Rust`, `Go`, `PyInstaller`, `NSIS`, `Inno Setup`, `MSVC`, `MinGW / GCC`).
- Full active PE Data Directories inspector (`Export` through `CLRRuntime` with RVA, size, and mapped section) in the `PE Internals` tab.
- Multi-file drag-and-drop / file picker, per-sample tab close, inline section entropy bars, clickable API pills jumping straight into filtered Imports, IOC category filter pills, expanded Binary Diff (added/removed sections and imports), one-click `Export HTML` from the live GUI, and graceful `Quit` server shutdown (`POST /api/shutdown`).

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
