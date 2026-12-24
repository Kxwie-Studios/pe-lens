# Changelog

## v2.2.0

### Added
- **Pure-Rust EntryPoint Disassembler (`src/disasm.rs`, `--disasm`)**: zero-unsafe x86/x86_64 decoder inspecting the first 32 EntryPoint instructions with resolved branch/RIP-relative targets and RE notes (`PEB access`, `TEB access`, `direct syscall`, `CET indirect branch target`, `timing / anti-debug`, `packer stub`).
- **Cryptographic Constant Scanner (`src/crypto.rs`)**: detects AES S-Box/Inv-S-Box, SHA-256/SHA-512/BLAKE3/MD5 IVs & round tables, ChaCha20/Salsa20, Blowfish, and CRC32/CRC32C tables with file offset, RVA, and section attribution.
- **256-Bin Byte Histogram & Chi-Square (`src/entropy.rs`)**: added interactive histogram toggle on the Entropy card (`Null %`, `ASCII %`, `High-Byte %`, `χ²` uniformity score) and upgraded `peak_window_entropy` to O(N) incremental sliding windows.
- **Resources, Manifest & Deep PE Internals**: parses `DIR_RESOURCE` (`VS_VERSION_INFO`, `RT_MANIFEST`, UAC `requestedExecutionLevel`), `LoadConfig` (`SecurityCookie` / `GS`, `GuardFlags`), `EX_DLLCHARACTERISTICS` (`CET`), `DEBUG_TYPE_REPRO`, PE Optional Header `CheckSum` verification, UTC COFF timestamps, Rich Header Rol32 checksum verification + VS2019/2022 toolset IDs, full/forwarded Exports (ordinals, RVAs, forwarders), COFF `/N` long section names, and `WIN_CERTIFICATE` Authenticode signer CN hints.
- **Live Full-File Hex Browser (`GET /api/hex`)**: bounded in-memory raw binary cache enabling offset/RVA jumping, 512-byte Prev/Next paging, and direct click-to-jump from the Memory Map, Entropy Curve, Crypto hits, and IOCs.
- **YARA Rule Generator (`src/yara.rs`, `--yara`, GUI tab)**: emits syntax-clean YARA rules with interactive toggle checkboxes (`imphash`, EntryPoint hex, PDB/IOC strings, filesize cap), copy, and `.yar` download.

### Fixed
- Guarded `rva_to_offset` against crafted PE integer overflow (`checked_add`), prevented 64-bit VA truncation in `to_rva`/TLS callbacks, and added `iat_rva` fallback when `ilt_rva` is unmapped.
- Detected hidden pre-Authenticode overlays, labeled Authenticode bytes properly in `section_for_offset`, eliminated `.NET` minimal-IAT false positives, extended signature scanning to both head and EOF tail, merged duplicate static+delay DLLs in `api_graph`, disambiguated duplicate section names in `diff`, and expanded capabilities with a 10th `privilege_creds` bucket and virtual-size expansion detection.
- Fixed Imports/Strings search inputs losing focus on keystroke in `ui_template.html` and added `Show all` expansion for large import/export tables.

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
