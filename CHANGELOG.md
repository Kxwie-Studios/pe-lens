# Changelog

## v2.6.0

### Added
- **Full `iced-x86` Disassembler & Recursive-Descent CFG (`src/disasm.rs`)**: Replaced the hand-rolled x86 decoder with `iced-x86` for full x86/x64 decoding (SSE/AVX2/AVX-512, VEX/EVEX, AES-NI, SHA-NI, `SYSCALL`, `RDTSC`, `CPUID`), kept the ARM64 decoder, and added `disassemble_recursive_cfg` with switch jump-table recovery (`JumpTableCandidate`).
- **ELF32/ELF64 & Mach-O 64 / Universal Fat Support (`src/elf.rs`, `src/macho.rs`, `src/lib.rs`)**: Added pure-safe-Rust (`#![forbid(unsafe_code)]`) parsers and CLI auto-detection for Linux ELF binaries (segments, sections, entropy, `DT_NEEDED`, symbols, `PIE`/`NX`/`RELRO`/`Canary`/`Fortify`) and macOS Mach-O / Universal Fat binaries (`LC_SEGMENT_64`, `LC_LOAD_DYLIB`, `LC_MAIN`, `LC_SYMTAB`, `LC_UUID`, `LC_CODE_SIGNATURE`, mitigations, x64/ARM64 disassembly).
- **Local MSF 7.00 PDB Symbol Loader (`src/pdb.rs`)**: Parses sibling `.pdb` files in pure safe Rust to recover `S_PUB32`, `S_GPROC32`, and `S_LPROC32` function symbols automatically during PE analysis.
- **Stdio MCP Server (`pe-lens mcp`, `src/mcp.rs`)**: Exposes `analyze_binary`, `disassemble_function`, `get_xrefs`, `search_bytes`, and `diff_binaries` over JSON-RPC 2.0 stdio.

## v2.5.0

### Added
- **Authentihash (SHA-256)**: computes the Microsoft Authenticode PE digest excluding CheckSum, Security DataDirectory, and certificate table bytes, displayed in CLI, JSON, and GUI telemetry.
- **Full Function Pagination, Xrefs & Server Diff Endpoints**: added `GET /api/functions` (untruncated `.pdata`/Export/TLS index with query/kind filters and pagination), `GET /api/xrefs` (x86/x64/ARM64 code cross-references mapped to enclosing functions), and `GET /api/diff` (mitigation deltas, Rich-header/Authentihash changes, EntryPoint disassembly diff, and section byte diff hunks).
- **Cached SymbolContext & Function-Bounded Disassembly**: caches per-binary IAT slots, complete function table, crypto constants, and data-section string literals in `SessionState` so `/api/disasm` resolves inline strings/functions and clamps disassembly to `.pdata` function boundaries.
- **Expanded x86/x64 & ARM64 Instruction Decoders**: added x86/x64 `rep`/`repne` string ops, `test al/eax/rax`, `xchg`, SSE/SSE2 loads/stores/compares (`movups`/`movaps`/`movdqa`/`movdqu`/`movd`/`movq`/`ucomis*`/`pand`/`por`), `bt/bts/btr/btc`, `bsf/bsr/tzcnt/lzcnt`, `cmpxchg`/`xadd`/`movnti`, `crc32`, and AES-NI (`aesenc`/`aesdec`/`aesimc`/`aeskeygenassist`), plus ARM64 `pacibsp`/`autibsp`/`bti`, `tbz`/`tbnz`, PC-relative `ldr` literal, pre/post-indexed `ldr`/`str`, and shifted-register ALU/logical ops.
- **Native Desktop Workbench UI**: rebuilt `src/ui_template.html` into a flat `100vh` 3-pane inspector with searchable Functions/Sections/Imports/Strings rail, clickable Disasm & CFG split pane, Capabilities flow graph, Entropy & Layout view, PE Internals, YARA builder, Server Diff view, and collapsible Hex/Search/Xrefs bottom dock.
- **Additional Signatures & Rich IDs**: detects `Kiwi Pack` (`.kiwip1`/`KIWIPK01`), `Clang / LLVM`, `Nim`, `Zig`, `AutoIt`, and `ConfuserEx`, and expands MSVC Rich Header IDs through VS2022/14.40.

### Fixed
- Eliminated `pe-lens.exe` self-false-positives (`PyInstaller`, `NSIS`) by XOR-encoding internal signature needles and requiring structural/overlay/resource context.
- Closed the `pre-authenticode+eof` overlay evasion bypass so appending trailing EOF bytes no longer suppresses the `pre-authenticode-overlay` (+14) finding, while preserving both pre-Authenticode gap and EOF offsets in `OverlayInfo`.
- Added `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and Content-Security-Policy headers to local GUI responses.

## v2.4.0

### Added
- On-demand function disassembly (`GET /api/disasm`) and `.pdata` / Export / TLS function list extraction.
- Loopback `Host` header allowlist rejecting DNS-rebinding requests (`403 Forbidden`).
- Corrected CFG `branch_taken`/`backedge` classification and ARM64 signed-load decoding (`ldrsw`).

## v2.3.0

### Added
- **EntryPoint Control-Flow Graph (`src/disasm.rs`, GUI CFG Graph toggle)**: builds basic blocks and typed edges (`branch_taken`, `jump`, `fallthrough`, `backedge`) over up to 64 EntryPoint instructions (512 bytes) and renders a clickable interactive SVG CFG in `Sections, Disasm & Hex`.
- **IAT Symbol Resolution & Pure-Rust ARM64 Disassembler**: resolves `call/jmp/mov [rip+...]` (x64), `[abs32]` (x86), and `adrp + ldr/add` (ARM64) EntryPoint references against standard and delay-load IAT slots (`DLL!Func`), plus full pure-Rust ARM64 EntryPoint decoding.
- **`.NET` CLR Metadata Parser (`src/clr.rs`)**: parses `IMAGE_COR20_HEADER`, `BSJB` metadata root, runtime version, `#~`/`#-` streams, `Assembly`/`AssemblyRef` names, and `TypeDef`/`MethodDef` counts; scores obfuscated `#-` uncompressed tables in triage.
- **Live Binary Pattern Search (`GET /api/search`)**: wildcard hex (`4d 5a ?? 00`), ASCII, and UTF-16LE search across the raw binary with click-to-jump hits in the Hex Browser.
- **Multi-File GUI & Batch CLI (`pe-lens ui a.exe b.exe`, `pe-lens batch <paths...> [--recursive] [--json]`)**: preload multiple binaries into tabs for instant diffing or scan directories in batch mode.
- **Per-Session CSRF Token & `RSDS` PDB GUID/Age**: protects mutating localhost `POST` routes with `X-PE-Lens-Token`, adds 15s socket timeouts and bounded header parsing, and extracts CodeView `RSDS` GUID + age.

### Fixed
- Fixed x86/x64 decoder edge cases (`0xA0..=0xA3` moffs, 32-bit `0x40..=0x4F` `inc/dec`, `0x0F 0x57` `xorps`/`xorpd`, `0x0F 0xEF` `pxor`, `0x69`/`0x6B` `imul`, `0xD0..=0xD3` shifts, `0x66 0x68` `push imm16`, `41 90` `xchg r8d, eax`, and disp-only `fs:[0x30]`/`gs:[0x60]` PEB/TEB detection).
- Anchored YARA `$ep` rules with `$ep at pe.entry_point`, wildcarded `E8`/`E9` rel32 offsets, fixed YARA control-character escaping, and prevented unreferenced `$ep` when `entry_point_rva == 0`.
- Fixed UTF-16BE string overlap against UTF-16LE and flushed trailing UTF-16BE runs at EOF; fixed odd-`e_lfanew` PE checksum folding; aligned Rich Header `0x0104` tool ID with `pefile` (`Utc1900_C`); raised export parsing cap to 16,384 with aliased export names; added Mandiant `ws2_32`/`wsock32`/`oleaut32` ordinal resolution to `imphash`; validated `VS_VERSION_INFO` string headers; scored `privilege_creds`, `evasion_hooks`, and `crypto_constants` in triage.
- Fixed UI template placeholder ordering (`__INITIAL_REPORTS_JSON__`), in-place Hex Browser paging (preserving scroll position), decimal/hex jump parsing, tab-close diff index clamping, API graph DLL sorting by `tagged_count`, and always-visible error toasts.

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
