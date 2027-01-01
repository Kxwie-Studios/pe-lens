use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::clr::{parse_clr, ClrInfo};
use crate::crypto::CryptoFinding;
use crate::disasm::{
    build_entry_cfg, disassemble_arm64_with_symbols, disassemble_entry_with_symbols, DisasmInsn,
    EntryCfg,
};
use crate::entropy::{blake3_hex, encode_hex, md5_hex, peak_window_entropy, shannon_entropy};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_DLLCHARACTERISTICS_NO_SEH: u16 = 0x0400;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

const IMAGE_FILE_DLL: u16 = 0x2000;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_RESOURCE: usize = 2;
const DIR_EXCEPTION: usize = 3;
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_DEBUG: usize = 6;
const DIR_TLS: usize = 9;
const DIR_LOAD_CONFIG: usize = 10;
const DIR_DELAY_IMPORT: usize = 13;
const DIR_COM_DESCRIPTOR: usize = 14;

const DATA_DIR_NAMES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Security",
    "BaseReloc",
    "Debug",
    "Architecture",
    "GlobalPtr",
    "TLS",
    "LoadConfig",
    "BoundImport",
    "IAT",
    "DelayImport",
    "CLRRuntime",
    "Reserved",
];

#[derive(Debug, Clone, Serialize)]
pub struct PeInfo {
    pub format: String,
    pub machine: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub is_repro: bool,
    pub subsystem: String,
    pub timestamp: u32,
    pub timestamp_utc: String,
    pub checksum_stored: u32,
    pub checksum_computed: u32,
    pub checksum_valid: bool,
    pub entry_point_rva: u32,
    pub entry_section: Option<String>,
    pub entry_bytes_hex: String,
    pub entry_disasm: Vec<DisasmInsn>,
    pub entry_cfg: Option<EntryCfg>,
    pub image_base: u64,
    pub image_base_hex: String,
    pub size_of_image: u32,
    pub headers_size: usize,
    pub functions: Vec<PeFunctionEntry>,
    pub total_functions: usize,
    pub mitigations: Mitigations,
    pub load_config: Option<LoadConfigInfo>,
    pub data_directories: Vec<DataDirectoryEntry>,
    pub rich_header: Option<RichHeader>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportDll>,
    pub delay_imports: Vec<ImportDll>,
    pub total_imports: usize,
    pub total_delay_imports: usize,
    pub imphash: Option<String>,
    pub exports: ExportInfo,
    pub relocations: RelocationSummary,
    pub tls_callbacks: Vec<u64>,
    pub pdb_path: Option<String>,
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
    pub clr: Option<ClrInfo>,
    pub authenticode_size: u32,
    pub authentihash: Option<String>,
    pub authenticode: Option<AuthenticodeInfo>,
    pub resources: Option<ResourceSummary>,
    pub overlay: Option<OverlayInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeFunctionEntry {
    pub rva: u32,
    pub end_rva: u32,
    pub size: u32,
    pub name: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DataDirectoryEntry {
    pub index: usize,
    pub name: String,
    pub rva: u32,
    pub size: u32,
    pub section: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Mitigations {
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub dep: bool,
    pub cfg: bool,
    pub cet_compat: bool,
    pub gs_cookie: bool,
    pub force_integrity: bool,
    pub no_seh: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadConfigInfo {
    pub size: u32,
    pub security_cookie: u64,
    pub se_handler_count: u64,
    pub guard_flags: u32,
    pub guard_cf_check_fn: u64,
    pub guard_cf_dispatch_fn: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticodeInfo {
    pub offset: u32,
    pub size: u32,
    pub revision: u16,
    pub cert_type: u16,
    pub signer_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceTypeCount {
    pub type_name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VersionInfo {
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    pub file_version: Option<String>,
    pub original_filename: Option<String>,
    pub product_name: Option<String>,
    pub product_version: Option<String>,
    pub legal_copyright: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceSummary {
    pub total_entries: usize,
    pub types: Vec<ResourceTypeCount>,
    pub version_info: Option<VersionInfo>,
    pub manifest_xml: Option<String>,
    pub uac_level: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichHeader {
    pub xor_key: u32,
    pub checksum_valid: bool,
    pub hash_blake3: String,
    pub entries: Vec<RichEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichEntry {
    pub prod_id: u16,
    pub tool_name: String,
    pub build_id: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub permissions: String,
    pub is_executable: bool,
    pub is_writable: bool,
    pub is_rwx: bool,
    pub entropy: f64,
    pub peak_entropy: f64,
    pub blake3: String,
    pub preview_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportDll {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportEntry {
    pub ordinal: u32,
    pub rva: u32,
    pub name: Option<String>,
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExportInfo {
    pub module_name: Option<String>,
    pub total_exports: usize,
    pub forwarded_count: usize,
    pub names: Vec<String>,
    pub entries: Vec<ExportEntry>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RelocationSummary {
    pub blocks: usize,
    pub entries: usize,
    pub dir64: usize,
    pub highlow: usize,
    pub absolute: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverlayInfo {
    pub offset: usize,
    pub size: usize,
    pub entropy: f64,
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eof_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eof_size: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XrefEntry {
    pub from_rva: u32,
    pub from_va: u64,
    pub kind: String,
    pub section: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SymbolContext {
    pub iat_map: BTreeMap<u64, String>,
    pub sym_map: BTreeMap<u64, String>,
    pub all_functions: Vec<PeFunctionEntry>,
}

#[derive(Debug, Clone, Copy)]
struct DataDirectory {
    rva: u32,
    size: u32,
}

#[derive(Debug, Clone)]
pub enum PeError {
    TooSmall,
    InvalidDosMagic,
    InvalidPeSignature,
    UnsupportedOptionalHeader(u16),
    TruncatedHeader,
}

impl std::fmt::Display for PeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "input is too small to be a PE file"),
            Self::InvalidDosMagic => write!(f, "missing MZ DOS header signature"),
            Self::InvalidPeSignature => write!(f, "missing PE\\0\\0 signature"),
            Self::UnsupportedOptionalHeader(m) => {
                write!(f, "unsupported optional header magic 0x{m:04x}")
            }
            Self::TruncatedHeader => write!(f, "truncated PE headers or section table"),
        }
    }
}

impl std::error::Error for PeError {}

pub fn parse_pe(data: &[u8]) -> Result<PeInfo, PeError> {
    if data.len() < 64 {
        return Err(PeError::TooSmall);
    }
    if &data[0..2] != b"MZ" {
        return Err(PeError::InvalidDosMagic);
    }

    let pe_offset = read_u32(data, 0x3c).ok_or(PeError::TruncatedHeader)? as usize;
    if pe_offset.checked_add(24).map_or(true, |e| e > data.len()) {
        return Err(PeError::TruncatedHeader);
    }
    if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err(PeError::InvalidPeSignature);
    }

    let coff_off = pe_offset + 4;
    let machine_raw = read_u16(data, coff_off).ok_or(PeError::TruncatedHeader)?;
    let num_sections = read_u16(data, coff_off + 2).ok_or(PeError::TruncatedHeader)? as usize;
    let timestamp = read_u32(data, coff_off + 4).ok_or(PeError::TruncatedHeader)?;
    let ptr_sym_table = read_u32(data, coff_off + 8).ok_or(PeError::TruncatedHeader)? as usize;
    let num_symbols = read_u32(data, coff_off + 12).ok_or(PeError::TruncatedHeader)? as usize;
    let opt_size = read_u16(data, coff_off + 16).ok_or(PeError::TruncatedHeader)? as usize;
    let characteristics = read_u16(data, coff_off + 18).ok_or(PeError::TruncatedHeader)?;

    let opt_off = coff_off + 20;
    if opt_off
        .checked_add(opt_size)
        .map_or(true, |e| e > data.len())
        || opt_size < 96
    {
        return Err(PeError::TruncatedHeader);
    }

    let magic = read_u16(data, opt_off).ok_or(PeError::TruncatedHeader)?;
    let is_pe64 = match magic {
        0x010b => false,
        0x020b => true,
        other => return Err(PeError::UnsupportedOptionalHeader(other)),
    };

    let entry_point_rva = read_u32(data, opt_off + 16).ok_or(PeError::TruncatedHeader)?;
    let checksum_stored = read_u32(data, opt_off + 64).unwrap_or(0);
    let checksum_computed = compute_pe_checksum(data, opt_off + 64);
    let checksum_valid = checksum_stored != 0 && checksum_stored == checksum_computed;

    let (
        image_base,
        size_of_image,
        size_of_headers,
        subsystem_raw,
        dll_chars,
        num_rva_and_sizes,
        dd_off,
    ) = if is_pe64 {
        if opt_size < 112 {
            return Err(PeError::TruncatedHeader);
        }
        (
            read_u64(data, opt_off + 24).ok_or(PeError::TruncatedHeader)?,
            read_u32(data, opt_off + 56).ok_or(PeError::TruncatedHeader)?,
            read_u32(data, opt_off + 60).ok_or(PeError::TruncatedHeader)? as usize,
            read_u16(data, opt_off + 68).ok_or(PeError::TruncatedHeader)?,
            read_u16(data, opt_off + 70).ok_or(PeError::TruncatedHeader)?,
            read_u32(data, opt_off + 108).ok_or(PeError::TruncatedHeader)? as usize,
            opt_off + 112,
        )
    } else {
        (
            u64::from(read_u32(data, opt_off + 28).ok_or(PeError::TruncatedHeader)?),
            read_u32(data, opt_off + 56).ok_or(PeError::TruncatedHeader)?,
            read_u32(data, opt_off + 60).ok_or(PeError::TruncatedHeader)? as usize,
            read_u16(data, opt_off + 68).ok_or(PeError::TruncatedHeader)?,
            read_u16(data, opt_off + 70).ok_or(PeError::TruncatedHeader)?,
            read_u32(data, opt_off + 92).ok_or(PeError::TruncatedHeader)? as usize,
            opt_off + 96,
        )
    };

    let mut dirs = Vec::new();
    let max_dirs = num_rva_and_sizes.min(16);
    for i in 0..max_dirs {
        let off = dd_off + i * 8;
        if off + 8 > opt_off + opt_size {
            break;
        }
        let rva = read_u32(data, off).unwrap_or(0);
        let size = read_u32(data, off + 4).unwrap_or(0);
        dirs.push(DataDirectory { rva, size });
    }

    let sec_table_off = opt_off + opt_size;
    let sec_table_end = sec_table_off
        .checked_add(num_sections.saturating_mul(40))
        .ok_or(PeError::TruncatedHeader)?;
    if sec_table_end > data.len() {
        return Err(PeError::TruncatedHeader);
    }

    let coff_strtab_off = if ptr_sym_table > 0 && num_symbols > 0 {
        ptr_sym_table
            .checked_add(num_symbols.saturating_mul(18))
            .filter(|&o| o + 4 <= data.len())
    } else {
        None
    };

    let headers_size = if size_of_headers > 0 {
        size_of_headers.min(data.len())
    } else {
        sec_table_end
    };

    let mut sections = Vec::with_capacity(num_sections);
    let mut max_raw_end = sec_table_end;
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        let name = parse_section_name(&data[off..off + 8], data, coff_strtab_off);
        let virtual_size = read_u32(data, off + 8).unwrap_or(0);
        let virtual_address = read_u32(data, off + 12).unwrap_or(0);
        let raw_size = read_u32(data, off + 16).unwrap_or(0);
        let raw_offset = read_u32(data, off + 20).unwrap_or(0);
        let sec_chars = read_u32(data, off + 36).unwrap_or(0);

        let is_read = (sec_chars & IMAGE_SCN_MEM_READ) != 0;
        let is_writable = (sec_chars & IMAGE_SCN_MEM_WRITE) != 0;
        let is_executable = (sec_chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        let is_rwx = is_writable && is_executable;
        let permissions = format!(
            "{}{}{}",
            if is_read { 'R' } else { '-' },
            if is_writable { 'W' } else { '-' },
            if is_executable { 'X' } else { '-' }
        );

        let slice = section_bytes(data, raw_offset, raw_size);
        let end = (raw_offset as usize).saturating_add(slice.len());
        if end > max_raw_end {
            max_raw_end = end;
        }

        let preview_len = slice.len().min(256);
        sections.push(SectionInfo {
            name,
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
            permissions,
            is_executable,
            is_writable,
            is_rwx,
            entropy: shannon_entropy(slice),
            peak_entropy: peak_window_entropy(slice, 1024, 256),
            blake3: blake3_hex(slice),
            preview_hex: encode_hex(&slice[..preview_len]),
        });
    }

    let entry_section = if entry_point_rva == 0 {
        None
    } else {
        sections
            .iter()
            .find(|s| {
                let span = s.virtual_size.max(s.raw_size);
                entry_point_rva >= s.virtual_address
                    && entry_point_rva < s.virtual_address.saturating_add(span)
            })
            .map(|s| s.name.clone())
    };

    let entry_off = if entry_point_rva == 0 {
        None
    } else {
        rva_to_offset(entry_point_rva, &sections, headers_size).filter(|&o| o < data.len())
    };
    let entry_bytes_hex = entry_off
        .map(|off| encode_hex(&data[off..data.len().min(off + 128)]))
        .unwrap_or_default();

    let rich_header = parse_rich_header(data, pe_offset);
    let mut iat_map: BTreeMap<u64, String> = BTreeMap::new();
    let imports = parse_imports(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_IMPORT).copied(),
        is_pe64,
        image_base,
        &mut iat_map,
    );
    let delay_imports = parse_delay_imports(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_DELAY_IMPORT).copied(),
        is_pe64,
        image_base,
        &mut iat_map,
    );

    let total_imports = imports.iter().map(|d| d.functions.len()).sum();
    let total_delay_imports = delay_imports.iter().map(|d| d.functions.len()).sum();
    let imphash = compute_imphash(&imports);
    let exports = parse_exports(data, &sections, headers_size, dirs.get(DIR_EXPORT).copied());
    let relocations = parse_relocations(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_BASERELOC).copied(),
    );
    let tls_callbacks = parse_tls_callbacks(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_TLS).copied(),
        is_pe64,
        image_base,
    );
    let (functions, total_functions) = parse_functions_capped(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_EXCEPTION).copied(),
        machine_raw,
        entry_point_rva,
        image_base,
        &exports,
        &tls_callbacks,
        Some(500),
    );
    let mut entry_sym_map = BTreeMap::new();
    for f in &functions {
        if let Some(ref name) = f.name {
            entry_sym_map.insert(
                image_base.wrapping_add(u64::from(f.rva)),
                format!("fn:{name}"),
            );
        }
    }
    populate_data_string_symbols(data, &sections, image_base, &mut entry_sym_map, 2048);

    let entry_func_end = functions
        .iter()
        .find(|f| f.end_rva > f.rva && entry_point_rva >= f.rva && entry_point_rva < f.end_rva)
        .map(|f| (f.end_rva - entry_point_rva) as usize);
    let entry_slice = entry_off.map(|off| {
        let limit = entry_func_end.map_or(512, |len| len.min(512));
        section_clamped_slice(data, &sections, off, limit)
    });
    let entry_disasm = match machine_raw {
        0x8664 | 0x014c => entry_slice
            .map(|slice| {
                disassemble_entry_with_symbols(
                    slice,
                    entry_point_rva,
                    image_base,
                    machine_raw == 0x8664,
                    64,
                    &iat_map,
                    &entry_sym_map,
                )
            })
            .unwrap_or_default(),
        0xaa64 => entry_slice
            .map(|slice| {
                disassemble_arm64_with_symbols(
                    slice,
                    entry_point_rva,
                    image_base,
                    64,
                    &iat_map,
                    &entry_sym_map,
                )
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let entry_cfg = build_entry_cfg(&entry_disasm);
    let debug_info = parse_debug_dir(data, &sections, headers_size, dirs.get(DIR_DEBUG).copied());
    let load_config = parse_load_config(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_LOAD_CONFIG).copied(),
        is_pe64,
    );
    let resources = parse_resources(
        data,
        &sections,
        headers_size,
        dirs.get(DIR_RESOURCE).copied(),
    );
    let authenticode = parse_authenticode(data, dirs.get(DIR_SECURITY).copied());
    let authenticode_size = dirs.get(DIR_SECURITY).map_or(0, |d| d.size);
    let sec_dd_off = if max_dirs > DIR_SECURITY {
        Some(dd_off + DIR_SECURITY * 8)
    } else {
        None
    };
    let authentihash = compute_authentihash(
        data,
        opt_off + 64,
        sec_dd_off,
        headers_size,
        &sections,
        dirs.get(DIR_SECURITY).copied(),
    );
    let clr = dirs.get(DIR_COM_DESCRIPTOR).and_then(|d| {
        parse_clr(data, d.rva, d.size, |rva| {
            rva_to_offset(rva, &sections, headers_size)
        })
    });
    let is_dotnet = clr.is_some()
        || dirs
            .get(DIR_COM_DESCRIPTOR)
            .is_some_and(|d| d.rva != 0 && d.size != 0);

    let data_directories: Vec<DataDirectoryEntry> = dirs
        .iter()
        .enumerate()
        .filter(|(_, d)| d.rva != 0 || d.size != 0)
        .map(|(idx, d)| {
            let section = if idx == DIR_SECURITY {
                Some("file-offset".to_string())
            } else {
                section_name_for_rva(d.rva, &sections)
            };
            DataDirectoryEntry {
                index: idx,
                name: DATA_DIR_NAMES
                    .get(idx)
                    .copied()
                    .unwrap_or("Unknown")
                    .to_string(),
                rva: d.rva,
                size: d.size,
                section,
            }
        })
        .collect();

    let cert_dir = dirs
        .get(DIR_SECURITY)
        .copied()
        .filter(|d| d.rva > 0 && d.size > 0);
    let cert_end = cert_dir.map_or(max_raw_end, |d| {
        (d.rva as usize).saturating_add(d.size as usize)
    });
    let pe_image_end = max_raw_end.max(cert_end).min(data.len());

    let pre_auth_gap = cert_dir.and_then(|cd| {
        let cert_off = (cd.rva as usize).min(data.len());
        if cert_off > max_raw_end {
            let gap = &data[max_raw_end..cert_off];
            if gap.iter().any(|&b| b != 0) {
                return Some((max_raw_end, gap));
            }
        }
        None
    });

    let overlay = if let Some((gap_off, gap)) = pre_auth_gap {
        let (loc, eof_offset, eof_size) = if data.len() > pe_image_end {
            (
                "pre-authenticode+eof",
                Some(pe_image_end),
                Some(data.len() - pe_image_end),
            )
        } else {
            ("pre-authenticode", None, None)
        };
        Some(OverlayInfo {
            offset: gap_off,
            size: gap.len(),
            entropy: shannon_entropy(gap),
            location: loc.into(),
            eof_offset,
            eof_size,
        })
    } else if data.len() > pe_image_end {
        let ov = &data[pe_image_end..];
        Some(OverlayInfo {
            offset: pe_image_end,
            size: ov.len(),
            entropy: shannon_entropy(ov),
            location: "eof".into(),
            eof_offset: None,
            eof_size: None,
        })
    } else {
        None
    };

    let gs_cookie = load_config
        .as_ref()
        .is_some_and(|lc| lc.security_cookie != 0);

    Ok(PeInfo {
        format: if is_pe64 { "PE32+" } else { "PE32" }.to_string(),
        machine: machine_name(machine_raw).to_string(),
        is_dll: (characteristics & IMAGE_FILE_DLL) != 0,
        is_dotnet,
        is_repro: debug_info.is_repro,
        subsystem: subsystem_name(subsystem_raw).to_string(),
        timestamp,
        timestamp_utc: format_timestamp_utc(timestamp),
        checksum_stored,
        checksum_computed,
        checksum_valid,
        entry_point_rva,
        entry_section,
        entry_bytes_hex,
        entry_disasm,
        entry_cfg,
        image_base,
        image_base_hex: format!("0x{image_base:x}"),
        size_of_image,
        headers_size,
        functions,
        total_functions,
        mitigations: Mitigations {
            aslr: (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
            high_entropy_va: (dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0,
            dep: (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
            cfg: (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
            cet_compat: debug_info.cet_compat,
            gs_cookie,
            force_integrity: (dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY) != 0,
            no_seh: (dll_chars & IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0,
        },
        load_config,
        data_directories,
        rich_header,
        sections,
        imports,
        delay_imports,
        total_imports,
        total_delay_imports,
        imphash,
        exports,
        relocations,
        tls_callbacks,
        pdb_path: debug_info.pdb_path,
        pdb_guid: debug_info.pdb_guid,
        pdb_age: debug_info.pdb_age,
        clr,
        authenticode_size,
        authentihash,
        authenticode,
        resources,
        overlay,
    })
}

pub fn section_for_offset(pe: &PeInfo, offset: usize) -> String {
    if offset < pe.headers_size {
        return "headers".to_string();
    }
    for s in &pe.sections {
        let start = s.raw_offset as usize;
        let end = start.saturating_add(s.raw_size as usize);
        if s.raw_size > 0 && offset >= start && offset < end {
            return s.name.clone();
        }
    }
    if let Some(auth) = &pe.authenticode {
        let start = auth.offset as usize;
        let end = start.saturating_add(auth.size as usize);
        if offset >= start && offset < end {
            return "authenticode".to_string();
        }
    }
    if let Some(ov) = &pe.overlay {
        let end = ov.offset.saturating_add(ov.size);
        if offset >= ov.offset && offset < end {
            return "overlay".to_string();
        }
    }
    "unmapped".to_string()
}

pub fn rva_to_offset_pe(pe: &PeInfo, rva: u32) -> Option<usize> {
    rva_to_offset(rva, &pe.sections, pe.headers_size)
}

pub fn offset_to_rva(pe: &PeInfo, offset: usize) -> Option<u32> {
    if offset < pe.headers_size {
        return u32::try_from(offset).ok();
    }
    for s in &pe.sections {
        let start = s.raw_offset as usize;
        let end = start.saturating_add(s.raw_size as usize);
        if s.raw_size > 0 && offset >= start && offset < end {
            let delta = u32::try_from(offset - start).ok()?;
            return s.virtual_address.checked_add(delta);
        }
    }
    None
}

fn compute_pe_checksum(data: &[u8], checksum_off: usize) -> u32 {
    let mut sum: u64 = 0;
    let byte_at = |idx: usize| -> u8 {
        if idx >= checksum_off && idx < checksum_off.saturating_add(4) {
            0
        } else {
            data[idx]
        }
    };
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u64::from(u16::from_le_bytes([byte_at(i), byte_at(i + 1)]));
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    if i < data.len() {
        sum += u64::from(byte_at(i));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(data.len() as u32)
}

fn format_timestamp_utc(ts: u32) -> String {
    let secs = i64::from(ts);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn parse_rich_header(data: &[u8], pe_offset: usize) -> Option<RichHeader> {
    if pe_offset <= 0x40 || pe_offset > data.len() {
        return None;
    }
    let stub = &data[0x40..pe_offset];
    let rich_rel = stub.windows(4).position(|w| w == b"Rich")?;
    let rich_abs = 0x40 + rich_rel;
    let xor_key = read_u32(data, rich_abs + 4)?;
    let dans_enc = 0x536e_6144u32 ^ xor_key;

    let mut dans_abs = None;
    let mut off = 0x40;
    while off + 4 <= rich_abs {
        if read_u32(data, off) == Some(dans_enc) {
            dans_abs = Some(off);
            break;
        }
        off += 4;
    }
    let start = dans_abs?;
    if rich_abs < start + 16 {
        return None;
    }

    let mut decrypted = Vec::with_capacity(rich_abs - start);
    let mut cursor = start;
    while cursor + 4 <= rich_abs {
        let word = read_u32(data, cursor)? ^ xor_key;
        decrypted.extend_from_slice(&word.to_le_bytes());
        cursor += 4;
    }

    let mut csum = start as u32;
    for (idx, &b) in data[..start].iter().enumerate() {
        if (0x3c..0x40).contains(&idx) {
            continue;
        }
        csum = csum.wrapping_add(u32::from(b).rotate_left((idx as u32) & 31));
    }

    let mut entries = Vec::new();
    for pair in decrypted[16..].chunks_exact(8) {
        let comp_id = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let count = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
        csum = csum.wrapping_add(comp_id.rotate_left(count & 31));
        let prod_id = (comp_id >> 16) as u16;
        let build_id = (comp_id & 0xffff) as u16;
        if prod_id != 0 || build_id != 0 || count != 0 {
            entries.push(RichEntry {
                prod_id,
                tool_name: rich_product_name(prod_id).to_string(),
                build_id,
                count,
            });
        }
    }

    Some(RichHeader {
        xor_key,
        checksum_valid: csum == xor_key,
        hash_blake3: blake3_hex(&decrypted),
        entries,
    })
}

fn compute_authentihash(
    data: &[u8],
    checksum_off: usize,
    sec_dd_off: Option<usize>,
    headers_size: usize,
    sections: &[SectionInfo],
    cert_dir: Option<DataDirectory>,
) -> Option<String> {
    if checksum_off + 4 > data.len() {
        return None;
    }
    let hdr_end = headers_size.min(data.len());
    if hdr_end < checksum_off + 4 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(&data[..checksum_off]);
    if let Some(sdd) = sec_dd_off {
        if sdd >= checksum_off + 4 && sdd + 8 <= hdr_end {
            hasher.update(&data[checksum_off + 4..sdd]);
            hasher.update(&data[sdd + 8..hdr_end]);
        } else {
            hasher.update(&data[checksum_off + 4..hdr_end]);
        }
    } else {
        hasher.update(&data[checksum_off + 4..hdr_end]);
    }

    let mut ordered: Vec<&SectionInfo> = sections.iter().filter(|s| s.raw_size > 0).collect();
    ordered.sort_by_key(|s| s.raw_offset);
    let mut sum_hashed = hdr_end;
    for sec in ordered {
        let start = (sec.raw_offset as usize).min(data.len());
        let end = start.saturating_add(sec.raw_size as usize).min(data.len());
        if end > start {
            hasher.update(&data[start..end]);
            sum_hashed = sum_hashed.saturating_add(end - start);
        }
    }

    let cert_range = cert_dir.filter(|d| d.rva > 0 && d.size > 0).map(|d| {
        let s = (d.rva as usize).min(data.len());
        let e = s.saturating_add(d.size as usize).min(data.len());
        (s, e)
    });

    if let Some((cs, ce)) = cert_range {
        if sum_hashed < cs {
            hasher.update(&data[sum_hashed..cs]);
        }
        if ce < data.len() {
            let tail_start = sum_hashed.max(ce);
            if tail_start < data.len() {
                hasher.update(&data[tail_start..]);
            }
        }
    } else if sum_hashed < data.len() {
        hasher.update(&data[sum_hashed..]);
    }

    let digest = hasher.finalize();
    Some(encode_hex(&digest))
}

fn rich_product_name(prod_id: u16) -> &'static str {
    match prod_id {
        0x0001 => "Import0",
        0x0002 => "Linker510",
        0x0003 => "Cvtomf510",
        0x0004 => "Linker600",
        0x0005 => "Cvtomf600",
        0x0006 => "Cvtres500",
        0x000a => "Masm613",
        0x000b => "Utc1200_C",
        0x000c => "Utc1200_CPP",
        0x005d => "Import0_VS2003",
        0x005e => "Linker710",
        0x0060 => "Utc1310_C",
        0x0061 => "Utc1310_CPP",
        0x0078 => "Linker800",
        0x0083 => "Utc1400_C",
        0x0084 => "Utc1400_CPP",
        0x0091 => "Linker900",
        0x0093 => "Import0_VS2008",
        0x0094 => "Utc1500_C",
        0x0095 => "Utc1500_CPP",
        0x009d => "Linker1000",
        0x00aa => "Utc1600_C",
        0x00ab => "Utc1600_CPP",
        0x00c7 => "Linker1100",
        0x00c9 => "Masm1100",
        0x00ca => "Utc1700_C",
        0x00cb => "Utc1700_CPP",
        0x00dc => "Linker1200",
        0x00dd => "Masm1200",
        0x00df => "Utc1800_C",
        0x00e0 => "Utc1800_CPP",
        0x00e1 => "Utc1800_C_LTCG",
        0x00e2 => "Utc1800_CPP_LTCG",
        0x00f0 => "Implib1400",
        0x00f1 => "Export1400",
        0x00f2 => "Linker1400",
        0x00f3 => "Cvtres1400",
        0x00f4 => "Masm1400",
        0x00fd => "Implib1400",
        0x00fe => "Cvtres1400",
        0x00ff => "Masm1400",
        0x0100 => "Cvtpgd1400",
        0x0101 => "AliasObj1400",
        0x0102 => "Linker1400",
        0x0103 => "Export1400",
        0x0104 => "Utc1900_C",
        0x0105 => "Utc1900_CPP",
        0x0106 => "Utc1900_C_LTCG",
        0x0107 => "Utc1900_CPP_LTCG",
        0x0108 => "Utc1900_POGO_I_C",
        0x0109 => "Utc1900_POGO_I_CPP",
        0x010a => "Utc1920_C",
        0x010b => "Utc1920_CPP",
        0x010c => "Utc1920_C_LTCG",
        0x010d => "Utc1920_CPP_LTCG",
        0x010e => "Utc1930_C",
        0x010f => "Utc1930_CPP",
        0x0110 => "Utc1930_C_LTCG",
        0x0111 => "Utc1930_CPP_LTCG",
        0x0112 => "Utc1930_POGO_I_C",
        0x0113 => "Utc1930_POGO_I_CPP",
        0x0114 => "Utc1930_POGO_O_C",
        0x0115 => "Utc1930_POGO_O_CPP",
        0x0116 => "Masm1420",
        0x0117 => "Linker1420",
        0x0118 => "Implib1420",
        0x0119 => "Export1420",
        0x011a => "Cvtres1420",
        0x011b => "AliasObj1420",
        0x011c => "Cvtpgd1420",
        0x011d => "Utc1930_C_VS2022",
        0x011e => "Utc1930_CPP_VS2022",
        0x011f => "Utc1930_C_LTCG_VS2022",
        0x0120 => "Utc1930_CPP_LTCG_VS2022",
        0x0121 => "Utc1930_POGO_I_C_VS2022",
        0x0122 => "Utc1930_POGO_I_CPP_VS2022",
        0x0123 => "Utc1930_POGO_O_C_VS2022",
        0x0124 => "Utc1930_POGO_O_CPP_VS2022",
        0x0125 => "Masm1430",
        0x0126 => "Linker1430",
        0x0127 => "Implib1430",
        0x0128 => "Export1430",
        0x0129 => "Cvtres1430",
        0x012a => "AliasObj1430",
        0x012b => "Cvtpgd1430",
        0x012c => "Utc1940_C",
        0x012d => "Utc1940_CPP",
        0x012e => "Utc1940_C_LTCG",
        0x012f => "Utc1940_CPP_LTCG",
        0x0130 => "Masm1440",
        0x0131 => "Linker1440",
        0x0132 => "Implib1440",
        0x0133 => "Export1440",
        0x0134 => "Cvtres1440",
        0x0135 => "AliasObj1440",
        _ => "MSVC_Tool",
    }
}

fn parse_imports(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
    is_pe64: bool,
    image_base: u64,
    iat_map: &mut BTreeMap<u64, String>,
) -> Vec<ImportDll> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    if dir.rva == 0 {
        return Vec::new();
    }
    let Some(mut desc_off) = rva_to_offset(dir.rva, sections, headers_size) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let max_dlls = 512;
    let entry_size = if is_pe64 { 8u64 } else { 4u64 };
    while out.len() < max_dlls && desc_off + 20 <= data.len() {
        let ilt_rva = read_u32(data, desc_off).unwrap_or(0);
        let name_rva = read_u32(data, desc_off + 12).unwrap_or(0);
        let iat_rva = read_u32(data, desc_off + 16).unwrap_or(0);
        if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }
        desc_off += 20;

        let Some(name_off) = rva_to_offset(name_rva, sections, headers_size) else {
            continue;
        };
        let dll = read_cstr(data, name_off, 256);
        if dll.is_empty() {
            continue;
        }

        let thunk_rva = if ilt_rva != 0 && rva_to_offset(ilt_rva, sections, headers_size).is_some()
        {
            ilt_rva
        } else {
            iat_rva
        };
        let indexed = parse_thunk_list(data, sections, headers_size, thunk_rva, is_pe64, 0);
        if iat_rva != 0 {
            for (slot_idx, func) in &indexed {
                let slot_va = image_base
                    .wrapping_add(u64::from(iat_rva))
                    .wrapping_add((*slot_idx as u64).wrapping_mul(entry_size));
                iat_map.insert(slot_va, format!("{dll}!{func}"));
            }
        }
        let functions: Vec<String> = indexed.into_iter().map(|(_, f)| f).collect();
        out.push(ImportDll { dll, functions });
    }

    out
}

fn parse_delay_imports(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
    is_pe64: bool,
    image_base: u64,
    iat_map: &mut BTreeMap<u64, String>,
) -> Vec<ImportDll> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    if dir.rva == 0 {
        return Vec::new();
    }
    let Some(mut off) = rva_to_offset(dir.rva, sections, headers_size) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let entry_size = if is_pe64 { 8u64 } else { 4u64 };
    while out.len() < 256 && off + 32 <= data.len() {
        let attrs = read_u32(data, off).unwrap_or(0);
        let name_raw = read_u32(data, off + 4).unwrap_or(0);
        let iat_raw = read_u32(data, off + 12).unwrap_or(0);
        let int_raw = read_u32(data, off + 16).unwrap_or(0);
        if attrs == 0 && name_raw == 0 && int_raw == 0 {
            break;
        }
        off += 32;

        let rva_based = (attrs & 1) != 0;
        let base_adjust = if rva_based { 0 } else { image_base };
        let Some(name_rva) = to_rva(u64::from(name_raw), base_adjust) else {
            continue;
        };
        let Some(int_rva) = to_rva(u64::from(int_raw), base_adjust) else {
            continue;
        };

        let Some(name_off) = rva_to_offset(name_rva, sections, headers_size) else {
            continue;
        };
        let dll = read_cstr(data, name_off, 256);
        if dll.is_empty() {
            continue;
        }
        let indexed = parse_thunk_list(data, sections, headers_size, int_rva, is_pe64, base_adjust);
        if let Some(iat_rva) = to_rva(u64::from(iat_raw), base_adjust).filter(|&r| r != 0) {
            for (slot_idx, func) in &indexed {
                let slot_va = image_base
                    .wrapping_add(u64::from(iat_rva))
                    .wrapping_add((*slot_idx as u64).wrapping_mul(entry_size));
                iat_map
                    .entry(slot_va)
                    .or_insert_with(|| format!("{dll}!{func}"));
            }
        }
        let functions: Vec<String> = indexed.into_iter().map(|(_, f)| f).collect();
        out.push(ImportDll { dll, functions });
    }
    out
}

fn to_rva(raw: u64, image_base: u64) -> Option<u32> {
    let delta = if image_base > 0 {
        raw.checked_sub(image_base)?
    } else {
        raw
    };
    u32::try_from(delta).ok()
}

fn parse_thunk_list(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    thunk_rva: u32,
    is_pe64: bool,
    base_adjust: u64,
) -> Vec<(usize, String)> {
    let Some(mut thunk_off) = rva_to_offset(thunk_rva, sections, headers_size) else {
        return Vec::new();
    };
    let mut functions = Vec::new();
    let entry_size = if is_pe64 { 8 } else { 4 };
    let max_funcs = 4096;
    let mut slot_idx = 0usize;
    while slot_idx < max_funcs && thunk_off + entry_size <= data.len() {
        let raw = if is_pe64 {
            read_u64(data, thunk_off).unwrap_or(0)
        } else {
            u64::from(read_u32(data, thunk_off).unwrap_or(0))
        };
        thunk_off += entry_size;
        if raw == 0 {
            break;
        }
        let cur_slot = slot_idx;
        slot_idx += 1;
        let ordinal_flag = if is_pe64 { 1u64 << 63 } else { 1u64 << 31 };
        if (raw & ordinal_flag) != 0 {
            let ord = raw & 0xffff;
            functions.push((cur_slot, format!("ord{ord}")));
        } else if let Some(hint_rva) = to_rva(raw, base_adjust) {
            if let Some(hint_off) = rva_to_offset(hint_rva, sections, headers_size) {
                let func = read_cstr(data, hint_off + 2, 256);
                if !func.is_empty() {
                    functions.push((cur_slot, func));
                }
            }
        }
    }
    functions
}

fn parse_relocations(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
) -> RelocationSummary {
    let Some(dir) = dir else {
        return RelocationSummary::default();
    };
    if dir.rva == 0 || dir.size < 8 {
        return RelocationSummary::default();
    }
    let Some(start) = rva_to_offset(dir.rva, sections, headers_size) else {
        return RelocationSummary::default();
    };
    let end = start.saturating_add(dir.size as usize).min(data.len());
    let mut cursor = start;
    let mut summary = RelocationSummary::default();

    while cursor + 8 <= end {
        let block_size = read_u32(data, cursor + 4).unwrap_or(0) as usize;
        if block_size < 8 || cursor + block_size > end {
            break;
        }
        summary.blocks += 1;
        let count = (block_size - 8) / 2;
        for i in 0..count {
            let entry = read_u16(data, cursor + 8 + i * 2).unwrap_or(0);
            let kind = entry >> 12;
            summary.entries += 1;
            match kind {
                0 => summary.absolute += 1,
                3 => summary.highlow += 1,
                10 => summary.dir64 += 1,
                _ => {}
            }
        }
        cursor += block_size;
    }

    summary
}

fn resolve_mandiant_ordinal(stem: &str, ord: u16) -> Option<&'static str> {
    match stem {
        "ws2_32" | "wsock32" => match ord {
            1 => Some("accept"),
            2 => Some("bind"),
            3 => Some("closesocket"),
            4 => Some("connect"),
            5 => Some("getpeername"),
            6 => Some("getsockname"),
            7 => Some("getsockopt"),
            8 => Some("htonl"),
            9 => Some("htons"),
            10 => Some("inet_addr"),
            11 => Some("inet_ntoa"),
            12 => Some("ioctlsocket"),
            13 => Some("listen"),
            14 => Some("ntohl"),
            15 => Some("ntohs"),
            16 => Some("recv"),
            17 => Some("recvfrom"),
            18 => Some("select"),
            19 => Some("send"),
            20 => Some("sendto"),
            21 => Some("setsockopt"),
            22 => Some("shutdown"),
            23 => Some("socket"),
            51 => Some("gethostbyaddr"),
            52 => Some("gethostbyname"),
            53 => Some("getprotobyname"),
            54 => Some("getprotobynumber"),
            55 => Some("getservbyname"),
            56 => Some("getservbyport"),
            57 => Some("gethostname"),
            101 => Some("wsaasyncselect"),
            102 => Some("wsaasyncgethostbyaddr"),
            103 => Some("wsaasyncgethostbyname"),
            104 => Some("wsaasyncgetprotobynumber"),
            105 => Some("wsaasyncgetprotobyname"),
            106 => Some("wsaasyncgetservbyport"),
            107 => Some("wsaasyncgetservbyname"),
            108 => Some("wsacancelasyncrequest"),
            109 => Some("wsasetblockinghook"),
            110 => Some("wsaunhookblockinghook"),
            111 => Some("wsagetlasterror"),
            112 => Some("wsasetlasterror"),
            113 => Some("wsacancelblockingcall"),
            114 => Some("wsaisblocking"),
            115 => Some("wsastartup"),
            116 => Some("wsacleanup"),
            151 => Some("__wsafdisset"),
            _ => None,
        },
        "oleaut32" => match ord {
            2 => Some("sysallocstring"),
            3 => Some("sysreallocstring"),
            4 => Some("sysallocstringlen"),
            5 => Some("sysreallocstringlen"),
            6 => Some("sysfreestring"),
            7 => Some("sysstringlen"),
            8 => Some("variantinit"),
            9 => Some("variantclear"),
            10 => Some("variantcopy"),
            11 => Some("variantcopyind"),
            12 => Some("variantchangetype"),
            13 => Some("varianttimetodosdatetime"),
            14 => Some("dosdatetimetovarianttime"),
            15 => Some("safearraycreate"),
            16 => Some("safearraydestroy"),
            17 => Some("safearraygetdim"),
            18 => Some("safearraygetelemsize"),
            19 => Some("safearraygetubound"),
            20 => Some("safearraygetlbound"),
            21 => Some("safearraylock"),
            22 => Some("safearrayunlock"),
            23 => Some("safearrayaccessdata"),
            24 => Some("safearrayunaccessdata"),
            25 => Some("safearraygetelement"),
            26 => Some("safearrayputelement"),
            27 => Some("safearraycopy"),
            35 => Some("getactiveobject"),
            36 => Some("safearrayallocdescriptor"),
            37 => Some("safearrayallocdata"),
            38 => Some("safearraydestroydescriptor"),
            39 => Some("safearraydestroydata"),
            40 => Some("safearrayredim"),
            147 => Some("variantchangetypeex"),
            149 => Some("sysstringbytelen"),
            150 => Some("sysallocstringbytelen"),
            161 => Some("loadtypelib"),
            162 => Some("loadregtypelib"),
            163 => Some("registertypelib"),
            183 => Some("loadtypelibex"),
            184 => Some("systemtimetovarianttime"),
            185 => Some("varianttimetosystemtime"),
            200 => Some("geterrorinfo"),
            201 => Some("seterrorinfo"),
            202 => Some("createerrorinfo"),
            411 => Some("safearraycreatevector"),
            412 => Some("safearraycopydata"),
            417 => Some("oleloadpicture"),
            418 => Some("oleloadpictureex"),
            419 => Some("olecreatepictureindirect"),
            420 => Some("olecreatefontindirect"),
            _ => None,
        },
        _ => None,
    }
}

fn compute_imphash(imports: &[ImportDll]) -> Option<String> {
    let mut parts = Vec::new();
    for dll_entry in imports {
        let lower = dll_entry.dll.to_ascii_lowercase();
        let stem = lower
            .strip_suffix(".dll")
            .or_else(|| lower.strip_suffix(".ocx"))
            .or_else(|| lower.strip_suffix(".sys"))
            .unwrap_or(&lower);
        for func in &dll_entry.functions {
            let fl = func.to_ascii_lowercase();
            let resolved = fl
                .strip_prefix("ord")
                .and_then(|n| n.parse::<u16>().ok())
                .and_then(|ord| resolve_mandiant_ordinal(stem, ord));
            let sym = resolved.unwrap_or(fl.as_str());
            parts.push(format!("{stem}.{sym}"));
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(",");
    Some(md5_hex(joined.as_bytes()))
}

fn parse_exports(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
) -> ExportInfo {
    let Some(dir) = dir else {
        return ExportInfo::default();
    };
    if dir.rva == 0 {
        return ExportInfo::default();
    }
    let Some(off) = rva_to_offset(dir.rva, sections, headers_size) else {
        return ExportInfo::default();
    };
    if off + 40 > data.len() {
        return ExportInfo::default();
    }

    let name_rva = read_u32(data, off + 12).unwrap_or(0);
    let ordinal_base = read_u32(data, off + 16).unwrap_or(1);
    let num_funcs = read_u32(data, off + 20).unwrap_or(0) as usize;
    let num_names = read_u32(data, off + 24).unwrap_or(0) as usize;
    let funcs_rva = read_u32(data, off + 28).unwrap_or(0);
    let names_rva = read_u32(data, off + 32).unwrap_or(0);
    let ords_rva = read_u32(data, off + 36).unwrap_or(0);

    let module_name =
        rva_to_offset(name_rva, sections, headers_size).map(|o| read_cstr(data, o, 256));
    let mut names_by_func_idx: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut names = Vec::new();

    if let Some(names_off) = rva_to_offset(names_rva, sections, headers_size) {
        let ords_off = rva_to_offset(ords_rva, sections, headers_size);
        let cap = num_names.min(16384);
        for i in 0..cap {
            let Some(fn_rva) = read_u32(data, names_off + i * 4) else {
                break;
            };
            if let Some(fn_off) = rva_to_offset(fn_rva, sections, headers_size) {
                let s = read_cstr(data, fn_off, 256);
                if !s.is_empty() {
                    if let Some(oo) = ords_off {
                        if let Some(ord_idx) = read_u16(data, oo + i * 2) {
                            names_by_func_idx
                                .entry(usize::from(ord_idx))
                                .or_default()
                                .push(s.clone());
                        }
                    }
                    names.push(s);
                }
            }
        }
    }

    let dir_end = dir.rva.saturating_add(dir.size);
    let mut entries = Vec::new();
    let mut forwarded_count = 0usize;
    if let Some(funcs_off) = rva_to_offset(funcs_rva, sections, headers_size) {
        let cap = num_funcs.min(16384);
        for i in 0..cap {
            let Some(fn_rva) = read_u32(data, funcs_off + i * 4) else {
                break;
            };
            if fn_rva == 0 {
                continue;
            }
            let forwarder = if dir.size > 0 && fn_rva >= dir.rva && fn_rva < dir_end {
                forwarded_count += 1;
                rva_to_offset(fn_rva, sections, headers_size).map(|fo| read_cstr(data, fo, 256))
            } else {
                None
            };
            let ordinal = ordinal_base.saturating_add(i as u32);
            if let Some(alias_list) = names_by_func_idx.get(&i) {
                for alias in alias_list {
                    entries.push(ExportEntry {
                        ordinal,
                        rva: fn_rva,
                        name: Some(alias.clone()),
                        forwarder: forwarder.clone(),
                    });
                }
            } else {
                entries.push(ExportEntry {
                    ordinal,
                    rva: fn_rva,
                    name: None,
                    forwarder,
                });
            }
        }
    }

    ExportInfo {
        module_name,
        total_exports: num_funcs.max(names.len()),
        forwarded_count,
        names,
        entries,
    }
}

fn parse_tls_callbacks(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
    is_pe64: bool,
    image_base: u64,
) -> Vec<u64> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    if dir.rva == 0 {
        return Vec::new();
    }
    let Some(tls_off) = rva_to_offset(dir.rva, sections, headers_size) else {
        return Vec::new();
    };

    let cb_va = if is_pe64 {
        read_u64(data, tls_off + 24)
    } else {
        read_u32(data, tls_off + 12).map(u64::from)
    };
    let Some(cb_va) = cb_va else {
        return Vec::new();
    };
    let Some(cb_rva) = to_rva(cb_va, image_base) else {
        return Vec::new();
    };
    let Some(mut cb_off) = rva_to_offset(cb_rva, sections, headers_size) else {
        return Vec::new();
    };

    let mut callbacks = Vec::new();
    let step = if is_pe64 { 8 } else { 4 };
    while callbacks.len() < 64 && cb_off + step <= data.len() {
        let addr = if is_pe64 {
            read_u64(data, cb_off).unwrap_or(0)
        } else {
            u64::from(read_u32(data, cb_off).unwrap_or(0))
        };
        if addr == 0 {
            break;
        }
        callbacks.push(addr);
        cb_off += step;
    }
    callbacks
}

#[derive(Default)]
struct DebugDirParsed {
    pdb_path: Option<String>,
    pdb_guid: Option<String>,
    pdb_age: Option<u32>,
    is_repro: bool,
    cet_compat: bool,
}

fn format_guid(b: &[u8]) -> Option<String> {
    if b.len() < 16 {
        return None;
    }
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

fn parse_debug_dir(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
) -> DebugDirParsed {
    let mut parsed = DebugDirParsed::default();
    let Some(dir) = dir else {
        return parsed;
    };
    if dir.rva == 0 || dir.size < 28 {
        return parsed;
    }
    let Some(base_off) = rva_to_offset(dir.rva, sections, headers_size) else {
        return parsed;
    };
    let count = (dir.size as usize / 28).min(32);
    for i in 0..count {
        let off = base_off + i * 28;
        if off + 28 > data.len() {
            break;
        }
        let Some(dbg_type) = read_u32(data, off + 12) else {
            break;
        };
        let size_of_data = read_u32(data, off + 16).unwrap_or(0) as usize;
        let ptr_raw = read_u32(data, off + 24).unwrap_or(0) as usize;

        if dbg_type == 2
            && parsed.pdb_path.is_none()
            && size_of_data > 24
            && ptr_raw + 24 < data.len()
        {
            let slice = &data[ptr_raw..data.len().min(ptr_raw.saturating_add(size_of_data))];
            if slice.len() > 24 && &slice[0..4] == b"RSDS" {
                parsed.pdb_guid = format_guid(&slice[4..20]);
                parsed.pdb_age = read_u32(slice, 20);
                let path = read_cstr(slice, 24, 512);
                if !path.is_empty() {
                    parsed.pdb_path = Some(path);
                }
            }
        } else if dbg_type == 16 {
            parsed.is_repro = true;
        } else if dbg_type == 20 && size_of_data >= 4 && ptr_raw + 4 <= data.len() {
            if let Some(ex_flags) = read_u32(data, ptr_raw) {
                if (ex_flags & 0x0001) != 0 {
                    parsed.cet_compat = true;
                }
            }
        }
    }
    parsed
}

fn parse_load_config(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
    is_pe64: bool,
) -> Option<LoadConfigInfo> {
    let dir = dir?;
    if dir.rva == 0 || dir.size < 64 {
        return None;
    }
    let off = rva_to_offset(dir.rva, sections, headers_size)?;
    let size = read_u32(data, off)?;
    if size < 64 || off + 64 > data.len() {
        return None;
    }

    if is_pe64 {
        let security_cookie = if size >= 96 {
            read_u64(data, off + 88).unwrap_or(0)
        } else {
            0
        };
        let se_handler_count = if size >= 112 {
            read_u64(data, off + 104).unwrap_or(0)
        } else {
            0
        };
        let guard_cf_check_fn = if size >= 120 {
            read_u64(data, off + 112).unwrap_or(0)
        } else {
            0
        };
        let guard_cf_dispatch_fn = if size >= 128 {
            read_u64(data, off + 120).unwrap_or(0)
        } else {
            0
        };
        let guard_flags = if size >= 148 {
            read_u32(data, off + 144).unwrap_or(0)
        } else {
            0
        };
        Some(LoadConfigInfo {
            size,
            security_cookie,
            se_handler_count,
            guard_flags,
            guard_cf_check_fn,
            guard_cf_dispatch_fn,
        })
    } else {
        let security_cookie = if size >= 64 {
            u64::from(read_u32(data, off + 60).unwrap_or(0))
        } else {
            0
        };
        let se_handler_count = if size >= 72 {
            u64::from(read_u32(data, off + 68).unwrap_or(0))
        } else {
            0
        };
        let guard_cf_check_fn = if size >= 76 {
            u64::from(read_u32(data, off + 72).unwrap_or(0))
        } else {
            0
        };
        let guard_cf_dispatch_fn = if size >= 80 {
            u64::from(read_u32(data, off + 76).unwrap_or(0))
        } else {
            0
        };
        let guard_flags = if size >= 92 {
            read_u32(data, off + 88).unwrap_or(0)
        } else {
            0
        };
        Some(LoadConfigInfo {
            size,
            security_cookie,
            se_handler_count,
            guard_flags,
            guard_cf_check_fn,
            guard_cf_dispatch_fn,
        })
    }
}

fn parse_authenticode(data: &[u8], dir: Option<DataDirectory>) -> Option<AuthenticodeInfo> {
    let dir = dir?;
    if dir.rva == 0 || dir.size < 8 {
        return None;
    }
    let off = dir.rva as usize;
    if off + 8 > data.len() {
        return None;
    }
    let revision = read_u16(data, off + 4)?;
    let cert_type = read_u16(data, off + 6)?;
    let end = off.saturating_add(dir.size as usize).min(data.len());
    let blob = &data[off + 8..end];

    let mut cn_hints = Vec::new();
    let mut org_hints = Vec::new();
    let mut seen = BTreeSet::new();
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    const OID_ORG: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x0a];

    let mut i = 0usize;
    while i + 7 < blob.len() {
        let is_cn = blob[i..i + 5] == OID_CN;
        let is_org = !is_cn && blob[i..i + 5] == OID_ORG;
        if is_cn || is_org {
            let tag = blob[i + 5];
            if matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) {
                if let Some((slen, hdr_len)) = read_der_len(blob, i + 6) {
                    let val_start = i + 6 + hdr_len;
                    if (2..=200).contains(&slen) && val_start + slen <= blob.len() {
                        if let Ok(s) = std::str::from_utf8(&blob[val_start..val_start + slen]) {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() && trimmed.chars().all(|c| !c.is_control()) {
                                if is_cn {
                                    cn_hints.push(trimmed.to_string());
                                } else {
                                    org_hints.push(trimmed.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }

    let mut hints = Vec::new();
    for s in cn_hints.iter().rev() {
        let low = s.to_ascii_lowercase();
        let is_ca = low.contains("root") || low.contains("authority") || low.contains(" ca");
        if !is_ca && seen.insert(s.clone()) && hints.len() < 8 {
            hints.push(s.clone());
        }
    }
    for s in cn_hints.iter().chain(org_hints.iter()) {
        if seen.insert(s.clone()) && hints.len() < 8 {
            hints.push(s.clone());
        }
    }

    Some(AuthenticodeInfo {
        offset: dir.rva,
        size: dir.size,
        revision,
        cert_type,
        signer_hints: hints,
    })
}

fn read_der_len(blob: &[u8], off: usize) -> Option<(usize, usize)> {
    let first = *blob.get(off)?;
    if (first & 0x80) == 0 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 2 || off + 1 + count > blob.len() {
        return None;
    }
    let mut val = 0usize;
    for j in 0..count {
        val = (val << 8) | usize::from(blob[off + 1 + j]);
    }
    Some((val, 1 + count))
}

fn section_clamped_slice<'a>(
    data: &'a [u8],
    sections: &[SectionInfo],
    off: usize,
    max_len: usize,
) -> &'a [u8] {
    if off >= data.len() {
        return &[];
    }
    let mut sec_end = data.len();
    for s in sections {
        let start = s.raw_offset as usize;
        let end = start.saturating_add(s.raw_size as usize).min(data.len());
        if s.raw_size > 0 && off >= start && off < end {
            sec_end = end;
            break;
        }
    }
    let end = off.saturating_add(max_len).min(sec_end);
    &data[off..end]
}

#[allow(clippy::too_many_arguments)]
fn parse_functions_capped(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
    machine_raw: u16,
    entry_point_rva: u32,
    image_base: u64,
    exports: &ExportInfo,
    tls_callbacks: &[u64],
    cap: Option<usize>,
) -> (Vec<PeFunctionEntry>, usize) {
    let mut by_rva: BTreeMap<u32, PeFunctionEntry> = BTreeMap::new();
    let mut total_pdata = 0usize;
    let pdata_cap = cap.map(|c| c.saturating_sub(50));

    if let Some(d) = dir {
        if d.rva != 0 && d.size > 0 {
            if let Some(off) = rva_to_offset(d.rva, sections, headers_size) {
                let end = off.saturating_add(d.size as usize).min(data.len());
                if machine_raw == 0x8664 {
                    let mut cur = off;
                    while cur + 12 <= end {
                        let begin = read_u32(data, cur).unwrap_or(0);
                        let end_rva = read_u32(data, cur + 4).unwrap_or(0);
                        cur += 12;
                        if begin == 0 || end_rva <= begin {
                            continue;
                        }
                        total_pdata += 1;
                        let is_ep = entry_point_rva != 0
                            && begin <= entry_point_rva
                            && entry_point_rva < end_rva;
                        if is_ep || pdata_cap.map_or(true, |lim| by_rva.len() < lim) {
                            by_rva.entry(begin).or_insert(PeFunctionEntry {
                                rva: begin,
                                end_rva,
                                size: end_rva.saturating_sub(begin),
                                name: None,
                                kind: "pdata".into(),
                            });
                        }
                    }
                } else if machine_raw == 0xaa64 {
                    let mut cur = off;
                    while cur + 8 <= end {
                        let begin = read_u32(data, cur).unwrap_or(0);
                        let unwind = read_u32(data, cur + 4).unwrap_or(0);
                        cur += 8;
                        if begin == 0 {
                            continue;
                        }
                        total_pdata += 1;
                        let packed_len = if (unwind & 3) != 0 {
                            ((unwind >> 2) & 0x7ff) * 4
                        } else {
                            0
                        };
                        let end_rva = begin.saturating_add(packed_len);
                        let is_ep = entry_point_rva != 0
                            && begin <= entry_point_rva
                            && entry_point_rva < end_rva;
                        if is_ep || pdata_cap.map_or(true, |lim| by_rva.len() < lim) {
                            by_rva.entry(begin).or_insert(PeFunctionEntry {
                                rva: begin,
                                end_rva,
                                size: packed_len,
                                name: None,
                                kind: "pdata".into(),
                            });
                        }
                    }
                }
            }
        }
    }

    if entry_point_rva != 0 {
        let entry = by_rva.entry(entry_point_rva).or_insert(PeFunctionEntry {
            rva: entry_point_rva,
            end_rva: entry_point_rva,
            size: 0,
            name: None,
            kind: "entrypoint".into(),
        });
        entry.name = Some("EntryPoint".into());
        entry.kind = "entrypoint".into();
    }

    for (idx, &cb_va) in tls_callbacks.iter().enumerate() {
        if let Some(delta) = cb_va.checked_sub(image_base) {
            if let Ok(rva) = u32::try_from(delta) {
                let entry = by_rva.entry(rva).or_insert(PeFunctionEntry {
                    rva,
                    end_rva: rva,
                    size: 0,
                    name: None,
                    kind: "tls".into(),
                });
                entry.name = Some(format!("TlsCallback_{idx}"));
                entry.kind = "tls".into();
            }
        }
    }

    let export_iter = exports
        .entries
        .iter()
        .take(if cap.is_some() { 256 } else { usize::MAX });
    for exp in export_iter {
        if exp.rva == 0 || exp.forwarder.is_some() {
            continue;
        }
        let label = exp
            .name
            .clone()
            .unwrap_or_else(|| format!("Ordinal_{}", exp.ordinal));
        if let Some(existing) = by_rva.get_mut(&exp.rva) {
            if existing.name.is_none() {
                existing.name = Some(label);
            }
            if existing.kind == "pdata" {
                existing.kind = "export".into();
            }
        } else if cap.map_or(true, |lim| by_rva.len() < lim) {
            by_rva.insert(
                exp.rva,
                PeFunctionEntry {
                    rva: exp.rva,
                    end_rva: exp.rva,
                    size: 0,
                    name: Some(label),
                    kind: "export".into(),
                },
            );
        }
    }

    let total = total_pdata.max(by_rva.len());
    let list = match cap {
        Some(lim) => {
            let mut out: Vec<PeFunctionEntry> = Vec::with_capacity(lim.min(by_rva.len()));
            if entry_point_rva != 0 {
                if let Some(ep) = by_rva.remove(&entry_point_rva) {
                    out.push(ep);
                }
            }
            for f in by_rva.into_values() {
                if out.len() >= lim {
                    break;
                }
                out.push(f);
            }
            out.sort_by_key(|f| f.rva);
            out
        }
        None => by_rva.into_values().collect(),
    };
    (list, total)
}

fn machine_code_from_name(name: &str) -> u16 {
    match name {
        "x86_64" => 0x8664,
        "x86" => 0x014c,
        "ARM64" => 0xaa64,
        "ARMNT" => 0x01c4,
        _ => 0,
    }
}

pub fn parse_all_functions(data: &[u8], pe: &PeInfo) -> Vec<PeFunctionEntry> {
    let exc_dir = pe
        .data_directories
        .iter()
        .find(|d| d.index == DIR_EXCEPTION)
        .map(|d| DataDirectory {
            rva: d.rva,
            size: d.size,
        });
    let (all, _) = parse_functions_capped(
        data,
        &pe.sections,
        pe.headers_size,
        exc_dir,
        machine_code_from_name(&pe.machine),
        pe.entry_point_rva,
        pe.image_base,
        &pe.exports,
        &pe.tls_callbacks,
        None,
    );
    all
}

fn populate_data_string_symbols(
    data: &[u8],
    sections: &[SectionInfo],
    image_base: u64,
    sym_map: &mut BTreeMap<u64, String>,
    max_entries: usize,
) {
    let mut added = 0usize;
    for sec in sections {
        if sec.is_executable || sec.raw_size == 0 || sec.name == ".rsrc" || sec.name == ".reloc" {
            continue;
        }
        let start = (sec.raw_offset as usize).min(data.len());
        let end = start
            .saturating_add((sec.raw_size as usize).min(2 * 1024 * 1024))
            .min(data.len());
        let slice = &data[start..end];

        let mut i = 0usize;
        while i < slice.len() && added < max_entries {
            if (0x20..=0x7e).contains(&slice[i]) {
                let run_start = i;
                while i < slice.len() && (0x20..=0x7e).contains(&slice[i]) && (i - run_start) < 96 {
                    i += 1;
                }
                let run_len = i - run_start;
                if run_len >= 4 && (i >= slice.len() || slice[i] == 0) {
                    if let Ok(text) = std::str::from_utf8(&slice[run_start..i]) {
                        let preview: String = text.chars().take(48).collect();
                        let va = image_base
                            .wrapping_add(u64::from(sec.virtual_address))
                            .wrapping_add(run_start as u64);
                        sym_map
                            .entry(va)
                            .or_insert_with(|| format!("str:\"{preview}\""));
                        added += 1;
                    }
                }
            }
            i += 1;
        }

        let mut j = 0usize;
        while j + 8 <= slice.len() && added < max_entries {
            if slice[j + 1] == 0 && (0x20..=0x7e).contains(&slice[j]) {
                let run_start = j;
                let mut wide = String::new();
                while j + 1 < slice.len()
                    && slice[j + 1] == 0
                    && (0x20..=0x7e).contains(&slice[j])
                    && wide.len() < 48
                {
                    wide.push(slice[j] as char);
                    j += 2;
                }
                if wide.len() >= 4 && (j + 1 >= slice.len() || (slice[j] == 0 && slice[j + 1] == 0))
                {
                    let va = image_base
                        .wrapping_add(u64::from(sec.virtual_address))
                        .wrapping_add(run_start as u64);
                    sym_map
                        .entry(va)
                        .or_insert_with(|| format!("wstr:\"{wide}\""));
                    added += 1;
                }
            } else {
                j += 2;
            }
        }
    }
}

pub fn build_symbol_context(
    data: &[u8],
    pe: &PeInfo,
    crypto_constants: &[CryptoFinding],
) -> SymbolContext {
    let mut iat_map = BTreeMap::new();
    let is_pe64 = pe.format == "PE32+";
    if let Some(imp_dir) = pe.data_directories.iter().find(|d| d.index == DIR_IMPORT) {
        let _ = parse_imports(
            data,
            &pe.sections,
            pe.headers_size,
            Some(DataDirectory {
                rva: imp_dir.rva,
                size: imp_dir.size,
            }),
            is_pe64,
            pe.image_base,
            &mut iat_map,
        );
    }
    if let Some(delay_dir) = pe
        .data_directories
        .iter()
        .find(|d| d.index == DIR_DELAY_IMPORT)
    {
        let _ = parse_delay_imports(
            data,
            &pe.sections,
            pe.headers_size,
            Some(DataDirectory {
                rva: delay_dir.rva,
                size: delay_dir.size,
            }),
            is_pe64,
            pe.image_base,
            &mut iat_map,
        );
    }

    let all_functions = parse_all_functions(data, pe);
    let mut sym_map = BTreeMap::new();
    for f in &all_functions {
        if let Some(ref name) = f.name {
            sym_map.insert(
                pe.image_base.wrapping_add(u64::from(f.rva)),
                format!("fn:{name}"),
            );
        }
    }
    for c in crypto_constants {
        if let Some(rva) = c.rva {
            sym_map.insert(
                pe.image_base.wrapping_add(u64::from(rva)),
                format!("crypto:{} ({})", c.algorithm, c.constant),
            );
        }
    }
    populate_data_string_symbols(data, &pe.sections, pe.image_base, &mut sym_map, 8192);

    SymbolContext {
        iat_map,
        sym_map,
        all_functions,
    }
}

fn find_enclosing_function(functions: &[PeFunctionEntry], rva: u32) -> Option<&PeFunctionEntry> {
    let idx = functions.partition_point(|f| f.rva <= rva);
    if idx == 0 {
        return None;
    }
    let cand = &functions[idx - 1];
    if cand.rva == rva || (cand.end_rva > cand.rva && rva >= cand.rva && rva < cand.end_rva) {
        Some(cand)
    } else {
        None
    }
}

pub fn disassemble_rva_with_context(
    data: &[u8],
    pe: &PeInfo,
    ctx: &SymbolContext,
    rva: u32,
    max_insns: usize,
) -> Result<(Vec<DisasmInsn>, Option<EntryCfg>), String> {
    let off = rva_to_offset(rva, &pe.sections, pe.headers_size)
        .ok_or_else(|| format!("RVA 0x{rva:x} does not map to file bytes"))?;
    let cap = max_insns.clamp(1, 256);
    let mut max_bytes = cap * 16;
    if let Some(func) = find_enclosing_function(&ctx.all_functions, rva) {
        if func.end_rva > rva {
            max_bytes = max_bytes.min((func.end_rva - rva) as usize);
        }
    }
    let slice = section_clamped_slice(data, &pe.sections, off, max_bytes);
    if slice.is_empty() {
        return Err(format!("No code bytes at RVA 0x{rva:x}"));
    }

    let insns = match pe.machine.as_str() {
        "x86_64" => disassemble_entry_with_symbols(
            slice,
            rva,
            pe.image_base,
            true,
            cap,
            &ctx.iat_map,
            &ctx.sym_map,
        ),
        "x86" => disassemble_entry_with_symbols(
            slice,
            rva,
            pe.image_base,
            false,
            cap,
            &ctx.iat_map,
            &ctx.sym_map,
        ),
        "ARM64" => disassemble_arm64_with_symbols(
            slice,
            rva,
            pe.image_base,
            cap,
            &ctx.iat_map,
            &ctx.sym_map,
        ),
        other => {
            return Err(format!(
                "Disassembly unsupported for architecture '{other}'"
            ))
        }
    };
    let cfg = build_entry_cfg(&insns);
    Ok((insns, cfg))
}

pub fn disassemble_rva(
    data: &[u8],
    pe: &PeInfo,
    rva: u32,
    max_insns: usize,
) -> Result<(Vec<DisasmInsn>, Option<EntryCfg>), String> {
    let ctx = build_symbol_context(data, pe, &[]);
    disassemble_rva_with_context(data, pe, &ctx, rva, max_insns)
}

pub fn find_code_xrefs(
    data: &[u8],
    pe: &PeInfo,
    target_rva: u32,
    functions: &[PeFunctionEntry],
    max_hits: usize,
) -> Vec<XrefEntry> {
    let mut hits = Vec::new();
    let mut seen_rva = BTreeSet::new();
    let cap = max_hits.clamp(1, 256);

    let push_hit = |hits: &mut Vec<XrefEntry>,
                    seen: &mut BTreeSet<u32>,
                    from_rva: u32,
                    kind: &str,
                    sec_name: &str| {
        if hits.len() >= cap || !seen.insert(from_rva) {
            return;
        }
        let enc = find_enclosing_function(functions, from_rva);
        hits.push(XrefEntry {
            from_rva,
            from_va: pe.image_base.wrapping_add(u64::from(from_rva)),
            kind: kind.into(),
            section: sec_name.into(),
            function_rva: enc.map(|f| f.rva),
            function_name: enc.and_then(|f| f.name.clone()),
        });
    };

    for sec in &pe.sections {
        if !sec.is_executable || sec.raw_size == 0 {
            continue;
        }
        let start = (sec.raw_offset as usize).min(data.len());
        let end = start
            .saturating_add((sec.raw_size as usize).min(8 * 1024 * 1024))
            .min(data.len());
        let bytes = &data[start..end];
        let base_rva = sec.virtual_address;

        match pe.machine.as_str() {
            "x86_64" => {
                let mut i = 0usize;
                while i + 5 <= bytes.len() && hits.len() < cap {
                    let b = bytes[i];
                    if b == 0xe8 || b == 0xe9 {
                        let rel = i32::from_le_bytes([
                            bytes[i + 1],
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                        ]);
                        let next_rva = base_rva.wrapping_add((i + 5) as u32);
                        let dst = next_rva.wrapping_add(rel as u32);
                        if dst == target_rva {
                            let kind = if b == 0xe8 { "call" } else { "jmp" };
                            push_hit(
                                &mut hits,
                                &mut seen_rva,
                                base_rva.wrapping_add(i as u32),
                                kind,
                                &sec.name,
                            );
                        }
                    } else if b == 0x0f
                        && i + 6 <= bytes.len()
                        && (0x80..=0x8f).contains(&bytes[i + 1])
                    {
                        let rel = i32::from_le_bytes([
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                            bytes[i + 5],
                        ]);
                        let next_rva = base_rva.wrapping_add((i + 6) as u32);
                        if next_rva.wrapping_add(rel as u32) == target_rva {
                            push_hit(
                                &mut hits,
                                &mut seen_rva,
                                base_rva.wrapping_add(i as u32),
                                "jcc",
                                &sec.name,
                            );
                        }
                    } else if i + 7 <= bytes.len()
                        && matches!(b, 0x48 | 0x4c | 0x44 | 0x40)
                        && matches!(bytes[i + 1], 0x8d | 0x8b | 0x89)
                        && (bytes[i + 2] & 0xc7) == 0x05
                    {
                        let disp = i32::from_le_bytes([
                            bytes[i + 3],
                            bytes[i + 4],
                            bytes[i + 5],
                            bytes[i + 6],
                        ]);
                        let next_rva = base_rva.wrapping_add((i + 7) as u32);
                        if next_rva.wrapping_add(disp as u32) == target_rva {
                            let kind = match bytes[i + 1] {
                                0x8d => "lea",
                                0x8b => "read",
                                _ => "write",
                            };
                            push_hit(
                                &mut hits,
                                &mut seen_rva,
                                base_rva.wrapping_add(i as u32),
                                kind,
                                &sec.name,
                            );
                        }
                    } else if b == 0xff
                        && i + 6 <= bytes.len()
                        && matches!(bytes[i + 1], 0x15 | 0x25)
                    {
                        let disp = i32::from_le_bytes([
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                            bytes[i + 5],
                        ]);
                        let next_rva = base_rva.wrapping_add((i + 6) as u32);
                        if next_rva.wrapping_add(disp as u32) == target_rva {
                            let kind = if bytes[i + 1] == 0x15 {
                                "call_ind"
                            } else {
                                "jmp_ind"
                            };
                            push_hit(
                                &mut hits,
                                &mut seen_rva,
                                base_rva.wrapping_add(i as u32),
                                kind,
                                &sec.name,
                            );
                        }
                    }
                    i += 1;
                }
            }
            "x86" => {
                let target_va = (pe.image_base.wrapping_add(u64::from(target_rva))) as u32;
                let va_bytes = target_va.to_le_bytes();
                let mut i = 0usize;
                while i + 5 <= bytes.len() && hits.len() < cap {
                    let b = bytes[i];
                    if b == 0xe8 || b == 0xe9 {
                        let rel = i32::from_le_bytes([
                            bytes[i + 1],
                            bytes[i + 2],
                            bytes[i + 3],
                            bytes[i + 4],
                        ]);
                        let next_rva = base_rva.wrapping_add((i + 5) as u32);
                        if next_rva.wrapping_add(rel as u32) == target_rva {
                            let kind = if b == 0xe8 { "call" } else { "jmp" };
                            push_hit(
                                &mut hits,
                                &mut seen_rva,
                                base_rva.wrapping_add(i as u32),
                                kind,
                                &sec.name,
                            );
                        }
                    } else if bytes[i..i + 4] == va_bytes && i > 0 {
                        push_hit(
                            &mut hits,
                            &mut seen_rva,
                            base_rva.wrapping_add((i - 1) as u32),
                            "imm32",
                            &sec.name,
                        );
                    }
                    i += 1;
                }
            }
            "ARM64" => {
                let mut adrp_pages: [Option<u32>; 32] = [None; 32];
                let mut i = 0usize;
                while i + 4 <= bytes.len() && hits.len() < cap {
                    let w =
                        u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
                    let cur_rva = base_rva.wrapping_add(i as u32);
                    if (w & 0x7c00_0000) == 0x1400_0000 {
                        let raw_off = (w & 0x03ff_ffff) as i32;
                        let signed = ((raw_off << 6) >> 6) * 4;
                        if cur_rva.wrapping_add(signed as u32) == target_rva {
                            let kind = if (w >> 31) != 0 { "bl" } else { "b" };
                            push_hit(&mut hits, &mut seen_rva, cur_rva, kind, &sec.name);
                        }
                    } else if (w & 0x9f00_0000) == 0x9000_0000 {
                        let rd = (w & 31) as usize;
                        let immhi = (w >> 5) & 0x7ffff;
                        let immlo = (w >> 29) & 3;
                        let raw = ((immhi << 2) | immlo) as i32;
                        let signed = (raw << 11) >> 11;
                        let page = (cur_rva & !0xfff).wrapping_add((signed << 12) as u32);
                        if rd < 31 {
                            adrp_pages[rd] = Some(page);
                        }
                    } else if (w & 0x1f00_0000) == 0x1100_0000
                        && (w >> 31) != 0
                        && ((w >> 30) & 1) == 0
                    {
                        let rn = ((w >> 5) & 31) as usize;
                        let rd = (w & 31) as usize;
                        let sh = ((w >> 22) & 1) != 0;
                        let imm12 = ((w >> 10) & 0xfff) << if sh { 12 } else { 0 };
                        if let Some(pg) = adrp_pages[rn] {
                            if pg.wrapping_add(imm12) == target_rva {
                                push_hit(&mut hits, &mut seen_rva, cur_rva, "adrp+add", &sec.name);
                            }
                        }
                        if rd < 31 {
                            adrp_pages[rd] = None;
                        }
                    } else if (w & 0x3f00_0000) == 0x3900_0000 && ((w >> 22) & 3) != 0 {
                        let rn = ((w >> 5) & 31) as usize;
                        let rt = (w & 31) as usize;
                        let size = (w >> 30) & 3;
                        let imm12 = ((w >> 10) & 0xfff) << size;
                        if let Some(pg) = adrp_pages[rn] {
                            if pg.wrapping_add(imm12) == target_rva {
                                push_hit(&mut hits, &mut seen_rva, cur_rva, "adrp+ldr", &sec.name);
                            }
                        }
                        if rt < 31 {
                            adrp_pages[rt] = None;
                        }
                    }
                    i += 4;
                }
            }
            _ => {}
        }
    }

    hits
}

fn parse_resources(
    data: &[u8],
    sections: &[SectionInfo],
    headers_size: usize,
    dir: Option<DataDirectory>,
) -> Option<ResourceSummary> {
    let dir = dir?;
    if dir.rva == 0 || dir.size < 16 {
        return None;
    }
    let root_off = rva_to_offset(dir.rva, sections, headers_size)?;
    if root_off + 16 > data.len() {
        return None;
    }

    let named_count = usize::from(read_u16(data, root_off + 12)?);
    let id_count = usize::from(read_u16(data, root_off + 14)?);
    let total_types = (named_count + id_count).min(64);

    let mut types = Vec::new();
    let mut total_entries = 0usize;
    let mut version_info = None;
    let mut manifest_xml = None;

    for i in 0..total_types {
        let entry_off = root_off + 16 + i * 8;
        if entry_off + 8 > data.len() {
            break;
        }
        let name_or_id = read_u32(data, entry_off).unwrap_or(0);
        let sub_raw = read_u32(data, entry_off + 4).unwrap_or(0);
        let type_name = if (name_or_id & 0x8000_0000) != 0 {
            let str_off = root_off.saturating_add((name_or_id & 0x7fff_ffff) as usize);
            read_resource_name(data, str_off).unwrap_or_else(|| "NAMED".into())
        } else {
            resource_type_name(name_or_id).to_string()
        };

        let mut leaves = Vec::new();
        collect_resource_leaves(data, root_off, sub_raw, 0, &mut leaves);
        if leaves.is_empty() {
            continue;
        }
        total_entries += leaves.len();
        types.push(ResourceTypeCount {
            type_name,
            count: leaves.len(),
        });

        if name_or_id == 16 && version_info.is_none() {
            for (rva, size) in &leaves {
                if let Some(off) = rva_to_offset(*rva, sections, headers_size) {
                    let slice = &data[off..data
                        .len()
                        .min(off.saturating_add((*size as usize).min(65536)))];
                    if let Some(vi) = parse_version_info(slice) {
                        version_info = Some(vi);
                        break;
                    }
                }
            }
        } else if name_or_id == 24 && manifest_xml.is_none() {
            for (rva, size) in &leaves {
                if let Some(off) = rva_to_offset(*rva, sections, headers_size) {
                    let slice = &data[off..data
                        .len()
                        .min(off.saturating_add((*size as usize).min(16384)))];
                    if let Some(xml) = decode_manifest_xml(slice) {
                        manifest_xml = Some(xml);
                        break;
                    }
                }
            }
        }
    }

    if total_entries == 0 && version_info.is_none() && manifest_xml.is_none() {
        return None;
    }

    let uac_level = manifest_xml.as_deref().and_then(extract_uac_level);

    Some(ResourceSummary {
        total_entries,
        types,
        version_info,
        manifest_xml,
        uac_level,
    })
}

fn collect_resource_leaves(
    data: &[u8],
    root_off: usize,
    offset_to_data: u32,
    depth: u8,
    leaves: &mut Vec<(u32, u32)>,
) {
    if depth > 4 || leaves.len() >= 256 {
        return;
    }
    if (offset_to_data & 0x8000_0000) == 0 {
        let data_entry_off = root_off.saturating_add(offset_to_data as usize);
        if data_entry_off + 16 <= data.len() {
            let rva = read_u32(data, data_entry_off).unwrap_or(0);
            let size = read_u32(data, data_entry_off + 4).unwrap_or(0);
            if rva != 0 && size != 0 {
                leaves.push((rva, size));
            }
        }
        return;
    }
    let dir_off = root_off.saturating_add((offset_to_data & 0x7fff_ffff) as usize);
    if dir_off + 16 > data.len() {
        return;
    }
    let named = usize::from(read_u16(data, dir_off + 12).unwrap_or(0));
    let id = usize::from(read_u16(data, dir_off + 14).unwrap_or(0));
    let count = (named + id).min(128);
    for i in 0..count {
        let entry_off = dir_off + 16 + i * 8;
        if entry_off + 8 > data.len() {
            break;
        }
        let child = read_u32(data, entry_off + 4).unwrap_or(0);
        collect_resource_leaves(data, root_off, child, depth + 1, leaves);
    }
}

fn read_resource_name(data: &[u8], off: usize) -> Option<String> {
    let chars = usize::from(read_u16(data, off)?).min(64);
    let end = off.checked_add(2 + chars * 2)?;
    if end > data.len() {
        return None;
    }
    let mut units = Vec::with_capacity(chars);
    for i in 0..chars {
        units.push(read_u16(data, off + 2 + i * 2)?);
    }
    Some(String::from_utf16_lossy(&units))
}

fn resource_type_name(id: u32) -> &'static str {
    match id {
        1 => "RT_CURSOR",
        2 => "RT_BITMAP",
        3 => "RT_ICON",
        4 => "RT_MENU",
        5 => "RT_DIALOG",
        6 => "RT_STRING",
        9 => "RT_ACCELERATOR",
        10 => "RT_RCDATA",
        11 => "RT_MESSAGETABLE",
        12 => "RT_GROUP_CURSOR",
        14 => "RT_GROUP_ICON",
        16 => "RT_VERSION",
        24 => "RT_MANIFEST",
        _ => "RT_OTHER",
    }
}

fn parse_version_info(slice: &[u8]) -> Option<VersionInfo> {
    let mut vi = VersionInfo::default();
    let keys = [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
        "LegalCopyright",
    ];
    let mut found = false;
    for key in keys {
        if let Some(val) = find_version_string(slice, key) {
            found = true;
            match key {
                "CompanyName" => vi.company_name = Some(val),
                "FileDescription" => vi.file_description = Some(val),
                "FileVersion" => vi.file_version = Some(val),
                "OriginalFilename" => vi.original_filename = Some(val),
                "ProductName" => vi.product_name = Some(val),
                "ProductVersion" => vi.product_version = Some(val),
                "LegalCopyright" => vi.legal_copyright = Some(val),
                _ => {}
            }
        }
    }
    if found {
        Some(vi)
    } else {
        None
    }
}

fn find_version_string(slice: &[u8], key: &str) -> Option<String> {
    let mut needle = Vec::with_capacity((key.len() + 1) * 2);
    for b in key.bytes() {
        needle.push(b);
        needle.push(0);
    }
    needle.push(0);
    needle.push(0);

    let mut search_from = 0usize;
    while search_from + needle.len() <= slice.len() {
        let rel = slice[search_from..]
            .windows(needle.len())
            .position(|w| w == needle)?;
        let pos = search_from + rel;
        search_from = pos + 2;

        if pos < 6 {
            continue;
        }
        let w_length = usize::from(read_u16(slice, pos - 6).unwrap_or(0));
        let w_val_len = usize::from(read_u16(slice, pos - 4).unwrap_or(0));
        let w_type = read_u16(slice, pos - 2).unwrap_or(0);
        if w_type != 1 || w_val_len == 0 || w_length < 6 + needle.len() {
            continue;
        }
        let struct_end = (pos - 6).saturating_add(w_length).min(slice.len());
        let mut val_off = pos + needle.len();
        val_off = (val_off + 3) & !3;
        if val_off + 2 > struct_end {
            continue;
        }

        let max_units = w_val_len.min(256);
        let mut units = Vec::new();
        let mut cur = val_off;
        while cur + 1 < struct_end && units.len() < max_units {
            let u = u16::from_le_bytes([slice[cur], slice[cur + 1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            cur += 2;
        }
        let decoded = String::from_utf16_lossy(&units).trim().to_string();
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    None
}

fn decode_manifest_xml(slice: &[u8]) -> Option<String> {
    let trimmed = if slice.starts_with(&[0xef, 0xbb, 0xbf]) {
        &slice[3..]
    } else {
        slice
    };
    if let Ok(s) = std::str::from_utf8(trimmed) {
        let clean = s.trim_matches('\0').trim();
        if clean.contains('<') {
            return Some(clean.to_string());
        }
    }
    None
}

fn extract_uac_level(xml: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let pos = lower.find("requestedexecutionlevel")?;
    let tail = &xml[pos..];
    let tail_lower = &lower[pos..];
    let lvl_pos = tail_lower.find("level=")?;
    let after = &tail[lvl_pos + 6..];
    let quote = after.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(quote)?;
    let level = rest[..end].trim();
    if level.is_empty() {
        None
    } else {
        Some(level.to_string())
    }
}

fn section_name_for_rva(rva: u32, sections: &[SectionInfo]) -> Option<String> {
    if rva == 0 {
        return None;
    }
    sections
        .iter()
        .find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span)
        })
        .map(|s| s.name.clone())
}

fn rva_to_offset(rva: u32, sections: &[SectionInfo], headers_size: usize) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return s.raw_offset.checked_add(delta).map(|v| v as usize);
            }
        }
    }
    if (rva as usize) < headers_size {
        return Some(rva as usize);
    }
    None
}

fn section_bytes(data: &[u8], raw_offset: u32, raw_size: u32) -> &[u8] {
    let start = raw_offset as usize;
    if start >= data.len() || raw_size == 0 {
        return &[];
    }
    let end = start.saturating_add(raw_size as usize).min(data.len());
    &data[start..end]
}

fn parse_section_name(raw: &[u8], data: &[u8], strtab_off: Option<usize>) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let short = String::from_utf8_lossy(&raw[..end]).into_owned();
    if let (Some(rest), Some(tab)) = (short.strip_prefix('/'), strtab_off) {
        if let Ok(rel) = rest.parse::<usize>() {
            if let Some(abs) = tab.checked_add(rel) {
                let resolved = read_cstr(data, abs, 64);
                if !resolved.is_empty() {
                    return resolved;
                }
            }
        }
    }
    short
}

fn read_cstr(data: &[u8], offset: usize, max_len: usize) -> String {
    if offset >= data.len() {
        return String::new();
    }
    let end = data.len().min(offset.saturating_add(max_len));
    let slice = &data[offset..end];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..nul]).into_owned()
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn machine_name(code: u16) -> &'static str {
    match code {
        0x8664 => "x86_64",
        0x014c => "x86",
        0xaa64 => "ARM64",
        0x01c4 => "ARMNT",
        _ => "unknown",
    }
}

fn subsystem_name(code: u16) -> &'static str {
    match code {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows CUI",
        10 => "EFI Application",
        11 => "EFI Boot Service",
        12 => "EFI Runtime Driver",
        _ => "Other",
    }
}
