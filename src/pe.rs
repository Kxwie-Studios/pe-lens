use serde::Serialize;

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
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_DEBUG: usize = 6;
const DIR_TLS: usize = 9;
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
    pub subsystem: String,
    pub timestamp: u32,
    pub entry_point_rva: u32,
    pub entry_section: Option<String>,
    pub entry_bytes_hex: String,
    pub image_base: u64,
    pub size_of_image: u32,
    pub headers_size: usize,
    pub mitigations: Mitigations,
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
    pub authenticode_size: u32,
    pub overlay: Option<OverlayInfo>,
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
    pub force_integrity: bool,
    pub no_seh: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichHeader {
    pub xor_key: u32,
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

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExportInfo {
    pub module_name: Option<String>,
    pub total_exports: usize,
    pub names: Vec<String>,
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
    if pe_offset + 24 > data.len() {
        return Err(PeError::TruncatedHeader);
    }
    if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err(PeError::InvalidPeSignature);
    }

    let coff_off = pe_offset + 4;
    let machine_raw = read_u16(data, coff_off).ok_or(PeError::TruncatedHeader)?;
    let num_sections = read_u16(data, coff_off + 2).ok_or(PeError::TruncatedHeader)? as usize;
    let timestamp = read_u32(data, coff_off + 4).ok_or(PeError::TruncatedHeader)?;
    let opt_size = read_u16(data, coff_off + 16).ok_or(PeError::TruncatedHeader)? as usize;
    let characteristics = read_u16(data, coff_off + 18).ok_or(PeError::TruncatedHeader)?;

    let opt_off = coff_off + 20;
    if opt_off + opt_size > data.len() || opt_size < 96 {
        return Err(PeError::TruncatedHeader);
    }

    let magic = read_u16(data, opt_off).ok_or(PeError::TruncatedHeader)?;
    let is_pe64 = match magic {
        0x010b => false,
        0x020b => true,
        other => return Err(PeError::UnsupportedOptionalHeader(other)),
    };

    let entry_point_rva = read_u32(data, opt_off + 16).ok_or(PeError::TruncatedHeader)?;
    let (image_base, size_of_image, size_of_headers, subsystem_raw, dll_chars, num_rva_and_sizes, dd_off) =
        if is_pe64 {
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

    let mut sections = Vec::with_capacity(num_sections);
    let mut max_raw_end = sec_table_end;
    for i in 0..num_sections {
        let off = sec_table_off + i * 40;
        let name = parse_section_name(&data[off..off + 8]);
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

    let entry_section = sections
        .iter()
        .find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            entry_point_rva >= s.virtual_address
                && entry_point_rva < s.virtual_address.saturating_add(span)
        })
        .map(|s| s.name.clone());

    let entry_bytes_hex = rva_to_offset(entry_point_rva, &sections)
        .filter(|&off| off < data.len())
        .map(|off| encode_hex(&data[off..data.len().min(off + 128)]))
        .unwrap_or_default();

    let rich_header = parse_rich_header(data, pe_offset);
    let imports = parse_imports(data, &sections, dirs.get(DIR_IMPORT).copied(), is_pe64);
    let delay_imports = parse_delay_imports(
        data,
        &sections,
        dirs.get(DIR_DELAY_IMPORT).copied(),
        is_pe64,
        image_base,
    );
    let total_imports = imports.iter().map(|d| d.functions.len()).sum();
    let total_delay_imports = delay_imports.iter().map(|d| d.functions.len()).sum();
    let imphash = compute_imphash(&imports);
    let exports = parse_exports(data, &sections, dirs.get(DIR_EXPORT).copied());
    let relocations = parse_relocations(data, &sections, dirs.get(DIR_BASERELOC).copied());
    let tls_callbacks = parse_tls_callbacks(
        data,
        &sections,
        dirs.get(DIR_TLS).copied(),
        is_pe64,
        image_base,
    );
    let pdb_path = parse_pdb_path(data, &sections, dirs.get(DIR_DEBUG).copied());
    let authenticode_size = dirs.get(DIR_SECURITY).map_or(0, |d| d.size);
    let is_dotnet = dirs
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
                name: DATA_DIR_NAMES.get(idx).copied().unwrap_or("Unknown").to_string(),
                rva: d.rva,
                size: d.size,
                section,
            }
        })
        .collect();

    let cert_end = dirs
        .get(DIR_SECURITY)
        .filter(|d| d.rva > 0 && d.size > 0)
        .map_or(max_raw_end, |d| (d.rva as usize).saturating_add(d.size as usize));
    let pe_image_end = max_raw_end.max(cert_end).min(data.len());
    let overlay = if data.len() > pe_image_end {
        let ov = &data[pe_image_end..];
        Some(OverlayInfo {
            offset: pe_image_end,
            size: ov.len(),
            entropy: shannon_entropy(ov),
        })
    } else {
        None
    };

    let headers_size = if size_of_headers > 0 {
        size_of_headers.min(data.len())
    } else {
        sec_table_end
    };

    Ok(PeInfo {
        format: if is_pe64 { "PE32+" } else { "PE32" }.to_string(),
        machine: machine_name(machine_raw).to_string(),
        is_dll: (characteristics & IMAGE_FILE_DLL) != 0,
        is_dotnet,
        subsystem: subsystem_name(subsystem_raw).to_string(),
        timestamp,
        entry_point_rva,
        entry_section,
        entry_bytes_hex,
        image_base,
        size_of_image,
        headers_size,
        mitigations: Mitigations {
            aslr: (dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0,
            high_entropy_va: (dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0,
            dep: (dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0,
            cfg: (dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0,
            force_integrity: (dll_chars & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY) != 0,
            no_seh: (dll_chars & IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0,
        },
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
        pdb_path,
        authenticode_size,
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
    if let Some(ov) = &pe.overlay {
        if offset >= ov.offset {
            return "overlay".to_string();
        }
    }
    "unmapped".to_string()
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

    let mut entries = Vec::new();
    for pair in decrypted[16..].chunks_exact(8) {
        let comp_id = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let count = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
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
        hash_blake3: blake3_hex(&decrypted),
        entries,
    })
}

fn rich_product_name(prod_id: u16) -> &'static str {
    match prod_id {
        0x0001 => "Import0",
        0x0004 => "Linker600",
        0x000a => "Masm613",
        0x0093 => "Import0_VS2008",
        0x00aa => "Utc1600_C",
        0x00ab => "Utc1600_CPP",
        0x00c9 => "Masm1100",
        0x00df => "Utc1800_C",
        0x00e0 => "Utc1800_CPP",
        0x00f0 => "Implib1400",
        0x00f1 => "Export1400",
        0x00f2 => "Linker1400",
        0x00f3 => "Cvtres1400",
        0x00fd => "Masm1400",
        0x00fe => "Cvtpgd1400",
        0x00ff => "AliasObj1400",
        0x0102 => "Utc1900_C",
        0x0103 => "Utc1900_CPP",
        0x0104 => "Utc1900_C_LTCG",
        0x0105 => "Utc1900_CPP_LTCG",
        0x0106 => "Utc1900_POGO_I_C",
        0x0107 => "Utc1900_POGO_I_CPP",
        0x0108 => "Utc1900_POGO_O_C",
        0x0109 => "Utc1900_POGO_O_CPP",
        _ => "MSVC_Tool",
    }
}

fn parse_imports(
    data: &[u8],
    sections: &[SectionInfo],
    dir: Option<DataDirectory>,
    is_pe64: bool,
) -> Vec<ImportDll> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    if dir.rva == 0 {
        return Vec::new();
    }
    let Some(mut desc_off) = rva_to_offset(dir.rva, sections) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let max_dlls = 512;
    while out.len() < max_dlls && desc_off + 20 <= data.len() {
        let ilt_rva = read_u32(data, desc_off).unwrap_or(0);
        let name_rva = read_u32(data, desc_off + 12).unwrap_or(0);
        let iat_rva = read_u32(data, desc_off + 16).unwrap_or(0);
        if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }
        desc_off += 20;

        let Some(name_off) = rva_to_offset(name_rva, sections) else {
            continue;
        };
        let dll = read_cstr(data, name_off, 256);
        if dll.is_empty() {
            continue;
        }

        let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
        let functions = parse_thunk_list(data, sections, thunk_rva, is_pe64, 0);
        out.push(ImportDll { dll, functions });
    }

    out
}

fn parse_delay_imports(
    data: &[u8],
    sections: &[SectionInfo],
    dir: Option<DataDirectory>,
    is_pe64: bool,
    image_base: u64,
) -> Vec<ImportDll> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    if dir.rva == 0 {
        return Vec::new();
    }
    let Some(mut off) = rva_to_offset(dir.rva, sections) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    while out.len() < 256 && off + 32 <= data.len() {
        let attrs = read_u32(data, off).unwrap_or(0);
        let name_raw = read_u32(data, off + 4).unwrap_or(0);
        let int_raw = read_u32(data, off + 16).unwrap_or(0);
        if attrs == 0 && name_raw == 0 && int_raw == 0 {
            break;
        }
        off += 32;

        let rva_based = (attrs & 1) != 0;
        let base_adjust = if rva_based { 0 } else { image_base };
        let name_rva = to_rva(u64::from(name_raw), base_adjust);
        let int_rva = to_rva(u64::from(int_raw), base_adjust);

        let Some(name_off) = rva_to_offset(name_rva, sections) else {
            continue;
        };
        let dll = read_cstr(data, name_off, 256);
        if dll.is_empty() {
            continue;
        }
        let functions = parse_thunk_list(data, sections, int_rva, is_pe64, base_adjust);
        out.push(ImportDll { dll, functions });
    }
    out
}

fn to_rva(raw: u64, image_base: u64) -> u32 {
    if image_base > 0 && raw >= image_base {
        (raw - image_base) as u32
    } else {
        raw as u32
    }
}

fn parse_thunk_list(
    data: &[u8],
    sections: &[SectionInfo],
    thunk_rva: u32,
    is_pe64: bool,
    base_adjust: u64,
) -> Vec<String> {
    let Some(mut thunk_off) = rva_to_offset(thunk_rva, sections) else {
        return Vec::new();
    };
    let mut functions = Vec::new();
    let entry_size = if is_pe64 { 8 } else { 4 };
    let max_funcs = 4096;
    while functions.len() < max_funcs && thunk_off + entry_size <= data.len() {
        let raw = if is_pe64 {
            read_u64(data, thunk_off).unwrap_or(0)
        } else {
            u64::from(read_u32(data, thunk_off).unwrap_or(0))
        };
        thunk_off += entry_size;
        if raw == 0 {
            break;
        }
        let ordinal_flag = if is_pe64 { 1u64 << 63 } else { 1u64 << 31 };
        if (raw & ordinal_flag) != 0 {
            let ord = raw & 0xffff;
            functions.push(format!("ord{ord}"));
        } else {
            let hint_rva = to_rva(raw, base_adjust);
            if let Some(hint_off) = rva_to_offset(hint_rva, sections) {
                let func = read_cstr(data, hint_off + 2, 256);
                if !func.is_empty() {
                    functions.push(func);
                }
            }
        }
    }
    functions
}

fn parse_relocations(
    data: &[u8],
    sections: &[SectionInfo],
    dir: Option<DataDirectory>,
) -> RelocationSummary {
    let Some(dir) = dir else {
        return RelocationSummary::default();
    };
    if dir.rva == 0 || dir.size < 8 {
        return RelocationSummary::default();
    }
    let Some(start) = rva_to_offset(dir.rva, sections) else {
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
            parts.push(format!("{stem}.{}", func.to_ascii_lowercase()));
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
    dir: Option<DataDirectory>,
) -> ExportInfo {
    let Some(dir) = dir else {
        return ExportInfo::default();
    };
    if dir.rva == 0 {
        return ExportInfo::default();
    }
    let Some(off) = rva_to_offset(dir.rva, sections) else {
        return ExportInfo::default();
    };
    if off + 40 > data.len() {
        return ExportInfo::default();
    }

    let name_rva = read_u32(data, off + 12).unwrap_or(0);
    let num_funcs = read_u32(data, off + 20).unwrap_or(0) as usize;
    let num_names = read_u32(data, off + 24).unwrap_or(0) as usize;
    let names_rva = read_u32(data, off + 32).unwrap_or(0);

    let module_name = rva_to_offset(name_rva, sections).map(|o| read_cstr(data, o, 256));
    let mut names = Vec::new();
    if let Some(names_off) = rva_to_offset(names_rva, sections) {
        let cap = num_names.min(2048);
        for i in 0..cap {
            let ptr_off = names_off + i * 4;
            let Some(fn_rva) = read_u32(data, ptr_off) else {
                break;
            };
            if let Some(fn_off) = rva_to_offset(fn_rva, sections) {
                let s = read_cstr(data, fn_off, 256);
                if !s.is_empty() {
                    names.push(s);
                }
            }
        }
    }

    ExportInfo {
        module_name,
        total_exports: num_funcs.max(names.len()),
        names,
    }
}

fn parse_tls_callbacks(
    data: &[u8],
    sections: &[SectionInfo],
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
    let Some(tls_off) = rva_to_offset(dir.rva, sections) else {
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
    if cb_va < image_base {
        return Vec::new();
    }
    let cb_rva = (cb_va - image_base) as u32;
    let Some(mut cb_off) = rva_to_offset(cb_rva, sections) else {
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

fn parse_pdb_path(
    data: &[u8],
    sections: &[SectionInfo],
    dir: Option<DataDirectory>,
) -> Option<String> {
    let dir = dir?;
    if dir.rva == 0 || dir.size < 28 {
        return None;
    }
    let base_off = rva_to_offset(dir.rva, sections)?;
    let count = (dir.size as usize / 28).min(16);
    for i in 0..count {
        let off = base_off + i * 28;
        if off + 28 > data.len() {
            break;
        }
        let dbg_type = read_u32(data, off + 12)?;
        let size_of_data = read_u32(data, off + 16)? as usize;
        let ptr_raw = read_u32(data, off + 24)? as usize;
        if dbg_type == 2 && size_of_data > 24 && ptr_raw + 24 < data.len() {
            let slice = &data[ptr_raw..data.len().min(ptr_raw + size_of_data)];
            if slice.len() > 24 && &slice[0..4] == b"RSDS" {
                let path = read_cstr(slice, 24, 512);
                if !path.is_empty() {
                    return Some(path);
                }
            }
        }
    }
    None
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

fn rva_to_offset(rva: u32, sections: &[SectionInfo]) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_offset + delta) as usize);
            }
        }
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

fn parse_section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

fn read_cstr(data: &[u8], offset: usize, max_len: usize) -> String {
    if offset >= data.len() {
        return String::new();
    }
    let end = data.len().min(offset + max_len);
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
