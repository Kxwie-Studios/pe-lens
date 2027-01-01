use std::collections::BTreeMap;
use std::fmt::Write;

use serde::Serialize;

use crate::disasm::{
    build_entry_cfg, disassemble_arm64_with_symbols, disassemble_entry_with_symbols, DisasmInsn,
    EntryCfg,
};
use crate::entropy::{blake3_hex, encode_hex, sha256_hex, shannon_entropy};
use crate::strings::{extract_strings, StringTriage};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;

#[derive(Debug, Clone)]
pub enum MachoError {
    TooSmall,
    BadMagic,
    UnsupportedSlice,
    Truncated(&'static str),
}

impl std::fmt::Display for MachoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "input too small to be a Mach-O binary"),
            Self::BadMagic => write!(f, "missing Mach-O 64 / Fat magic"),
            Self::UnsupportedSlice => write!(f, "fat binary contains no 64-bit Mach-O slice"),
            Self::Truncated(ctx) => write!(f, "truncated Mach-O structure: {ctx}"),
        }
    }
}

impl std::error::Error for MachoError {}

#[derive(Debug, Clone, Serialize)]
pub struct MachoFatArch {
    pub cpu: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoSection {
    pub segname: String,
    pub sectname: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub initprot: String,
    pub sections: Vec<MachoSection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoSymbol {
    pub name: String,
    pub addr: u64,
    pub external: bool,
    pub undefined: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoMitigations {
    pub pie: bool,
    pub nx_heap: bool,
    pub nx_stack: bool,
    pub code_signed: bool,
    pub stack_canary: bool,
    pub arc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoReport {
    pub target: String,
    pub format: String,
    pub cpu: String,
    pub filetype: String,
    pub file_size: usize,
    pub sha256: String,
    pub blake3: String,
    pub uuid: Option<String>,
    pub fat_slices: Vec<MachoFatArch>,
    pub entry_offset: Option<u64>,
    pub entry_va: Option<u64>,
    pub code_signature_size: u32,
    pub dylibs: Vec<String>,
    pub mitigations: MachoMitigations,
    pub segments: Vec<MachoSegment>,
    pub symbols: Vec<MachoSymbol>,
    pub total_symbols: usize,
    pub entry_bytes_hex: String,
    pub entry_disasm: Vec<DisasmInsn>,
    pub entry_cfg: Option<EntryCfg>,
    pub strings: StringTriage,
}

fn r32(d: &[u8], off: usize, le: bool) -> Result<u32, MachoError> {
    let b: [u8; 4] = d
        .get(off..off + 4)
        .ok_or(MachoError::Truncated("u32"))?
        .try_into()
        .map_err(|_| MachoError::Truncated("u32"))?;
    Ok(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn r64(d: &[u8], off: usize, le: bool) -> Result<u64, MachoError> {
    let b: [u8; 8] = d
        .get(off..off + 8)
        .ok_or(MachoError::Truncated("u64"))?
        .try_into()
        .map_err(|_| MachoError::Truncated("u64"))?;
    Ok(if le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    })
}

fn cpu_name(cputype: u32) -> String {
    match cputype {
        0x0100_0007 => "x86_64".into(),
        0x0100_000c => "arm64".into(),
        7 => "x86".into(),
        12 => "arm".into(),
        other => format!("0x{other:x}"),
    }
}

fn filetype_name(ft: u32) -> String {
    match ft {
        1 => "MH_OBJECT".into(),
        2 => "MH_EXECUTE".into(),
        6 => "MH_DYLIB".into(),
        7 => "MH_DYLINKER".into(),
        8 => "MH_BUNDLE".into(),
        other => format!("0x{other:x}"),
    }
}

fn prot_str(p: u32) -> String {
    let mut s = String::with_capacity(3);
    s.push(if (p & 1) != 0 { 'R' } else { '-' });
    s.push(if (p & 2) != 0 { 'W' } else { '-' });
    s.push(if (p & 4) != 0 { 'X' } else { '-' });
    s
}

fn fixed_str(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub fn is_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mb = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if m == MH_MAGIC_64 || m == MH_CIGAM_64 {
        return true;
    }
    if mb == FAT_MAGIC && data.len() >= 28 {
        let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        return (1..=16).contains(&nfat);
    }
    false
}

pub fn parse_macho(
    target: impl Into<String>,
    data: &[u8],
    min_str: usize,
) -> Result<MachoReport, MachoError> {
    if data.len() < 32 {
        return Err(MachoError::TooSmall);
    }
    let magic_le = r32(data, 0, true)?;
    let magic_be = r32(data, 0, false)?;

    let mut fat_slices = Vec::new();
    let slice: &[u8] = if magic_be == FAT_MAGIC || magic_le == FAT_CIGAM {
        let nfat = r32(data, 4, false)? as usize;
        if nfat == 0 || nfat > 32 || data.len() < 8 + nfat * 20 {
            return Err(MachoError::Truncated("fat_arch table"));
        }
        let mut chosen: Option<&[u8]> = None;
        for i in 0..nfat {
            let off = 8 + i * 20;
            let cputype = r32(data, off, false)?;
            let slice_off = r32(data, off + 8, false)?;
            let slice_sz = r32(data, off + 12, false)?;
            fat_slices.push(MachoFatArch {
                cpu: cpu_name(cputype),
                offset: slice_off,
                size: slice_sz,
            });
            let s = slice_off as usize;
            let e = s.saturating_add(slice_sz as usize);
            if chosen.is_none() && e <= data.len() && slice_sz >= 32 {
                let sm = r32(data, s, true).unwrap_or(0);
                if sm == MH_MAGIC_64 || sm == MH_CIGAM_64 {
                    chosen = Some(&data[s..e]);
                }
            }
        }
        chosen.ok_or(MachoError::UnsupportedSlice)?
    } else if magic_le == MH_MAGIC_64 || magic_le == MH_CIGAM_64 {
        data
    } else {
        return Err(MachoError::BadMagic);
    };

    let m = r32(slice, 0, true)?;
    let le = m == MH_MAGIC_64;
    if !le && m != MH_CIGAM_64 {
        return Err(MachoError::BadMagic);
    }
    let cputype = r32(slice, 4, le)?;
    let filetype = r32(slice, 12, le)?;
    let ncmds = r32(slice, 16, le)? as usize;
    let sizeofcmds = r32(slice, 20, le)? as usize;
    let flags = r32(slice, 24, le)?;

    let cmd_end = 32usize.saturating_add(sizeofcmds).min(slice.len());
    let mut cur = 32usize;
    let mut segments = Vec::new();
    let mut dylibs = Vec::new();
    let mut symbols = Vec::new();
    let mut entry_offset: Option<u64> = None;
    let mut uuid: Option<String> = None;
    let mut code_signature_size = 0u32;

    for _ in 0..ncmds.min(512) {
        if cur + 8 > cmd_end {
            break;
        }
        let cmd = r32(slice, cur, le)?;
        let cmdsize = r32(slice, cur + 4, le)? as usize;
        if cmdsize < 8 || cur + cmdsize > cmd_end {
            break;
        }
        match cmd {
            0x19 if cmdsize >= 72 => {
                let segname = fixed_str(&slice[cur + 8..cur + 24]);
                let vmaddr = r64(slice, cur + 24, le)?;
                let vmsize = r64(slice, cur + 32, le)?;
                let fileoff = r64(slice, cur + 40, le)?;
                let filesize = r64(slice, cur + 48, le)?;
                let initprot = r32(slice, cur + 60, le)?;
                let nsects = r32(slice, cur + 64, le)? as usize;
                let mut secs = Vec::new();
                let mut s_off = cur + 72;
                for _ in 0..nsects.min(256) {
                    if s_off + 80 > cur + cmdsize {
                        break;
                    }
                    let sectname = fixed_str(&slice[s_off..s_off + 16]);
                    let s_seg = fixed_str(&slice[s_off + 16..s_off + 32]);
                    let addr = r64(slice, s_off + 32, le)?;
                    let size = r64(slice, s_off + 40, le)?;
                    let offset = r32(slice, s_off + 48, le)?;
                    let ent = if offset > 0 && size > 0 {
                        let st = offset as usize;
                        let en = st.saturating_add(size as usize).min(slice.len());
                        slice.get(st..en).map(shannon_entropy).unwrap_or(0.0)
                    } else {
                        0.0
                    };
                    secs.push(MachoSection {
                        segname: s_seg,
                        sectname,
                        addr,
                        size,
                        offset,
                        entropy: (ent * 1000.0).round() / 1000.0,
                    });
                    s_off += 80;
                }
                segments.push(MachoSegment {
                    name: segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    initprot: prot_str(initprot),
                    sections: secs,
                });
            }
            0x0c | 0x8000_0018 | 0x8000_001f | 0x20 if cmdsize >= 24 => {
                let name_off = r32(slice, cur + 8, le)? as usize;
                if name_off < cmdsize {
                    let s = fixed_str(&slice[cur + name_off..cur + cmdsize]);
                    if !s.is_empty() && !dylibs.contains(&s) {
                        dylibs.push(s);
                    }
                }
            }
            0x8000_0028 if cmdsize >= 24 => {
                entry_offset = Some(r64(slice, cur + 8, le)?);
            }
            0x1b if cmdsize >= 24 => {
                let u = &slice[cur + 8..cur + 24];
                uuid = Some(format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                    u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                ));
            }
            0x1d if cmdsize >= 16 => {
                code_signature_size = r32(slice, cur + 12, le)?;
            }
            0x02 if cmdsize >= 24 => {
                let symoff = r32(slice, cur + 8, le)? as usize;
                let nsyms = r32(slice, cur + 12, le)? as usize;
                let stroff = r32(slice, cur + 16, le)? as usize;
                let strsize = r32(slice, cur + 20, le)? as usize;
                let strtab = slice
                    .get(stroff..stroff.saturating_add(strsize).min(slice.len()))
                    .unwrap_or(&[]);
                for i in 0..nsyms.min(4096) {
                    let eoff = symoff.saturating_add(i * 16);
                    if eoff + 16 > slice.len() {
                        break;
                    }
                    let n_strx = r32(slice, eoff, le).unwrap_or(0) as usize;
                    let n_type = slice[eoff + 4];
                    let n_value = r64(slice, eoff + 8, le).unwrap_or(0);
                    if n_strx >= strtab.len() {
                        continue;
                    }
                    let name = fixed_str(&strtab[n_strx..strtab.len().min(n_strx + 256)]);
                    if name.is_empty() {
                        continue;
                    }
                    symbols.push(MachoSymbol {
                        name,
                        addr: n_value,
                        external: (n_type & 0x01) != 0,
                        undefined: (n_type & 0x0e) == 0,
                    });
                }
            }
            _ => {}
        }
        cur += cmdsize;
    }

    let text_vmaddr = segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map(|s| s.vmaddr)
        .unwrap_or(0x1_0000_0000);
    let entry_va = entry_offset.map(|eo| text_vmaddr.saturating_add(eo));

    let mut sym_map: BTreeMap<u64, String> = BTreeMap::new();
    for s in &symbols {
        if s.addr != 0 {
            sym_map
                .entry(s.addr)
                .or_insert_with(|| format!("fn:{}", s.name));
        }
    }

    let mut entry_bytes_hex = String::new();
    let mut entry_disasm = Vec::new();
    let mut entry_cfg = None;
    let dis_target = entry_offset
        .map(|eo| (eo as usize, text_vmaddr.saturating_add(eo)))
        .or_else(|| {
            segments.iter().find_map(|seg| {
                seg.sections
                    .iter()
                    .find(|s| s.sectname == "__text" && s.offset > 0)
                    .map(|s| (s.offset as usize, s.addr))
            })
        });
    if let Some((off, va)) = dis_target {
        if off < slice.len() {
            let code = &slice[off..slice.len().min(off + 256)];
            entry_bytes_hex = encode_hex(&code[..code.len().min(32)]);
            let empty = BTreeMap::new();
            entry_disasm = match cputype {
                0x0100_0007 => {
                    disassemble_entry_with_symbols(code, 0, va, true, 64, &empty, &sym_map)
                }
                0x0100_000c => disassemble_arm64_with_symbols(code, 0, va, 64, &empty, &sym_map),
                _ => Vec::new(),
            };
            entry_cfg = build_entry_cfg(&entry_disasm);
        }
    }

    let mitigations = MachoMitigations {
        pie: (flags & 0x0020_0000) != 0,
        nx_heap: (flags & 0x0100_0000) != 0,
        nx_stack: (flags & 0x0002_0000) == 0,
        code_signed: code_signature_size > 0,
        stack_canary: symbols.iter().any(|s| s.name.contains("stack_chk_fail")),
        arc: symbols.iter().any(|s| s.name.contains("objc_release")),
    };

    let total_symbols = symbols.len();
    let strings = extract_strings(data, min_str, false);

    Ok(MachoReport {
        target: target.into(),
        format: if fat_slices.is_empty() {
            "Mach-O 64".into()
        } else {
            "Mach-O Universal".into()
        },
        cpu: cpu_name(cputype),
        filetype: filetype_name(filetype),
        file_size: data.len(),
        sha256: sha256_hex(data),
        blake3: blake3_hex(data),
        uuid,
        fat_slices,
        entry_offset,
        entry_va,
        code_signature_size,
        dylibs,
        mitigations,
        segments,
        symbols,
        total_symbols,
        entry_bytes_hex,
        entry_disasm,
        entry_cfg,
        strings,
    })
}

pub fn format_macho_text(rep: &MachoReport, show_disasm: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "pe-lens // {} [{}]", rep.target, rep.format);
    let _ = writeln!(
        out,
        "format={}  cpu={}  type={}  size={}B  entry={}",
        rep.format,
        rep.cpu,
        rep.filetype,
        rep.file_size,
        rep.entry_va
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_else(|| "none".into())
    );
    let _ = writeln!(out, "sha256={}", rep.sha256);
    let _ = writeln!(out, "blake3={}", rep.blake3);
    if let Some(ref u) = rep.uuid {
        let _ = writeln!(out, "uuid={u}");
    }
    let _ = writeln!(
        out,
        "mitigations=[PIE:{} NX_HEAP:{} NX_STACK:{} SIGNED:{} CANARY:{} ARC:{}]",
        if rep.mitigations.pie { "yes" } else { "no" },
        if rep.mitigations.nx_heap { "yes" } else { "no" },
        if rep.mitigations.nx_stack {
            "yes"
        } else {
            "no"
        },
        if rep.mitigations.code_signed {
            "yes"
        } else {
            "no"
        },
        if rep.mitigations.stack_canary {
            "yes"
        } else {
            "no"
        },
        if rep.mitigations.arc { "yes" } else { "no" },
    );
    if !rep.dylibs.is_empty() {
        let _ = writeln!(
            out,
            "dylibs ({}): {}",
            rep.dylibs.len(),
            rep.dylibs
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(out, "\nSegments ({}):", rep.segments.len());
    for seg in &rep.segments {
        let _ = writeln!(
            out,
            "  {:<16} {:<4} vmaddr=0x{:x} vmsize=0x{:x} sections={}",
            seg.name,
            seg.initprot,
            seg.vmaddr,
            seg.vmsize,
            seg.sections.len()
        );
        for sec in &seg.sections {
            let _ = writeln!(
                out,
                "    {:<16} addr=0x{:x} size={:>8} ent={:.3}",
                sec.sectname, sec.addr, sec.size, sec.entropy
            );
        }
    }
    if show_disasm && !rep.entry_disasm.is_empty() {
        let _ = writeln!(
            out,
            "\nEntry disassembly ({} insns):",
            rep.entry_disasm.len()
        );
        for ins in rep.entry_disasm.iter().take(48) {
            let note = ins
                .note
                .as_deref()
                .map(|n| format!("  ; {n}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {}  {:<16} {:<10} {}{}",
                ins.va_hex, ins.bytes_hex, ins.mnemonic, ins.operands, note
            );
        }
    }
    out
}
