use std::collections::BTreeMap;
use std::fmt::Write;

use serde::Serialize;

use crate::disasm::{
    build_entry_cfg, disassemble_arm64_with_symbols, disassemble_entry_with_symbols, DisasmInsn,
    EntryCfg,
};
use crate::entropy::{blake3_hex, encode_hex, sha256_hex, shannon_entropy};
use crate::strings::{extract_strings, StringTriage};

#[derive(Debug, Clone)]
pub enum ElfError {
    TooSmall,
    BadMagic,
    UnsupportedClass(u8),
    UnsupportedEndian(u8),
    Truncated(&'static str),
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooSmall => write!(f, "input too small to be an ELF binary"),
            Self::BadMagic => write!(f, "missing ELF magic (0x7f ELF)"),
            Self::UnsupportedClass(c) => write!(f, "unsupported ELF class {c}"),
            Self::UnsupportedEndian(e) => write!(f, "unsupported ELF endianness {e}"),
            Self::Truncated(ctx) => write!(f, "truncated ELF structure: {ctx}"),
        }
    }
}

impl std::error::Error for ElfError {}

#[derive(Debug, Clone, Serialize)]
pub struct ElfSegment {
    pub kind: String,
    pub flags: String,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfSection {
    pub name: String,
    pub kind: String,
    pub flags: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfSymbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub kind: String,
    pub binding: String,
    pub imported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfMitigations {
    pub pie: bool,
    pub nx: bool,
    pub relro: String,
    pub stack_canary: bool,
    pub fortify: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfReport {
    pub target: String,
    pub format: String,
    pub endian: String,
    pub elf_type: String,
    pub machine: String,
    pub file_size: usize,
    pub sha256: String,
    pub blake3: String,
    pub entry_point: u64,
    pub entry_point_hex: String,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub needed_libs: Vec<String>,
    pub mitigations: ElfMitigations,
    pub segments: Vec<ElfSegment>,
    pub sections: Vec<ElfSection>,
    pub symbols: Vec<ElfSymbol>,
    pub total_symbols: usize,
    pub entry_bytes_hex: String,
    pub entry_disasm: Vec<DisasmInsn>,
    pub entry_cfg: Option<EntryCfg>,
    pub strings: StringTriage,
}

fn r16(data: &[u8], off: usize, le: bool) -> Result<u16, ElfError> {
    let b: [u8; 2] = data
        .get(off..off + 2)
        .ok_or(ElfError::Truncated("u16"))?
        .try_into()
        .map_err(|_| ElfError::Truncated("u16"))?;
    Ok(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn r32(data: &[u8], off: usize, le: bool) -> Result<u32, ElfError> {
    let b: [u8; 4] = data
        .get(off..off + 4)
        .ok_or(ElfError::Truncated("u32"))?
        .try_into()
        .map_err(|_| ElfError::Truncated("u32"))?;
    Ok(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

fn r64(data: &[u8], off: usize, le: bool) -> Result<u64, ElfError> {
    let b: [u8; 8] = data
        .get(off..off + 8)
        .ok_or(ElfError::Truncated("u64"))?
        .try_into()
        .map_err(|_| ElfError::Truncated("u64"))?;
    Ok(if le {
        u64::from_le_bytes(b)
    } else {
        u64::from_be_bytes(b)
    })
}

fn read_cstr(table: &[u8], off: usize) -> String {
    if off >= table.len() {
        return String::new();
    }
    let slice = &table[off..];
    let end = slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(slice.len())
        .min(256);
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn elf_type_name(t: u16) -> String {
    match t {
        1 => "ET_REL".into(),
        2 => "ET_EXEC".into(),
        3 => "ET_DYN".into(),
        4 => "ET_CORE".into(),
        other => format!("0x{other:x}"),
    }
}

fn elf_machine_name(m: u16) -> String {
    match m {
        3 => "x86".into(),
        40 => "ARM".into(),
        62 => "x86_64".into(),
        183 => "AArch64".into(),
        243 => "RISC-V".into(),
        other => format!("0x{other:x}"),
    }
}

fn ph_type_name(t: u32) -> String {
    match t {
        0 => "PT_NULL".into(),
        1 => "PT_LOAD".into(),
        2 => "PT_DYNAMIC".into(),
        3 => "PT_INTERP".into(),
        4 => "PT_NOTE".into(),
        6 => "PT_PHDR".into(),
        7 => "PT_TLS".into(),
        0x6474_e550 => "PT_GNU_EH_FRAME".into(),
        0x6474_e551 => "PT_GNU_STACK".into(),
        0x6474_e552 => "PT_GNU_RELRO".into(),
        0x6474_e553 => "PT_GNU_PROPERTY".into(),
        other => format!("0x{other:x}"),
    }
}

fn sh_type_name(t: u32) -> String {
    match t {
        0 => "NULL".into(),
        1 => "PROGBITS".into(),
        2 => "SYMTAB".into(),
        3 => "STRTAB".into(),
        4 => "RELA".into(),
        5 => "HASH".into(),
        6 => "DYNAMIC".into(),
        7 => "NOTE".into(),
        8 => "NOBITS".into(),
        9 => "REL".into(),
        11 => "DYNSYM".into(),
        14 => "INIT_ARRAY".into(),
        15 => "FINI_ARRAY".into(),
        0x6fff_fff6 => "GNU_HASH".into(),
        other => format!("0x{other:x}"),
    }
}

fn ph_flags_str(flags: u32) -> String {
    let mut s = String::with_capacity(3);
    s.push(if (flags & 4) != 0 { 'R' } else { '-' });
    s.push(if (flags & 2) != 0 { 'W' } else { '-' });
    s.push(if (flags & 1) != 0 { 'X' } else { '-' });
    s
}

fn sh_flags_str(flags: u64) -> String {
    let mut s = String::with_capacity(4);
    if (flags & 2) != 0 {
        s.push('A');
    }
    if (flags & 1) != 0 {
        s.push('W');
    }
    if (flags & 4) != 0 {
        s.push('X');
    }
    if s.is_empty() {
        s.push('-');
    }
    s
}

fn vaddr_to_offset(segments: &[ElfSegment], vaddr: u64) -> Option<usize> {
    for seg in segments {
        if seg.kind == "PT_LOAD"
            && vaddr >= seg.vaddr
            && vaddr < seg.vaddr.saturating_add(seg.filesz)
        {
            let delta = vaddr - seg.vaddr;
            return usize::try_from(seg.offset.saturating_add(delta)).ok();
        }
    }
    None
}

pub fn is_elf(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"\x7fELF"
}

pub fn parse_elf(
    target: impl Into<String>,
    data: &[u8],
    min_str: usize,
) -> Result<ElfReport, ElfError> {
    if data.len() < 52 {
        return Err(ElfError::TooSmall);
    }
    if &data[0..4] != b"\x7fELF" {
        return Err(ElfError::BadMagic);
    }
    let class = data[4];
    let is_64 = match class {
        1 => false,
        2 => true,
        other => return Err(ElfError::UnsupportedClass(other)),
    };
    let le = match data[5] {
        1 => true,
        2 => false,
        other => return Err(ElfError::UnsupportedEndian(other)),
    };
    if is_64 && data.len() < 64 {
        return Err(ElfError::Truncated("ELF64 header"));
    }

    let e_type = r16(data, 16, le)?;
    let e_machine = r16(data, 18, le)?;
    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if is_64 {
        (
            r64(data, 24, le)?,
            r64(data, 32, le)?,
            r64(data, 40, le)?,
            r16(data, 54, le)? as usize,
            r16(data, 56, le)? as usize,
            r16(data, 58, le)? as usize,
            r16(data, 60, le)? as usize,
            r16(data, 62, le)? as usize,
        )
    } else {
        (
            u64::from(r32(data, 24, le)?),
            u64::from(r32(data, 28, le)?),
            u64::from(r32(data, 32, le)?),
            r16(data, 42, le)? as usize,
            r16(data, 44, le)? as usize,
            r16(data, 46, le)? as usize,
            r16(data, 48, le)? as usize,
            r16(data, 50, le)? as usize,
        )
    };

    let mut segments = Vec::new();
    let mut interpreter = None;
    let mut has_relro = false;
    let mut has_gnu_stack = false;
    let mut stack_executable = false;

    if phoff > 0 && phentsize >= if is_64 { 56 } else { 32 } {
        let ph_base = phoff as usize;
        for i in 0..phnum.min(256) {
            let Some(off) = ph_base.checked_add(i.saturating_mul(phentsize)) else {
                break;
            };
            if off + phentsize > data.len() {
                break;
            }
            let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 {
                (
                    r32(data, off, le)?,
                    r32(data, off + 4, le)?,
                    r64(data, off + 8, le)?,
                    r64(data, off + 16, le)?,
                    r64(data, off + 32, le)?,
                    r64(data, off + 40, le)?,
                )
            } else {
                (
                    r32(data, off, le)?,
                    r32(data, off + 24, le)?,
                    u64::from(r32(data, off + 4, le)?),
                    u64::from(r32(data, off + 8, le)?),
                    u64::from(r32(data, off + 16, le)?),
                    u64::from(r32(data, off + 20, le)?),
                )
            };
            if p_type == 3 {
                let s = p_offset as usize;
                let e = s.saturating_add(p_filesz as usize).min(data.len());
                if s < e {
                    interpreter = Some(read_cstr(&data[s..e], 0));
                }
            } else if p_type == 0x6474_e552 {
                has_relro = true;
            } else if p_type == 0x6474_e551 {
                has_gnu_stack = true;
                stack_executable = (p_flags & 1) != 0;
            }
            segments.push(ElfSegment {
                kind: ph_type_name(p_type),
                flags: ph_flags_str(p_flags),
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
            });
        }
    }

    struct RawSec {
        name_off: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
        sh_entsize: u64,
    }
    let mut raw_secs = Vec::new();
    if shoff > 0 && shentsize >= if is_64 { 64 } else { 40 } {
        let sh_base = shoff as usize;
        for i in 0..shnum.min(1024) {
            let Some(off) = sh_base.checked_add(i.saturating_mul(shentsize)) else {
                break;
            };
            if off + shentsize > data.len() {
                break;
            }
            let rs = if is_64 {
                RawSec {
                    name_off: r32(data, off, le)?,
                    sh_type: r32(data, off + 4, le)?,
                    sh_flags: r64(data, off + 8, le)?,
                    sh_addr: r64(data, off + 16, le)?,
                    sh_offset: r64(data, off + 24, le)?,
                    sh_size: r64(data, off + 32, le)?,
                    sh_link: r32(data, off + 40, le)?,
                    sh_entsize: r64(data, off + 56, le)?,
                }
            } else {
                RawSec {
                    name_off: r32(data, off, le)?,
                    sh_type: r32(data, off + 4, le)?,
                    sh_flags: u64::from(r32(data, off + 8, le)?),
                    sh_addr: u64::from(r32(data, off + 12, le)?),
                    sh_offset: u64::from(r32(data, off + 16, le)?),
                    sh_size: u64::from(r32(data, off + 20, le)?),
                    sh_link: r32(data, off + 24, le)?,
                    sh_entsize: u64::from(r32(data, off + 36, le)?),
                }
            };
            raw_secs.push(rs);
        }
    }

    let shstrtab: &[u8] = raw_secs
        .get(shstrndx)
        .and_then(|s| {
            let start = s.sh_offset as usize;
            let end = start.saturating_add(s.sh_size as usize).min(data.len());
            data.get(start..end)
        })
        .unwrap_or(&[]);

    let mut sections = Vec::with_capacity(raw_secs.len());
    let mut needed_libs = Vec::new();
    let mut soname = None;
    let mut bind_now = false;
    let mut df1_pie = false;
    let mut symbols = Vec::new();

    for rs in &raw_secs {
        let name = read_cstr(shstrtab, rs.name_off as usize);
        let ent = if rs.sh_type == 8 || rs.sh_size == 0 {
            0.0
        } else {
            let start = rs.sh_offset as usize;
            let end = start.saturating_add(rs.sh_size as usize).min(data.len());
            data.get(start..end).map(shannon_entropy).unwrap_or(0.0)
        };
        if rs.sh_type != 0 {
            sections.push(ElfSection {
                name,
                kind: sh_type_name(rs.sh_type),
                flags: sh_flags_str(rs.sh_flags),
                addr: rs.sh_addr,
                offset: rs.sh_offset,
                size: rs.sh_size,
                entropy: (ent * 1000.0).round() / 1000.0,
            });
        }

        if rs.sh_type == 6 {
            let dynstr = raw_secs
                .get(rs.sh_link as usize)
                .and_then(|ls| {
                    let s = ls.sh_offset as usize;
                    let e = s.saturating_add(ls.sh_size as usize).min(data.len());
                    data.get(s..e)
                })
                .unwrap_or(&[]);
            let step = if is_64 { 16usize } else { 8usize };
            let start = rs.sh_offset as usize;
            let end = start.saturating_add(rs.sh_size as usize).min(data.len());
            let mut cur = start;
            while cur + step <= end {
                let (tag, val) = if is_64 {
                    (
                        r64(data, cur, le).unwrap_or(0),
                        r64(data, cur + 8, le).unwrap_or(0),
                    )
                } else {
                    (
                        u64::from(r32(data, cur, le).unwrap_or(0)),
                        u64::from(r32(data, cur + 4, le).unwrap_or(0)),
                    )
                };
                cur += step;
                if tag == 0 {
                    break;
                }
                match tag {
                    1 => {
                        let lib = read_cstr(dynstr, val as usize);
                        if !lib.is_empty() && !needed_libs.contains(&lib) {
                            needed_libs.push(lib);
                        }
                    }
                    14 => {
                        let sn = read_cstr(dynstr, val as usize);
                        if !sn.is_empty() {
                            soname = Some(sn);
                        }
                    }
                    24 => bind_now = true,
                    30 if (val & 0x8) != 0 => bind_now = true,
                    0x6fff_fffb => {
                        if (val & 0x1) != 0 {
                            bind_now = true;
                        }
                        if (val & 0x0800_0000) != 0 {
                            df1_pie = true;
                        }
                    }
                    _ => {}
                }
            }
        }

        if rs.sh_type == 2 || rs.sh_type == 11 {
            let strtab = raw_secs
                .get(rs.sh_link as usize)
                .and_then(|ls| {
                    let s = ls.sh_offset as usize;
                    let e = s.saturating_add(ls.sh_size as usize).min(data.len());
                    data.get(s..e)
                })
                .unwrap_or(&[]);
            let esz = (rs.sh_entsize as usize).max(if is_64 { 24 } else { 16 });
            let start = rs.sh_offset as usize;
            let end = start.saturating_add(rs.sh_size as usize).min(data.len());
            let mut cur = start;
            while cur + esz <= end && symbols.len() < 4096 {
                let (st_name, st_info, st_shndx, st_value, st_size) = if is_64 {
                    (
                        r32(data, cur, le).unwrap_or(0),
                        data[cur + 4],
                        r16(data, cur + 6, le).unwrap_or(0),
                        r64(data, cur + 8, le).unwrap_or(0),
                        r64(data, cur + 16, le).unwrap_or(0),
                    )
                } else {
                    (
                        r32(data, cur, le).unwrap_or(0),
                        data[cur + 12],
                        r16(data, cur + 14, le).unwrap_or(0),
                        u64::from(r32(data, cur + 4, le).unwrap_or(0)),
                        u64::from(r32(data, cur + 8, le).unwrap_or(0)),
                    )
                };
                cur += esz;
                let sname = read_cstr(strtab, st_name as usize);
                if sname.is_empty() {
                    continue;
                }
                let kind = match st_info & 0xf {
                    1 => "OBJECT",
                    2 => "FUNC",
                    3 => "SECTION",
                    4 => "FILE",
                    _ => "NOTYPE",
                };
                let binding = match st_info >> 4 {
                    0 => "LOCAL",
                    1 => "GLOBAL",
                    2 => "WEAK",
                    _ => "OTHER",
                };
                symbols.push(ElfSymbol {
                    name: sname,
                    value: st_value,
                    size: st_size,
                    kind: kind.into(),
                    binding: binding.into(),
                    imported: st_shndx == 0,
                });
            }
        }
    }

    let stack_canary = symbols
        .iter()
        .any(|s| s.name.contains("__stack_chk_fail") || s.name.contains("__stack_chk_guard"));
    let fortify = symbols
        .iter()
        .any(|s| s.imported && s.name.ends_with("_chk"));
    let relro = if has_relro && bind_now {
        "full".into()
    } else if has_relro {
        "partial".into()
    } else {
        "none".into()
    };
    let mitigations = ElfMitigations {
        pie: e_type == 3 && (df1_pie || interpreter.is_some()),
        nx: !has_gnu_stack || !stack_executable,
        relro,
        stack_canary,
        fortify,
    };

    let mut sym_map: BTreeMap<u64, String> = BTreeMap::new();
    for s in &symbols {
        if s.value != 0 && !s.name.is_empty() {
            sym_map
                .entry(s.value)
                .or_insert_with(|| format!("fn:{}", s.name));
        }
    }

    let mut entry_bytes_hex = String::new();
    let mut entry_disasm = Vec::new();
    let mut entry_cfg = None;
    if entry != 0 {
        let ep_off = vaddr_to_offset(&segments, entry).or_else(|| {
            sections
                .iter()
                .find(|s| entry >= s.addr && entry < s.addr.saturating_add(s.size))
                .and_then(|s| usize::try_from(s.offset.saturating_add(entry - s.addr)).ok())
        });
        if let Some(off) = ep_off {
            if off < data.len() {
                let slice = &data[off..data.len().min(off + 256)];
                entry_bytes_hex = encode_hex(&slice[..slice.len().min(32)]);
                let empty = BTreeMap::new();
                entry_disasm = match e_machine {
                    62 => {
                        disassemble_entry_with_symbols(slice, 0, entry, true, 64, &empty, &sym_map)
                    }
                    3 => {
                        disassemble_entry_with_symbols(slice, 0, entry, false, 64, &empty, &sym_map)
                    }
                    183 => disassemble_arm64_with_symbols(slice, 0, entry, 64, &empty, &sym_map),
                    _ => Vec::new(),
                };
                entry_cfg = build_entry_cfg(&entry_disasm);
            }
        }
    }

    let total_symbols = symbols.len();
    let strings = extract_strings(data, min_str, false);

    Ok(ElfReport {
        target: target.into(),
        format: if is_64 {
            "ELF64".into()
        } else {
            "ELF32".into()
        },
        endian: if le { "LE".into() } else { "BE".into() },
        elf_type: elf_type_name(e_type),
        machine: elf_machine_name(e_machine),
        file_size: data.len(),
        sha256: sha256_hex(data),
        blake3: blake3_hex(data),
        entry_point: entry,
        entry_point_hex: format!("0x{entry:x}"),
        interpreter,
        soname,
        needed_libs,
        mitigations,
        segments,
        sections,
        symbols,
        total_symbols,
        entry_bytes_hex,
        entry_disasm,
        entry_cfg,
        strings,
    })
}

pub fn format_elf_text(rep: &ElfReport, show_disasm: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "pe-lens // {} [{}]", rep.target, rep.format);
    let _ = writeln!(
        out,
        "format={} ({})  type={}  arch={}  size={}B  entry={}",
        rep.format, rep.endian, rep.elf_type, rep.machine, rep.file_size, rep.entry_point_hex
    );
    let _ = writeln!(out, "sha256={}", rep.sha256);
    let _ = writeln!(out, "blake3={}", rep.blake3);
    if let Some(ref interp) = rep.interpreter {
        let _ = writeln!(out, "interpreter={interp}");
    }
    let _ = writeln!(
        out,
        "mitigations=[PIE:{} NX:{} RELRO:{} CANARY:{} FORTIFY:{}]",
        if rep.mitigations.pie { "yes" } else { "no" },
        if rep.mitigations.nx { "yes" } else { "no" },
        rep.mitigations.relro,
        if rep.mitigations.stack_canary {
            "yes"
        } else {
            "no"
        },
        if rep.mitigations.fortify { "yes" } else { "no" },
    );
    if !rep.needed_libs.is_empty() {
        let _ = writeln!(out, "needed={}", rep.needed_libs.join(", "));
    }
    let _ = writeln!(out, "\nSections ({}):", rep.sections.len());
    for s in rep.sections.iter().take(24) {
        let _ = writeln!(
            out,
            "  {:<18} {:<10} {:<4} addr=0x{:08x} size={:>8} ent={:.3}",
            s.name, s.kind, s.flags, s.addr, s.size, s.entropy
        );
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
