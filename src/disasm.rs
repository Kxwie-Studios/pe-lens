use std::collections::{BTreeMap, BTreeSet, VecDeque};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, OpKind,
    Register,
};
use serde::Serialize;

use crate::entropy::encode_hex;

#[derive(Debug, Clone, Serialize)]
pub struct DisasmInsn {
    pub va: u64,
    pub va_hex: String,
    pub rva: u32,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_target: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CfgBlock {
    pub id: usize,
    pub start_va: u64,
    pub start_rva: u32,
    pub end_va: u64,
    pub insn_count: usize,
    pub preview: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CfgEdge {
    pub from: usize,
    pub to: usize,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryCfg {
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JumpTableCandidate {
    pub jmp_va: String,
    pub jmp_rva: String,
    pub operands: String,
    pub table_va: Option<String>,
    pub kind: String,
}

fn new_intel_formatter() -> IntelFormatter {
    let mut fmt = IntelFormatter::new();
    let opts = fmt.options_mut();
    opts.set_hex_prefix("0x");
    opts.set_hex_suffix("");
    opts.set_uppercase_hex(false);
    opts.set_leading_zeros(false);
    opts.set_space_after_operand_separator(true);
    opts.set_small_hex_numbers_in_decimal(false);
    fmt
}

fn split_formatted_insn(text: &str) -> (String, String) {
    let mut trimmed = text.trim();
    if let Some(rest) = trimmed
        .strip_prefix("data16 ")
        .or_else(|| trimmed.strip_prefix("addr32 "))
    {
        trimmed = rest.trim();
    }
    let mut parts = trimmed.splitn(2, ' ');
    let first = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();
    if matches!(
        first,
        "rep" | "repe" | "repne" | "repz" | "repnz" | "lock" | "xacquire" | "xrelease"
    ) && !rest.is_empty()
    {
        let mut sub = rest.splitn(2, ' ');
        let second = sub.next().unwrap_or("");
        let ops = sub.next().unwrap_or("").trim();
        return (format!("{first} {second}"), ops.to_string());
    }
    (first.to_string(), rest.to_string())
}

fn resolve_target_note(
    target: u64,
    fallback_prefix: Option<&str>,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> Option<String> {
    if let Some(sym) = iat_map.get(&target) {
        return Some(format!("IAT -> {sym}"));
    }
    if let Some(sym) = sym_map.get(&target) {
        return Some(sym.clone());
    }
    fallback_prefix.map(|p| format!("{p} 0x{target:x}"))
}

#[allow(clippy::too_many_arguments)]
fn decode_iced_insn(
    insn: &Instruction,
    bytes: &[u8],
    offset: usize,
    rva: u32,
    is_64: bool,
    fmt: &mut IntelFormatter,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> DisasmInsn {
    let va = insn.ip();
    let len = insn.len().max(1);
    let end = offset.saturating_add(len).min(bytes.len());
    let raw = &bytes[offset..end];

    if insn.is_invalid() {
        let b = raw.first().copied().unwrap_or(0);
        return DisasmInsn {
            va,
            va_hex: format!("0x{va:x}"),
            rva,
            bytes_hex: format!("{b:02x}"),
            mnemonic: "db".into(),
            operands: format!("0x{b:02x}"),
            note: None,
            branch_target: None,
        };
    }

    let mut formatted = String::with_capacity(48);
    fmt.format(insn, &mut formatted);
    let (mnemonic, operands) = split_formatted_insn(&formatted);

    let branch_target = match insn.flow_control() {
        FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch | FlowControl::Call => {
            match insn.op0_kind() {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    Some(insn.near_branch_target())
                }
                _ => None,
            }
        }
        _ => None,
    };

    let mut note: Option<String> = match insn.code() {
        Code::Syscall | Code::Sysenter => Some("direct syscall".into()),
        Code::Ud2 => Some("illegal-insn trap".into()),
        Code::Rdtsc | Code::Rdtscp => Some("timing / anti-debug".into()),
        Code::Cpuid => Some("CPU feature / VM check".into()),
        Code::Int3 => Some("breakpoint".into()),
        _ => None,
    };

    if note.is_none() {
        if mnemonic.starts_with("aes") || mnemonic.starts_with("vaes") {
            note = Some("AES-NI instruction".into());
        } else if mnemonic.starts_with("sha") {
            note = Some("SHA-NI instruction".into());
        }
    }

    if note.is_none() {
        let seg = insn.segment_prefix();
        let disp = insn.memory_displacement64();
        if (!is_64 && seg == Register::FS && disp == 0x30)
            || (is_64 && seg == Register::GS && disp == 0x60)
        {
            note = Some("PEB access".into());
        } else if (!is_64 && seg == Register::FS && disp == 0x18)
            || (is_64 && seg == Register::GS && disp == 0x30)
        {
            note = Some("TEB access".into());
        }
    }

    if note.is_none() {
        if insn.is_ip_rel_memory_operand() {
            let target = insn.ip_rel_memory_address();
            let prefix = match insn.flow_control() {
                FlowControl::IndirectBranch | FlowControl::IndirectCall => {
                    Some("indirect IAT/RIP ->")
                }
                _ => Some("RIP-rel"),
            };
            note = resolve_target_note(target, prefix, iat_map, sym_map);
        } else if let Some(t) = branch_target {
            note = resolve_target_note(t, None, iat_map, sym_map);
        } else if !is_64
            && insn.memory_base() == Register::None
            && insn.memory_index() == Register::None
            && insn.memory_displacement64() != 0
        {
            let target = insn.memory_displacement64();
            note = resolve_target_note(target, None, iat_map, sym_map);
        } else if matches!(
            insn.flow_control(),
            FlowControl::IndirectBranch | FlowControl::IndirectCall
        ) {
            note = Some(
                if insn.flow_control() == FlowControl::IndirectCall {
                    "indirect call"
                } else {
                    "indirect branch"
                }
                .into(),
            );
        }
    }

    DisasmInsn {
        va,
        va_hex: format!("0x{va:x}"),
        rva,
        bytes_hex: encode_hex(raw),
        mnemonic,
        operands,
        note,
        branch_target,
    }
}

pub fn disassemble_entry(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    is_64: bool,
    max_insns: usize,
) -> Vec<DisasmInsn> {
    let empty = BTreeMap::new();
    disassemble_entry_with_symbols(
        bytes, entry_rva, image_base, is_64, max_insns, &empty, &empty,
    )
}

pub fn disassemble_entry_with_iat(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    is_64: bool,
    max_insns: usize,
    iat_map: &BTreeMap<u64, String>,
) -> Vec<DisasmInsn> {
    let empty = BTreeMap::new();
    disassemble_entry_with_symbols(
        bytes, entry_rva, image_base, is_64, max_insns, iat_map, &empty,
    )
}

pub fn disassemble_entry_with_symbols(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    is_64: bool,
    max_insns: usize,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> Vec<DisasmInsn> {
    let base_va = image_base.wrapping_add(u64::from(entry_rva));
    let mut decoder = Decoder::with_ip(
        if is_64 { 64 } else { 32 },
        bytes,
        base_va,
        DecoderOptions::NONE,
    );
    let mut fmt = new_intel_formatter();
    let mut out = Vec::with_capacity(max_insns.min(256));
    let mut insn = Instruction::default();

    while decoder.can_decode() && out.len() < max_insns {
        let pos = decoder.position();
        decoder.decode_out(&mut insn);
        let rva = entry_rva.saturating_add(pos as u32);
        out.push(decode_iced_insn(
            &insn, bytes, pos, rva, is_64, &mut fmt, iat_map, sym_map,
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn disassemble_recursive_cfg(
    section_bytes: &[u8],
    section_rva: u32,
    image_base: u64,
    start_off: usize,
    is_64: bool,
    max_insns: usize,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> (Vec<DisasmInsn>, Option<EntryCfg>, Vec<JumpTableCandidate>) {
    if start_off >= section_bytes.len() || max_insns == 0 {
        return (Vec::new(), None, Vec::new());
    }
    let sec_base_va = image_base.wrapping_add(u64::from(section_rva));
    let sec_end_va = sec_base_va.saturating_add(section_bytes.len() as u64);

    let mut fmt = new_intel_formatter();
    let mut decoded: BTreeMap<usize, DisasmInsn> = BTreeMap::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut queued: BTreeSet<usize> = BTreeSet::new();
    let mut jump_tables: Vec<JumpTableCandidate> = Vec::new();
    let mut last_rip_lea: Option<u64> = None;

    queue.push_back(start_off);
    queued.insert(start_off);

    while let Some(block_off) = queue.pop_front() {
        if decoded.len() >= max_insns || block_off >= section_bytes.len() {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            if is_64 { 64 } else { 32 },
            &section_bytes[block_off..],
            sec_base_va.wrapping_add(block_off as u64),
            DecoderOptions::NONE,
        );
        let mut insn = Instruction::default();
        while decoder.can_decode() && decoded.len() < max_insns {
            let rel = decoder.position();
            let cur_off = block_off + rel;
            if decoded.contains_key(&cur_off) {
                break;
            }
            decoder.decode_out(&mut insn);
            let rva = section_rva.saturating_add(cur_off as u32);
            let di = decode_iced_insn(
                &insn,
                section_bytes,
                cur_off,
                rva,
                is_64,
                &mut fmt,
                iat_map,
                sym_map,
            );

            if di.mnemonic == "lea" && insn.is_ip_rel_memory_operand() {
                last_rip_lea = Some(insn.ip_rel_memory_address());
            }

            let fc = insn.flow_control();
            if fc == FlowControl::IndirectBranch {
                let is_indexed =
                    insn.memory_index() != Register::None && insn.memory_index_scale() >= 4;
                let tbl_va = if is_indexed && insn.memory_displacement64() != 0 {
                    Some(format!("0x{:x}", insn.memory_displacement64()))
                } else {
                    last_rip_lea.map(|v| format!("0x{v:x}"))
                };
                let kind = if is_indexed {
                    "indexed-mem-jump-table"
                } else if last_rip_lea.is_some() {
                    "rip-table-register-jump"
                } else {
                    "indirect-branch"
                };
                jump_tables.push(JumpTableCandidate {
                    jmp_va: di.va_hex.clone(),
                    jmp_rva: format!("0x{rva:x}"),
                    operands: di.operands.clone(),
                    table_va: tbl_va,
                    kind: kind.into(),
                });
            }

            let target = di.branch_target;
            decoded.insert(cur_off, di);

            match fc {
                FlowControl::UnconditionalBranch => {
                    if let Some(t) = target {
                        if t >= sec_base_va && t < sec_end_va {
                            let toff = (t - sec_base_va) as usize;
                            if queued.insert(toff) {
                                queue.push_back(toff);
                            }
                        }
                    }
                    break;
                }
                FlowControl::ConditionalBranch => {
                    if let Some(t) = target {
                        if t >= sec_base_va && t < sec_end_va {
                            let toff = (t - sec_base_va) as usize;
                            if queued.insert(toff) {
                                queue.push_back(toff);
                            }
                        }
                    }
                    let next_off = cur_off.saturating_add(insn.len().max(1));
                    if next_off < section_bytes.len() && queued.insert(next_off) {
                        queue.push_back(next_off);
                    }
                    break;
                }
                FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
                | FlowControl::Interrupt => {
                    break;
                }
                _ => {}
            }
        }
    }

    let insns: Vec<DisasmInsn> = decoded.into_values().collect();
    let cfg = build_entry_cfg(&insns);
    (insns, cfg, jump_tables)
}

const A64_CC: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
const A64_SHIFT: [&str; 4] = ["lsl", "lsr", "asr", "ror"];

fn a64_reg(r: u32, sf: bool, sp_for_31: bool) -> String {
    if r == 31 {
        if sp_for_31 {
            if sf {
                "sp".into()
            } else {
                "wsp".into()
            }
        } else if sf {
            "xzr".into()
        } else {
            "wzr".into()
        }
    } else if sf {
        format!("x{r}")
    } else {
        format!("w{r}")
    }
}

fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((i64::from(val)) << shift) >> shift
}

fn format_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{:x}", v)
    }
}

pub fn disassemble_arm64(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    max_insns: usize,
    iat_map: &BTreeMap<u64, String>,
) -> Vec<DisasmInsn> {
    let empty = BTreeMap::new();
    disassemble_arm64_with_symbols(bytes, entry_rva, image_base, max_insns, iat_map, &empty)
}

pub fn disassemble_arm64_with_symbols(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    max_insns: usize,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> Vec<DisasmInsn> {
    let mut out = Vec::new();
    let mut adrp_pages: [Option<u64>; 32] = [None; 32];
    let mut pos = 0usize;

    while pos + 4 <= bytes.len() && out.len() < max_insns {
        let word = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let rva = entry_rva.saturating_add(pos as u32);
        let va = image_base.wrapping_add(u64::from(rva));
        let (mnemonic, operands, note, branch_target) =
            decode_arm64_word(word, va, &mut adrp_pages, iat_map, sym_map);
        out.push(DisasmInsn {
            va,
            va_hex: format!("0x{va:x}"),
            rva,
            bytes_hex: encode_hex(&bytes[pos..pos + 4]),
            mnemonic,
            operands,
            note,
            branch_target,
        });
        pos += 4;
    }
    out
}

fn decode_arm64_word(
    w: u32,
    va: u64,
    adrp_pages: &mut [Option<u64>; 32],
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> (String, String, Option<String>, Option<u64>) {
    match w {
        0xd503_201f => return ("nop".into(), String::new(), None, None),
        0xd65f_03c0 => return ("ret".into(), String::new(), None, None),
        0xd503_233f => {
            return (
                "paciasp".into(),
                String::new(),
                Some("PAC sign LR".into()),
                None,
            )
        }
        0xd503_237f => {
            return (
                "pacibsp".into(),
                String::new(),
                Some("PAC sign LR".into()),
                None,
            )
        }
        0xd503_23bf => {
            return (
                "autiasp".into(),
                String::new(),
                Some("PAC auth LR".into()),
                None,
            )
        }
        0xd503_23ff => {
            return (
                "autibsp".into(),
                String::new(),
                Some("PAC auth LR".into()),
                None,
            )
        }
        _ => {}
    }
    if (w & 0xffff_ff3f) == 0xd503_241f {
        let kind = match (w >> 6) & 3 {
            1 => "c",
            2 => "j",
            3 => "jc",
            _ => "",
        };
        return (
            "bti".into(),
            kind.into(),
            Some("branch target landing pad".into()),
            None,
        );
    }
    if (w & 0xffe0_001f) == 0xd420_0000 {
        let imm = (w >> 5) & 0xffff;
        return (
            "brk".into(),
            format!("#0x{imm:x}"),
            Some("breakpoint".into()),
            None,
        );
    }
    if (w & 0xffe0_001f) == 0xd400_0001 {
        let imm = (w >> 5) & 0xffff;
        return (
            "svc".into(),
            format!("#0x{imm:x}"),
            Some("direct syscall".into()),
            None,
        );
    }
    if (w & 0xffff_fc1f) == 0xd61f_0000 {
        let rn = (w >> 5) & 31;
        *adrp_pages = [None; 32];
        return (
            "br".into(),
            a64_reg(rn, true, false),
            Some("indirect branch".into()),
            None,
        );
    }
    if (w & 0xffff_fc1f) == 0xd63f_0000 {
        let rn = (w >> 5) & 31;
        for slot in adrp_pages.iter_mut().take(19) {
            *slot = None;
        }
        return (
            "blr".into(),
            a64_reg(rn, true, false),
            Some("indirect call".into()),
            None,
        );
    }
    if (w & 0x7c00_0000) == 0x1400_0000 {
        let is_bl = (w >> 31) != 0;
        let off = sign_extend(w & 0x03ff_ffff, 26) * 4;
        let target = va.wrapping_add(off as u64);
        if is_bl {
            for slot in adrp_pages.iter_mut().take(19) {
                *slot = None;
            }
        } else {
            *adrp_pages = [None; 32];
        }
        let note = resolve_target_note(target, None, iat_map, sym_map);
        return (
            if is_bl { "bl" } else { "b" }.into(),
            format!("0x{target:x}"),
            note,
            Some(target),
        );
    }
    if (w & 0xff00_0010) == 0x5400_0000 {
        let cond = (w & 0xf) as usize;
        let off = sign_extend((w >> 5) & 0x7ffff, 19) * 4;
        let target = va.wrapping_add(off as u64);
        *adrp_pages = [None; 32];
        return (
            format!("b.{}", A64_CC[cond]),
            format!("0x{target:x}"),
            None,
            Some(target),
        );
    }
    if (w & 0x7e00_0000) == 0x3400_0000 {
        let sf = (w >> 31) != 0;
        let nz = ((w >> 24) & 1) != 0;
        let rt = w & 31;
        let off = sign_extend((w >> 5) & 0x7ffff, 19) * 4;
        let target = va.wrapping_add(off as u64);
        *adrp_pages = [None; 32];
        return (
            if nz { "cbnz" } else { "cbz" }.into(),
            format!("{}, 0x{target:x}", a64_reg(rt, sf, false)),
            None,
            Some(target),
        );
    }
    if (w & 0x7e00_0000) == 0x3600_0000 {
        let b5 = (w >> 31) & 1;
        let nz = ((w >> 24) & 1) != 0;
        let b40 = (w >> 19) & 0x1f;
        let bit = (b5 << 5) | b40;
        let rt = w & 31;
        let off = sign_extend((w >> 5) & 0x3fff, 14) * 4;
        let target = va.wrapping_add(off as u64);
        *adrp_pages = [None; 32];
        return (
            if nz { "tbnz" } else { "tbz" }.into(),
            format!("{}, #{bit}, 0x{target:x}", a64_reg(rt, b5 != 0, false)),
            None,
            Some(target),
        );
    }
    if (w & 0x1f00_0000) == 0x1000_0000 {
        let is_adrp = (w >> 31) != 0;
        let rd = (w & 31) as usize;
        let immhi = (w >> 5) & 0x7ffff;
        let immlo = (w >> 29) & 3;
        let imm = sign_extend((immhi << 2) | immlo, 21);
        let target = if is_adrp {
            (va & !0xfff).wrapping_add((imm << 12) as u64)
        } else {
            va.wrapping_add(imm as u64)
        };
        if rd < 31 {
            adrp_pages[rd] = Some(target);
        }
        let note = if is_adrp {
            None
        } else {
            resolve_target_note(target, None, iat_map, sym_map)
        };
        return (
            if is_adrp { "adrp" } else { "adr" }.into(),
            format!("{}, 0x{target:x}", a64_reg(rd as u32, true, false)),
            note,
            None,
        );
    }
    if (w & 0x3b00_0000) == 0x1800_0000 {
        let opc = (w >> 30) & 3;
        let rt = w & 31;
        let off = sign_extend((w >> 5) & 0x7ffff, 19) * 4;
        let target = va.wrapping_add(off as u64);
        let (mnem, sf) = match opc {
            0 => ("ldr", false),
            1 => ("ldr", true),
            2 => ("ldrsw", true),
            _ => ("prfm", true),
        };
        if mnem != "prfm" && (rt as usize) < 31 {
            adrp_pages[rt as usize] = None;
        }
        let note = resolve_target_note(target, Some("lit ->"), iat_map, sym_map);
        return (
            mnem.into(),
            format!("{}, 0x{target:x}", a64_reg(rt, sf, false)),
            note,
            None,
        );
    }
    if (w & 0x1f00_0000) == 0x1100_0000 {
        let sf = (w >> 31) != 0;
        let sub = ((w >> 30) & 1) != 0;
        let sflag = ((w >> 29) & 1) != 0;
        let sh = ((w >> 22) & 1) != 0;
        let imm12 = ((w >> 10) & 0xfff) << if sh { 12 } else { 0 };
        let rn = (w >> 5) & 31;
        let rd = w & 31;
        if sflag && rd == 31 {
            return (
                if sub { "cmp" } else { "cmn" }.into(),
                format!("{}, #0x{imm12:x}", a64_reg(rn, sf, true)),
                None,
                None,
            );
        }
        let mnem = match (sub, sflag) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        let note = if !sub && !sflag && sf {
            adrp_pages[rn as usize].and_then(|pg| {
                let target = pg.wrapping_add(u64::from(imm12));
                resolve_target_note(target, Some("addr ->"), iat_map, sym_map)
            })
        } else {
            None
        };
        if (rd as usize) < 31 {
            adrp_pages[rd as usize] = None;
        }
        return (
            mnem.into(),
            format!(
                "{}, {}, #0x{imm12:x}",
                a64_reg(rd, sf, !sflag),
                a64_reg(rn, sf, true)
            ),
            note,
            None,
        );
    }
    if (w & 0x1f20_0000) == 0x0b00_0000 {
        let sf = (w >> 31) != 0;
        let sub = ((w >> 30) & 1) != 0;
        let sflag = ((w >> 29) & 1) != 0;
        let shift_t = ((w >> 22) & 3) as usize;
        if shift_t < 3 {
            let rm = (w >> 16) & 31;
            let imm6 = (w >> 10) & 0x3f;
            let rn = (w >> 5) & 31;
            let rd = w & 31;
            if (rd as usize) < 31 {
                adrp_pages[rd as usize] = None;
            }
            let sh_str = if imm6 > 0 {
                format!(", {} #{imm6}", A64_SHIFT[shift_t])
            } else {
                String::new()
            };
            if sflag && rd == 31 {
                return (
                    if sub { "cmp" } else { "cmn" }.into(),
                    format!(
                        "{}, {}{sh_str}",
                        a64_reg(rn, sf, false),
                        a64_reg(rm, sf, false)
                    ),
                    None,
                    None,
                );
            }
            let mnem = match (sub, sflag) {
                (false, false) => "add",
                (false, true) => "adds",
                (true, false) => "sub",
                (true, true) => "subs",
            };
            return (
                mnem.into(),
                format!(
                    "{}, {}, {}{sh_str}",
                    a64_reg(rd, sf, false),
                    a64_reg(rn, sf, false),
                    a64_reg(rm, sf, false)
                ),
                None,
                None,
            );
        }
    }
    if (w & 0x1f00_0000) == 0x0a00_0000 {
        let sf = (w >> 31) != 0;
        let opc = (w >> 29) & 3;
        let shift_t = ((w >> 22) & 3) as usize;
        let n_inv = ((w >> 21) & 1) != 0;
        let rm = (w >> 16) & 31;
        let imm6 = (w >> 10) & 0x3f;
        let rn = (w >> 5) & 31;
        let rd = w & 31;
        if opc == 1 && !n_inv && rn == 31 && shift_t == 0 && imm6 == 0 {
            if (rd as usize) < 31 {
                adrp_pages[rd as usize] = adrp_pages[rm as usize];
            }
            return (
                "mov".into(),
                format!("{}, {}", a64_reg(rd, sf, false), a64_reg(rm, sf, false)),
                None,
                None,
            );
        }
        if (rd as usize) < 31 {
            adrp_pages[rd as usize] = None;
        }
        let sh_str = if imm6 > 0 {
            format!(", {} #{imm6}", A64_SHIFT[shift_t])
        } else {
            String::new()
        };
        if opc == 1 && n_inv && rn == 31 {
            return (
                "mvn".into(),
                format!(
                    "{}, {}{sh_str}",
                    a64_reg(rd, sf, false),
                    a64_reg(rm, sf, false)
                ),
                None,
                None,
            );
        }
        if opc == 3 && !n_inv && rd == 31 {
            return (
                "tst".into(),
                format!(
                    "{}, {}{sh_str}",
                    a64_reg(rn, sf, false),
                    a64_reg(rm, sf, false)
                ),
                None,
                None,
            );
        }
        let mnem = match (opc, n_inv) {
            (0, false) => "and",
            (0, true) => "bic",
            (1, false) => "orr",
            (1, true) => "orn",
            (2, false) => "eor",
            (2, true) => "eon",
            (3, false) => "ands",
            _ => "bics",
        };
        return (
            mnem.into(),
            format!(
                "{}, {}, {}{sh_str}",
                a64_reg(rd, sf, false),
                a64_reg(rn, sf, false),
                a64_reg(rm, sf, false)
            ),
            None,
            None,
        );
    }
    if (w & 0x1f80_0000) == 0x1280_0000 {
        let sf = (w >> 31) != 0;
        let opc = (w >> 29) & 3;
        let hw = ((w >> 21) & 3) * 16;
        let imm16 = (w >> 5) & 0xffff;
        let rd = w & 31;
        let mnem = match opc {
            0 => "movn",
            2 => "movz",
            3 => "movk",
            _ => "mov?",
        };
        if (rd as usize) < 31 {
            adrp_pages[rd as usize] = None;
        }
        let shift = if hw > 0 {
            format!(", lsl #{hw}")
        } else {
            String::new()
        };
        return (
            mnem.into(),
            format!("{}, #0x{imm16:x}{shift}", a64_reg(rd, sf, false)),
            None,
            None,
        );
    }
    if (w & 0x3f00_0000) == 0x3900_0000 {
        let size = (w >> 30) & 3;
        let opc = (w >> 22) & 3;
        let imm12 = ((w >> 10) & 0xfff) << size;
        let rn = (w >> 5) & 31;
        let rt = w & 31;
        let is_load = opc != 0;
        let sf = (size == 3) || (opc == 2);
        let mnem = match (size, opc) {
            (0, 0) => "strb",
            (0, 1) => "ldrb",
            (0, 2) | (0, 3) => "ldrsb",
            (1, 0) => "strh",
            (1, 1) => "ldrh",
            (1, 2) | (1, 3) => "ldrsh",
            (2, 0) => "str",
            (2, 1) => "ldr",
            (2, 2) => "ldrsw",
            (3, 0) => "str",
            (3, 1) => "ldr",
            (3, 2) => "prfm",
            _ => "dw",
        };
        if mnem == "dw" {
            return ("dw".into(), format!("0x{w:08x}"), None, None);
        }
        let note = if is_load {
            adrp_pages[rn as usize].and_then(|pg| {
                let target = pg.wrapping_add(u64::from(imm12));
                resolve_target_note(target, Some("mem ->"), iat_map, sym_map)
            })
        } else {
            None
        };
        if is_load && mnem != "prfm" && (rt as usize) < 31 {
            adrp_pages[rt as usize] = None;
        }
        let off_str = if imm12 == 0 {
            format!("[{}]", a64_reg(rn, true, true))
        } else {
            format!("[{}, #0x{imm12:x}]", a64_reg(rn, true, true))
        };
        return (
            mnem.into(),
            format!("{}, {off_str}", a64_reg(rt, sf, false)),
            note,
            None,
        );
    }
    if (w & 0x3b20_0000) == 0x3800_0000 && matches!((w >> 10) & 3, 0 | 1 | 3) {
        let size = (w >> 30) & 3;
        let opc = (w >> 22) & 3;
        let mode = (w >> 10) & 3;
        let imm9 = sign_extend((w >> 12) & 0x1ff, 9);
        let rn = (w >> 5) & 31;
        let rt = w & 31;
        let is_load = opc != 0;
        let sf = (size == 3) || (opc == 2);
        let mnem = if mode == 0 {
            match (size, opc) {
                (0, 0) => "sturb",
                (0, 1) => "ldurb",
                (1, 0) => "sturh",
                (1, 1) => "ldurh",
                (2, 0) | (3, 0) => "stur",
                (2, 1) | (3, 1) => "ldur",
                (2, 2) => "ldursw",
                _ => "dw",
            }
        } else {
            match (size, opc) {
                (0, 0) => "strb",
                (0, 1) => "ldrb",
                (1, 0) => "strh",
                (1, 1) => "ldrh",
                (2, 0) | (3, 0) => "str",
                (2, 1) | (3, 1) => "ldr",
                (2, 2) => "ldrsw",
                _ => "dw",
            }
        };
        if mnem != "dw" {
            if is_load && (rt as usize) < 31 {
                adrp_pages[rt as usize] = None;
            }
            let addr = match mode {
                1 => format!(
                    "[{}], #{}",
                    a64_reg(rn, true, true),
                    format_signed_hex(imm9)
                ),
                3 => format!(
                    "[{}, #{}]!",
                    a64_reg(rn, true, true),
                    format_signed_hex(imm9)
                ),
                _ if imm9 == 0 => format!("[{}]", a64_reg(rn, true, true)),
                _ => format!(
                    "[{}, #{}]",
                    a64_reg(rn, true, true),
                    format_signed_hex(imm9)
                ),
            };
            return (
                mnem.into(),
                format!("{}, {addr}", a64_reg(rt, sf, false)),
                None,
                None,
            );
        }
    }
    if (w & 0x3e00_0000) == 0x2800_0000 {
        let sf = (w >> 31) != 0;
        let is_load = ((w >> 22) & 1) != 0;
        let mode = (w >> 23) & 3;
        let scale = if sf { 8 } else { 4 };
        let imm7 = sign_extend((w >> 15) & 0x7f, 7) * scale;
        let rt2 = (w >> 10) & 31;
        let rn = (w >> 5) & 31;
        let rt = w & 31;
        let mnem = if is_load { "ldp" } else { "stp" };
        let addr = match mode {
            1 => format!(
                "[{}], #{}",
                a64_reg(rn, true, true),
                format_signed_hex(imm7)
            ),
            3 => format!(
                "[{}, #{}]!",
                a64_reg(rn, true, true),
                format_signed_hex(imm7)
            ),
            _ if imm7 == 0 => format!("[{}]", a64_reg(rn, true, true)),
            _ => format!(
                "[{}, #{}]",
                a64_reg(rn, true, true),
                format_signed_hex(imm7)
            ),
        };
        return (
            mnem.into(),
            format!(
                "{}, {}, {addr}",
                a64_reg(rt, sf, false),
                a64_reg(rt2, sf, false)
            ),
            None,
            None,
        );
    }

    ("dw".into(), format!("0x{w:08x}"), None, None)
}

pub fn build_entry_cfg(insns: &[DisasmInsn]) -> Option<EntryCfg> {
    if insns.is_empty() {
        return None;
    }
    let va_to_idx: BTreeMap<u64, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.va, i))
        .collect();
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);

    for (idx, ins) in insns.iter().enumerate() {
        let is_uncond = matches!(
            ins.mnemonic.as_str(),
            "jmp" | "b" | "br" | "ret" | "ud2" | "int3" | "brk"
        );
        let is_cond = (ins.mnemonic.starts_with('j') && ins.mnemonic != "jmp")
            || ins.mnemonic.starts_with("b.")
            || matches!(ins.mnemonic.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz");
        if is_uncond || is_cond {
            if idx + 1 < insns.len() {
                leaders.insert(idx + 1);
            }
            if let Some(t) = ins.branch_target {
                if let Some(&t_idx) = va_to_idx.get(&t) {
                    leaders.insert(t_idx);
                }
            }
        }
    }

    let leader_list: Vec<usize> = leaders.into_iter().collect();
    let mut start_idx_to_block: BTreeMap<usize, usize> = BTreeMap::new();
    for (bid, &start_i) in leader_list.iter().enumerate() {
        start_idx_to_block.insert(start_i, bid);
    }

    let mut blocks = Vec::with_capacity(leader_list.len());
    let mut edges = Vec::new();

    for (bid, &start_i) in leader_list.iter().enumerate() {
        let end_i = leader_list
            .get(bid + 1)
            .copied()
            .unwrap_or(insns.len())
            .saturating_sub(1);
        let slice = &insns[start_i..=end_i];
        let preview: Vec<String> = slice
            .iter()
            .take(5)
            .map(|ins| {
                let mut s = if ins.operands.is_empty() {
                    ins.mnemonic.clone()
                } else {
                    format!("{} {}", ins.mnemonic, ins.operands)
                };
                if let Some(ref note) = ins.note {
                    if note.starts_with("IAT ->")
                        || note.starts_with("str:")
                        || note.starts_with("fn:")
                        || note.contains("PEB")
                        || note.contains("syscall")
                    {
                        s.push_str(&format!(" ; {note}"));
                    }
                }
                s
            })
            .collect();
        blocks.push(CfgBlock {
            id: bid,
            start_va: slice[0].va,
            start_rva: slice[0].rva,
            end_va: slice[slice.len() - 1].va,
            insn_count: slice.len(),
            preview,
        });

        let last = &slice[slice.len() - 1];
        let is_term = matches!(
            last.mnemonic.as_str(),
            "ret" | "ud2" | "int3" | "brk" | "br"
        );
        let is_uncond_jmp = matches!(last.mnemonic.as_str(), "jmp" | "b");
        let is_cond = (last.mnemonic.starts_with('j') && last.mnemonic != "jmp")
            || last.mnemonic.starts_with("b.")
            || matches!(last.mnemonic.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz");

        if is_uncond_jmp {
            if let Some(t) = last.branch_target {
                if let Some(&t_idx) = va_to_idx.get(&t) {
                    if let Some(&dst_bid) = start_idx_to_block.get(&t_idx) {
                        let kind = if t <= last.va { "backedge" } else { "jump" };
                        edges.push(CfgEdge {
                            from: bid,
                            to: dst_bid,
                            kind: kind.into(),
                        });
                    }
                }
            }
        } else if is_cond {
            if let Some(t) = last.branch_target {
                if let Some(&t_idx) = va_to_idx.get(&t) {
                    if let Some(&dst_bid) = start_idx_to_block.get(&t_idx) {
                        let kind = if t <= last.va {
                            "backedge"
                        } else {
                            "branch_taken"
                        };
                        edges.push(CfgEdge {
                            from: bid,
                            to: dst_bid,
                            kind: kind.into(),
                        });
                    }
                }
            }
            if bid + 1 < leader_list.len() {
                edges.push(CfgEdge {
                    from: bid,
                    to: bid + 1,
                    kind: "fallthrough".into(),
                });
            }
        } else if !is_term && bid + 1 < leader_list.len() {
            edges.push(CfgEdge {
                from: bid,
                to: bid + 1,
                kind: "fallthrough".into(),
            });
        }
    }

    Some(EntryCfg { blocks, edges })
}
