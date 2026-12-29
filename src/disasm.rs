use std::collections::{BTreeMap, BTreeSet};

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

const REGS64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];
const REGS32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
];
const REGS16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const REGS8: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];
const REGS8_NOREX: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];

const CC: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g",
];
const ALU_OPS: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT_OPS: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];

#[derive(Default, Clone, Copy)]
struct Prefixes {
    op_size: bool,
    addr_size: bool,
    lock: bool,
    seg: Option<&'static str>,
    rep_f2: bool,
    rep_f3: bool,
    rex: bool,
    rex_w: bool,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
}

struct ModRmDecoded {
    reg: usize,
    rm_str: String,
    rip_disp: Option<i32>,
    abs_addr32: Option<u32>,
    mem_disp: Option<i64>,
    is_disp_only: bool,
    is_mem: bool,
    len: usize,
}

pub fn disassemble_entry(
    bytes: &[u8],
    entry_rva: u32,
    image_base: u64,
    is_64: bool,
    max_insns: usize,
) -> Vec<DisasmInsn> {
    let empty = BTreeMap::new();
    disassemble_entry_with_symbols(bytes, entry_rva, image_base, is_64, max_insns, &empty, &empty)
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
    disassemble_entry_with_symbols(bytes, entry_rva, image_base, is_64, max_insns, iat_map, &empty)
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
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() && out.len() < max_insns {
        let start = pos;
        let rva = entry_rva.saturating_add(start as u32);
        let va = image_base.wrapping_add(u64::from(rva));

        if let Some((len, mnemonic, operands, note, branch_target)) =
            decode_one(&bytes[start..], va, is_64, iat_map, sym_map)
        {
            let actual_len = len.max(1).min(bytes.len() - start);
            out.push(DisasmInsn {
                va,
                va_hex: format!("0x{va:x}"),
                rva,
                bytes_hex: encode_hex(&bytes[start..start + actual_len]),
                mnemonic,
                operands,
                note,
                branch_target,
            });
            pos += actual_len;
        } else {
            out.push(DisasmInsn {
                va,
                va_hex: format!("0x{va:x}"),
                rva,
                bytes_hex: format!("{:02x}", bytes[start]),
                mnemonic: "db".into(),
                operands: format!("0x{:02x}", bytes[start]),
                note: None,
                branch_target: None,
            });
            pos += 1;
        }
    }

    out
}

const A64_CC: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];
const A64_SHIFT: [&str; 4] = ["lsl", "lsr", "asr", "ror"];

fn a64_reg(r: u32, sf: bool, sp_for_31: bool) -> String {
    if r == 31 {
        if sp_for_31 {
            if sf { "sp".into() } else { "wsp".into() }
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
        0xd503_233f => return ("paciasp".into(), String::new(), Some("PAC sign LR".into()), None),
        0xd503_237f => return ("pacibsp".into(), String::new(), Some("PAC sign LR".into()), None),
        0xd503_23bf => return ("autiasp".into(), String::new(), Some("PAC auth LR".into()), None),
        0xd503_23ff => return ("autibsp".into(), String::new(), Some("PAC auth LR".into()), None),
        _ => {}
    }
    if (w & 0xffff_ff3f) == 0xd503_241f {
        let kind = match (w >> 6) & 3 {
            1 => "c",
            2 => "j",
            3 => "jc",
            _ => "",
        };
        return ("bti".into(), kind.into(), Some("branch target landing pad".into()), None);
    }
    if (w & 0xffe0_001f) == 0xd420_0000 {
        let imm = (w >> 5) & 0xffff;
        return ("brk".into(), format!("#0x{imm:x}"), Some("breakpoint".into()), None);
    }
    if (w & 0xffe0_001f) == 0xd400_0001 {
        let imm = (w >> 5) & 0xffff;
        return ("svc".into(), format!("#0x{imm:x}"), Some("direct syscall".into()), None);
    }
    if (w & 0xffff_fc1f) == 0xd61f_0000 {
        let rn = (w >> 5) & 31;
        *adrp_pages = [None; 32];
        return ("br".into(), a64_reg(rn, true, false), Some("indirect branch".into()), None);
    }
    if (w & 0xffff_fc1f) == 0xd63f_0000 {
        let rn = (w >> 5) & 31;
        for slot in adrp_pages.iter_mut().take(19) {
            *slot = None;
        }
        return ("blr".into(), a64_reg(rn, true, false), Some("indirect call".into()), None);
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
                    format!("{}, {}{sh_str}", a64_reg(rn, sf, false), a64_reg(rm, sf, false)),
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
                format!("{}, {}{sh_str}", a64_reg(rd, sf, false), a64_reg(rm, sf, false)),
                None,
                None,
            );
        }
        if opc == 3 && !n_inv && rd == 31 {
            return (
                "tst".into(),
                format!("{}, {}{sh_str}", a64_reg(rn, sf, false), a64_reg(rm, sf, false)),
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
        let shift = if hw > 0 { format!(", lsl #{hw}") } else { String::new() };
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
                1 => format!("[{}], #{}", a64_reg(rn, true, true), format_signed_hex(imm9)),
                3 => format!("[{}, #{}]!", a64_reg(rn, true, true), format_signed_hex(imm9)),
                _ if imm9 == 0 => format!("[{}]", a64_reg(rn, true, true)),
                _ => format!("[{}, #{}]", a64_reg(rn, true, true), format_signed_hex(imm9)),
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
            1 => format!("[{}], #{}", a64_reg(rn, true, true), format_signed_hex(imm7)),
            3 => format!("[{}, #{}]!", a64_reg(rn, true, true), format_signed_hex(imm7)),
            _ if imm7 == 0 => format!("[{}]", a64_reg(rn, true, true)),
            _ => format!("[{}, #{}]", a64_reg(rn, true, true), format_signed_hex(imm7)),
        };
        return (
            mnem.into(),
            format!("{}, {}, {addr}", a64_reg(rt, sf, false), a64_reg(rt2, sf, false)),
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
    let va_to_idx: BTreeMap<u64, usize> = insns.iter().enumerate().map(|(i, ins)| (ins.va, i)).collect();
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);

    for (idx, ins) in insns.iter().enumerate() {
        let is_uncond = matches!(ins.mnemonic.as_str(), "jmp" | "b" | "br" | "ret" | "ud2" | "int3" | "brk");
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
        let is_term = matches!(last.mnemonic.as_str(), "ret" | "ud2" | "int3" | "brk" | "br");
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
                        let kind = if t <= last.va { "backedge" } else { "branch_taken" };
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

fn reg_name(idx: usize, size: u8, has_rex: bool) -> &'static str {
    match size {
        8 => REGS64[idx & 15],
        4 => REGS32[idx & 15],
        2 => REGS16[idx & 15],
        _ => {
            if has_rex {
                REGS8[idx & 15]
            } else {
                REGS8_NOREX[idx & 7]
            }
        }
    }
}

fn ptr_prefix(size: u8) -> &'static str {
    match size {
        1 => "byte ptr ",
        2 => "word ptr ",
        4 => "dword ptr ",
        8 => "qword ptr ",
        16 => "xmmword ptr ",
        _ => "",
    }
}

fn format_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{:x}", v)
    }
}

fn decode_modrm(slice: &[u8], pref: Prefixes, op_size: u8, is_64: bool) -> Option<ModRmDecoded> {
    let modrm = *slice.first()?;
    let modu = modrm >> 6;
    let reg = ((modrm >> 3) & 7) as usize | if pref.rex_r { 8 } else { 0 };
    let rm_low = (modrm & 7) as usize;
    let rm = rm_low | if pref.rex_b { 8 } else { 0 };
    let mut off = 1usize;

    if modu == 3 {
        let rm_str = if op_size == 16 {
            format!("xmm{}", rm & 15)
        } else {
            reg_name(rm, op_size, pref.rex).to_string()
        };
        return Some(ModRmDecoded {
            reg,
            rm_str,
            rip_disp: None,
            abs_addr32: None,
            mem_disp: None,
            is_disp_only: false,
            is_mem: false,
            len: off,
        });
    }

    let addr_regs = if is_64 && !pref.addr_size { &REGS64 } else { &REGS32 };
    let seg_prefix = pref.seg.map(|s| format!("{s}:")).unwrap_or_default();
    let size_lbl = ptr_prefix(op_size);
    let mut rip_disp = None;
    let mut abs_addr32 = None;
    let mut mem_disp = None;
    let mut is_disp_only = false;

    let inner = if rm_low == 4 {
        let sib = *slice.get(off)?;
        off += 1;
        let scale = 1u8 << (sib >> 6);
        let idx_low = ((sib >> 3) & 7) as usize;
        let idx = idx_low | if pref.rex_x { 8 } else { 0 };
        let base_low = (sib & 7) as usize;
        let base = base_low | if pref.rex_b { 8 } else { 0 };

        let mut expr = String::new();
        let disp_only = modu == 0 && base_low == 5;
        if !disp_only {
            expr.push_str(addr_regs[base]);
        }
        if idx != 4 {
            if !expr.is_empty() {
                expr.push('+');
            }
            expr.push_str(addr_regs[idx]);
            if scale > 1 {
                expr.push_str(&format!("*{scale}"));
            }
        }
        let disp: Option<i64> = if disp_only || modu == 2 {
            let b = slice.get(off..off + 4)?;
            off += 4;
            let raw_d = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if disp_only && idx == 4 {
                is_disp_only = true;
                abs_addr32 = Some(raw_d as u32);
            }
            Some(i64::from(raw_d))
        } else if modu == 1 {
            let d = *slice.get(off)? as i8;
            off += 1;
            Some(i64::from(d))
        } else {
            None
        };
        mem_disp = disp;
        if let Some(d) = disp {
            if expr.is_empty() {
                expr = format!("0x{:x}", d as u32);
            } else if d > 0 {
                expr.push_str(&format!("+0x{:x}", d));
            } else if d < 0 {
                expr.push_str(&format!("-0x{:x}", d.unsigned_abs()));
            }
        }
        expr
    } else if modu == 0 && rm_low == 5 {
        let b = slice.get(off..off + 4)?;
        off += 4;
        let d = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        mem_disp = Some(i64::from(d));
        if is_64 {
            rip_disp = Some(d);
            if d >= 0 {
                format!("rip+0x{:x}", d)
            } else {
                format!("rip-0x{:x}", i64::from(d).unsigned_abs())
            }
        } else {
            is_disp_only = true;
            abs_addr32 = Some(d as u32);
            format!("0x{:x}", d as u32)
        }
    } else {
        let mut expr = addr_regs[rm].to_string();
        if modu == 1 {
            let d = *slice.get(off)? as i8;
            off += 1;
            mem_disp = Some(i64::from(d));
            if d > 0 {
                expr.push_str(&format!("+0x{:x}", d));
            } else if d < 0 {
                expr.push_str(&format!("-0x{:x}", i32::from(d).unsigned_abs()));
            }
        } else if modu == 2 {
            let b = slice.get(off..off + 4)?;
            off += 4;
            let d = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            mem_disp = Some(i64::from(d));
            if d > 0 {
                expr.push_str(&format!("+0x{:x}", d));
            } else if d < 0 {
                expr.push_str(&format!("-0x{:x}", i64::from(d).unsigned_abs()));
            }
        }
        expr
    };

    Some(ModRmDecoded {
        reg,
        rm_str: format!("{size_lbl}{seg_prefix}[{inner}]"),
        rip_disp,
        abs_addr32,
        mem_disp,
        is_disp_only,
        is_mem: true,
        len: off,
    })
}

fn peb_teb_note(pref: Prefixes, m: &ModRmDecoded, is_64: bool) -> Option<String> {
    if !m.is_mem || !m.is_disp_only {
        return None;
    }
    match (is_64, pref.seg, m.mem_disp) {
        (true, Some("gs"), Some(0x60)) | (false, Some("fs"), Some(0x30)) => Some("PEB access".into()),
        (true, Some("gs"), Some(0x30)) | (false, Some("fs"), Some(0x18)) => Some("TEB access".into()),
        _ => None,
    }
}

fn rip_or_iat_note(
    va: u64,
    total_len: usize,
    m: &ModRmDecoded,
    label: &str,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> Option<String> {
    if let Some(d) = m.rip_disp {
        let target = va
            .wrapping_add(total_len as u64)
            .wrapping_add(i64::from(d) as u64);
        return resolve_target_note(target, Some(label), iat_map, sym_map);
    }
    if let Some(abs) = m.abs_addr32 {
        return resolve_target_note(u64::from(abs), None, iat_map, sym_map);
    }
    None
}

fn read_i32(slice: &[u8], off: usize) -> Option<i32> {
    let b = slice.get(off..off + 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(slice: &[u8], off: usize) -> Option<u16> {
    let b = slice.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u64(slice: &[u8], off: usize) -> Option<u64> {
    let b = slice.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn string_op_mnemonic(base: &str, sz: u8, pref: Prefixes, is_cmp_or_scas: bool) -> String {
    let suffix = match sz {
        1 => "b",
        2 => "w",
        8 => "q",
        _ => "d",
    };
    let rep = if pref.rep_f3 {
        if is_cmp_or_scas { "repe " } else { "rep " }
    } else if pref.rep_f2 {
        if is_cmp_or_scas { "repne " } else { "rep " }
    } else {
        ""
    };
    format!("{rep}{base}{suffix}")
}

type DecodedX86 = (usize, String, String, Option<String>, Option<u64>);

fn decode_one(
    slice: &[u8],
    va: u64,
    is_64: bool,
    iat_map: &BTreeMap<u64, String>,
    sym_map: &BTreeMap<u64, String>,
) -> Option<DecodedX86> {
    if slice.len() >= 4 && slice[0] == 0xf3 && slice[1] == 0x0f && slice[2] == 0x1e {
        if slice[3] == 0xfa {
            return Some((4, "endbr64".into(), String::new(), Some("CET indirect branch target".into()), None));
        }
        if slice[3] == 0xfb {
            return Some((4, "endbr32".into(), String::new(), Some("CET indirect branch target".into()), None));
        }
    }

    let mut pref = Prefixes::default();
    let mut off = 0usize;
    while off < slice.len() && off < 4 {
        match slice[off] {
            0x66 => pref.op_size = true,
            0x67 => pref.addr_size = true,
            0xf0 => pref.lock = true,
            0xf2 => pref.rep_f2 = true,
            0xf3 => pref.rep_f3 = true,
            0x26 => pref.seg = Some("es"),
            0x2e => pref.seg = Some("cs"),
            0x36 => pref.seg = Some("ss"),
            0x3e => pref.seg = Some("ds"),
            0x64 => pref.seg = Some("fs"),
            0x65 => pref.seg = Some("gs"),
            _ => break,
        }
        off += 1;
    }

    if is_64 && off < slice.len() && (0x40..=0x4f).contains(&slice[off]) {
        let rex = slice[off];
        pref.rex = true;
        pref.rex_w = (rex & 0x08) != 0;
        pref.rex_r = (rex & 0x04) != 0;
        pref.rex_x = (rex & 0x02) != 0;
        pref.rex_b = (rex & 0x01) != 0;
        off += 1;
    }

    let op = *slice.get(off)?;
    off += 1;

    let def_op_size: u8 = if pref.rex_w {
        8
    } else if pref.op_size {
        2
    } else {
        4
    };
    let stack_size: u8 = if is_64 {
        if pref.op_size { 2 } else { 8 }
    } else if pref.op_size {
        2
    } else {
        4
    };

    match op {
        0x90 => {
            if pref.rex_b {
                let r = reg_name(8, def_op_size, true);
                let acc = reg_name(0, def_op_size, true);
                Some((off, "xchg".into(), format!("{r}, {acc}"), None, None))
            } else if pref.rep_f3 {
                Some((off, "pause".into(), String::new(), None, None))
            } else {
                Some((off, "nop".into(), String::new(), None, None))
            }
        }
        0x91..=0x97 => {
            let r = (op - 0x90) as usize | if pref.rex_b { 8 } else { 0 };
            let reg = reg_name(r, def_op_size, pref.rex);
            let acc = reg_name(0, def_op_size, pref.rex);
            Some((off, "xchg".into(), format!("{reg}, {acc}"), None, None))
        }
        0x40..=0x47 if !is_64 => {
            let r = (op - 0x40) as usize;
            Some((off, "inc".into(), reg_name(r, def_op_size, false).into(), None, None))
        }
        0x48..=0x4f if !is_64 => {
            let r = (op - 0x48) as usize;
            Some((off, "dec".into(), reg_name(r, def_op_size, false).into(), None, None))
        }
        0x98 => Some((
            off,
            if pref.rex_w { "cdqe" } else if pref.op_size { "cbw" } else { "cwde" }.into(),
            String::new(),
            None,
            None,
        )),
        0x99 => Some((
            off,
            if pref.rex_w { "cqo" } else if pref.op_size { "cwd" } else { "cdq" }.into(),
            String::new(),
            None,
            None,
        )),
        0x9c => Some((off, if is_64 { "pushfq" } else { "pushfd" }.into(), String::new(), None, None)),
        0x9d => Some((off, if is_64 { "popfq" } else { "popfd" }.into(), String::new(), None, None)),
        0x9e => Some((off, "sahf".into(), String::new(), None, None)),
        0x9f => Some((off, "lahf".into(), String::new(), None, None)),
        0xf5 => Some((off, "cmc".into(), String::new(), None, None)),
        0xf8 => Some((off, "clc".into(), String::new(), None, None)),
        0xf9 => Some((off, "stc".into(), String::new(), None, None)),
        0xfc => Some((off, "cld".into(), String::new(), None, None)),
        0xfd => Some((off, "std".into(), String::new(), None, None)),
        0xa4 => Some((off, string_op_mnemonic("movs", 1, pref, false), String::new(), None, None)),
        0xa5 => Some((off, string_op_mnemonic("movs", def_op_size, pref, false), String::new(), None, None)),
        0xa6 => Some((off, string_op_mnemonic("cmps", 1, pref, true), String::new(), None, None)),
        0xa7 => Some((off, string_op_mnemonic("cmps", def_op_size, pref, true), String::new(), None, None)),
        0xa8 => {
            let imm = *slice.get(off)?;
            Some((off + 1, "test".into(), format!("al, 0x{imm:x}"), None, None))
        }
        0xa9 => {
            if pref.op_size && !pref.rex_w {
                let imm = read_u16(slice, off)?;
                Some((off + 2, "test".into(), format!("ax, 0x{imm:x}"), None, None))
            } else {
                let imm = read_i32(slice, off)?;
                let acc = if pref.rex_w { "rax" } else { "eax" };
                let s = if pref.rex_w && imm < 0 {
                    format_signed_hex(i64::from(imm))
                } else {
                    format!("0x{:x}", imm as u32)
                };
                Some((off + 4, "test".into(), format!("{acc}, {s}"), None, None))
            }
        }
        0xaa => Some((off, string_op_mnemonic("stos", 1, pref, false), String::new(), None, None)),
        0xab => Some((off, string_op_mnemonic("stos", def_op_size, pref, false), String::new(), None, None)),
        0xac => Some((off, string_op_mnemonic("lods", 1, pref, false), String::new(), None, None)),
        0xad => Some((off, string_op_mnemonic("lods", def_op_size, pref, false), String::new(), None, None)),
        0xae => Some((off, string_op_mnemonic("scas", 1, pref, true), String::new(), None, None)),
        0xaf => Some((off, string_op_mnemonic("scas", def_op_size, pref, true), String::new(), None, None)),
        0xc3 => Some((off, "ret".into(), String::new(), None, None)),
        0xc2 => {
            let imm = read_u16(slice, off)?;
            Some((off + 2, "ret".into(), format!("0x{imm:x}"), None, None))
        }
        0xc8 => {
            let sz = read_u16(slice, off)?;
            let nest = *slice.get(off + 2)?;
            Some((off + 3, "enter".into(), format!("0x{sz:x}, 0x{nest:x}"), None, None))
        }
        0xc9 => Some((off, "leave".into(), String::new(), None, None)),
        0xcc => Some((off, "int3".into(), String::new(), Some("breakpoint".into()), None)),
        0xcd => {
            let imm = *slice.get(off)?;
            Some((off + 1, "int".into(), format!("0x{imm:02x}"), None, None))
        }
        0x60 if !is_64 => Some((off, "pushad".into(), String::new(), Some("packer stub register save".into()), None)),
        0x61 if !is_64 => Some((off, "popad".into(), String::new(), Some("packer stub register restore".into()), None)),

        0x50..=0x57 => {
            let r = (op - 0x50) as usize | if pref.rex_b { 8 } else { 0 };
            Some((off, "push".into(), reg_name(r, stack_size, pref.rex).into(), None, None))
        }
        0x58..=0x5f => {
            let r = (op - 0x58) as usize | if pref.rex_b { 8 } else { 0 };
            Some((off, "pop".into(), reg_name(r, stack_size, pref.rex).into(), None, None))
        }
        0x68 => {
            if pref.op_size {
                let imm = read_u16(slice, off)?;
                Some((off + 2, "push".into(), format!("0x{imm:x}"), None, None))
            } else {
                let imm = read_i32(slice, off)?;
                let imm_str = if is_64 && imm < 0 {
                    format_signed_hex(i64::from(imm))
                } else {
                    format!("0x{:x}", imm as u32)
                };
                Some((off + 4, "push".into(), imm_str, None, None))
            }
        }
        0x6a => {
            let imm = *slice.get(off)? as i8;
            Some((off + 1, "push".into(), format_signed_hex(i64::from(imm)), None, None))
        }
        0x69 | 0x6b => {
            let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
            let imm_off = off + m.len;
            let (imm_str, imm_len) = if op == 0x6b {
                (format_signed_hex(i64::from(*slice.get(imm_off)? as i8)), 1)
            } else if pref.op_size && !pref.rex_w {
                (format!("0x{:x}", read_u16(slice, imm_off)?), 2)
            } else {
                (format_signed_hex(i64::from(read_i32(slice, imm_off)?)), 4)
            };
            let len = imm_off + imm_len;
            let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
            Some((
                len,
                "imul".into(),
                format!("{}, {}, {imm_str}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str),
                note,
                None,
            ))
        }
        0x70..=0x7f => {
            let rel = *slice.get(off)? as i8;
            let len = off + 1;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            Some((len, format!("j{}", CC[(op - 0x70) as usize]), format!("0x{target:x}"), None, Some(target)))
        }
        0xe8 => {
            let rel = read_i32(slice, off)?;
            let len = off + 4;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            let note = resolve_target_note(target, None, iat_map, sym_map);
            Some((len, "call".into(), format!("0x{target:x}"), note, Some(target)))
        }
        0xe9 => {
            let rel = read_i32(slice, off)?;
            let len = off + 4;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            let note = resolve_target_note(target, None, iat_map, sym_map).or_else(|| {
                if rel.unsigned_abs() > 0x2000 {
                    Some("long/tail jump".into())
                } else {
                    None
                }
            });
            Some((len, "jmp".into(), format!("0x{target:x}"), note, Some(target)))
        }
        0xeb => {
            let rel = *slice.get(off)? as i8;
            let len = off + 1;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            Some((len, "jmp".into(), format!("0x{target:x}"), None, Some(target)))
        }
        0xa0..=0xa3 => {
            let sz = if op == 0xa0 || op == 0xa2 { 1 } else { def_op_size };
            let (addr, alen) = if is_64 {
                (read_u64(slice, off)?, 8usize)
            } else {
                (u64::from(read_i32(slice, off)? as u32), 4usize)
            };
            let seg = pref.seg.map(|s| format!("{s}:")).unwrap_or_default();
            let mem = format!("{}{seg}[0x{addr:x}]", ptr_prefix(sz));
            let acc = reg_name(0, sz, pref.rex);
            let note = match (is_64, pref.seg, addr) {
                (true, Some("gs"), 0x60) | (false, Some("fs"), 0x30) => Some("PEB access".into()),
                (true, Some("gs"), 0x30) | (false, Some("fs"), 0x18) => Some("TEB access".into()),
                _ => resolve_target_note(addr, None, iat_map, sym_map),
            };
            let operands = if op == 0xa0 || op == 0xa1 {
                format!("{acc}, {mem}")
            } else {
                format!("{mem}, {acc}")
            };
            Some((off + alen, "mov".into(), operands, note, None))
        }
        0xb0..=0xb7 => {
            let r = (op - 0xb0) as usize | if pref.rex_b { 8 } else { 0 };
            let imm = *slice.get(off)?;
            Some((off + 1, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 1, pref.rex)), None, None))
        }
        0xb8..=0xbf => {
            let r = (op - 0xb8) as usize | if pref.rex_b { 8 } else { 0 };
            if pref.rex_w {
                let imm = read_u64(slice, off)?;
                let note = resolve_target_note(imm, None, iat_map, sym_map);
                Some((off + 8, "movabs".into(), format!("{}, 0x{imm:x}", reg_name(r, 8, pref.rex)), note, None))
            } else if pref.op_size {
                let imm = read_u16(slice, off)?;
                Some((off + 2, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 2, pref.rex)), None, None))
            } else {
                let imm = read_i32(slice, off)? as u32;
                let note = if !is_64 {
                    resolve_target_note(u64::from(imm), None, iat_map, sym_map)
                } else {
                    None
                };
                Some((off + 4, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 4, pref.rex)), note, None))
            }
        }

        0x00..=0x3d if (op & 7) <= 5 => {
            let alu = ALU_OPS[(op >> 3) as usize];
            match op & 7 {
                0 => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
                    Some((len, alu.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, 1, pref.rex)), note, None))
                }
                1 => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
                    Some((len, alu.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, def_op_size, pref.rex)), note, None))
                }
                2 => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
                    Some((len, alu.into(), format!("{}, {}", reg_name(m.reg, 1, pref.rex), m.rm_str), note, None))
                }
                3 => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
                    Some((len, alu.into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note, None))
                }
                4 => {
                    let imm = *slice.get(off)?;
                    Some((off + 1, alu.into(), format!("al, 0x{imm:x}"), None, None))
                }
                5 => {
                    if pref.op_size && !pref.rex_w {
                        let imm = read_u16(slice, off)?;
                        Some((off + 2, alu.into(), format!("ax, 0x{imm:x}"), None, None))
                    } else {
                        let imm = read_i32(slice, off)?;
                        let acc = if pref.rex_w { "rax" } else { "eax" };
                        Some((off + 4, alu.into(), format!("{acc}, {}", format_signed_hex(i64::from(imm))), None, None))
                    }
                }
                _ => None,
            }
        }

        0x63 if is_64 => {
            let m = decode_modrm(&slice[off..], pref, 4, is_64)?;
            let len = off + m.len;
            Some((len, "movsxd".into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), None, None))
        }

        0x80 | 0x81 | 0x83 => {
            let sz = if op == 0x80 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let alu = ALU_OPS[m.reg & 7];
            let imm_off = off + m.len;
            let (imm_str, imm_len) = if op == 0x80 {
                (format!("0x{:x}", *slice.get(imm_off)?), 1)
            } else if op == 0x83 {
                (format_signed_hex(i64::from(*slice.get(imm_off)? as i8)), 1)
            } else if pref.op_size && !pref.rex_w {
                (format!("0x{:x}", read_u16(slice, imm_off)?), 2)
            } else {
                (format_signed_hex(i64::from(read_i32(slice, imm_off)?)), 4)
            };
            let len = imm_off + imm_len;
            let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
            Some((len, alu.into(), format!("{}, {imm_str}", m.rm_str), note, None))
        }

        0x84 | 0x85 => {
            let sz = if op == 0x84 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
            Some((len, "test".into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note, None))
        }

        0x86 | 0x87 => {
            let sz = if op == 0x86 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
            Some((len, "xchg".into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note, None))
        }

        0x88..=0x8b => {
            let sz = if op == 0x88 || op == 0x8a { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map));
            let operands = if op == 0x88 || op == 0x89 {
                format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex))
            } else {
                format!("{}, {}", reg_name(m.reg, sz, pref.rex), m.rm_str)
            };
            Some((len, "mov".into(), operands, note, None))
        }

        0x8d => {
            let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
            let len = off + m.len;
            let rhs = m.rm_str.trim_start_matches(ptr_prefix(def_op_size));
            let note = rip_or_iat_note(va, len, &m, "RIP-rel ->", iat_map, sym_map);
            Some((len, "lea".into(), format!("{}, {rhs}", reg_name(m.reg, def_op_size, pref.rex)), note, None))
        }

        0xc0 | 0xc1 => {
            let sz = if op == 0xc0 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let imm = *slice.get(off + m.len)?;
            Some((off + m.len + 1, SHIFT_OPS[m.reg & 7].into(), format!("{}, 0x{imm:x}", m.rm_str), None, None))
        }

        0xd0..=0xd3 => {
            let sz = if op == 0xd0 || op == 0xd2 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let amt = if op == 0xd0 || op == 0xd1 { "1" } else { "cl" };
            Some((off + m.len, SHIFT_OPS[m.reg & 7].into(), format!("{}, {amt}", m.rm_str), None, None))
        }

        0xc6 | 0xc7 => {
            let sz = if op == 0xc6 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            if (m.reg & 7) != 0 {
                return None;
            }
            let imm_off = off + m.len;
            let (imm_str, imm_len) = if op == 0xc6 {
                (format!("0x{:x}", *slice.get(imm_off)?), 1)
            } else if pref.op_size && !pref.rex_w {
                (format!("0x{:x}", read_u16(slice, imm_off)?), 2)
            } else {
                let imm = read_i32(slice, imm_off)?;
                let s = if pref.rex_w && imm < 0 {
                    format_signed_hex(i64::from(imm))
                } else {
                    format!("0x{:x}", imm as u32)
                };
                (s, 4)
            };
            let len = imm_off + imm_len;
            let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
            Some((len, "mov".into(), format!("{}, {imm_str}", m.rm_str), note, None))
        }

        0xf6 | 0xf7 => {
            let sz = if op == 0xf6 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let imm_off = off + m.len;
            match m.reg & 7 {
                0 | 1 => {
                    let (imm_str, imm_len) = if op == 0xf6 {
                        (format!("0x{:x}", *slice.get(imm_off)?), 1)
                    } else if pref.op_size && !pref.rex_w {
                        (format!("0x{:x}", read_u16(slice, imm_off)?), 2)
                    } else {
                        let imm = read_i32(slice, imm_off)?;
                        let s = if pref.rex_w && imm < 0 {
                            format_signed_hex(i64::from(imm))
                        } else {
                            format!("0x{:x}", imm as u32)
                        };
                        (s, 4)
                    };
                    Some((imm_off + imm_len, "test".into(), format!("{}, {imm_str}", m.rm_str), None, None))
                }
                2 => Some((imm_off, "not".into(), m.rm_str, None, None)),
                3 => Some((imm_off, "neg".into(), m.rm_str, None, None)),
                4 => Some((imm_off, "mul".into(), m.rm_str, None, None)),
                5 => Some((imm_off, "imul".into(), m.rm_str, None, None)),
                6 => Some((imm_off, "div".into(), m.rm_str, None, None)),
                _ => Some((imm_off, "idiv".into(), m.rm_str, None, None)),
            }
        }

        0xff => {
            let raw_reg = (*slice.get(off)? >> 3) & 7;
            let sz = if matches!(raw_reg, 2 | 4 | 6) && is_64 { 8 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let mnem = match raw_reg {
                0 => "inc",
                1 => "dec",
                2 => "call",
                4 => "jmp",
                6 => "push",
                _ => return None,
            };
            let note = if matches!(raw_reg, 2 | 4) {
                rip_or_iat_note(va, len, &m, "indirect IAT/RIP ->", iat_map, sym_map)
                    .or_else(|| Some("indirect branch".into()))
            } else {
                rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map)
            };
            Some((len, mnem.into(), m.rm_str, note, None))
        }

        0x0f => {
            let op2 = *slice.get(off)?;
            off += 1;
            match op2 {
                0x05 => Some((off, "syscall".into(), String::new(), Some("direct syscall".into()), None)),
                0x0b => Some((off, "ud2".into(), String::new(), Some("illegal-insn trap".into()), None)),
                0x31 => Some((off, "rdtsc".into(), String::new(), Some("timing / anti-debug".into()), None)),
                0xa2 => Some((off, "cpuid".into(), String::new(), Some("CPU feature / VM check".into()), None)),
                0x1f => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    Some((off + m.len, "nop".into(), m.rm_str, None, None))
                }
                0x10 | 0x11 => {
                    let sz = if pref.rep_f3 { 4 } else if pref.rep_f2 { 8 } else { 16 };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let mnem = if pref.rep_f3 {
                        "movss"
                    } else if pref.rep_f2 {
                        "movsd"
                    } else if pref.op_size {
                        "movupd"
                    } else {
                        "movups"
                    };
                    let xmm = format!("xmm{}", m.reg & 15);
                    let rhs = if !m.is_mem { format!("xmm{}", (*slice.get(off)? & 7) | if pref.rex_b { 8 } else { 0 }) } else { m.rm_str.clone() };
                    let operands = if op2 == 0x10 { format!("{xmm}, {rhs}") } else { format!("{rhs}, {xmm}") };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), operands, note, None))
                }
                0x28 | 0x29 => {
                    let m = decode_modrm(&slice[off..], pref, 16, is_64)?;
                    let len = off + m.len;
                    let mnem = if pref.op_size { "movapd" } else { "movaps" };
                    let xmm = format!("xmm{}", m.reg & 15);
                    let operands = if op2 == 0x28 {
                        format!("{xmm}, {}", m.rm_str)
                    } else {
                        format!("{}, {xmm}", m.rm_str)
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), operands, note, None))
                }
                0x2e | 0x2f => {
                    let sz = if pref.op_size { 8 } else { 4 };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let mnem = match (op2, pref.op_size) {
                        (0x2e, false) => "ucomiss",
                        (0x2e, true) => "ucomisd",
                        (_, false) => "comiss",
                        (_, true) => "comisd",
                    };
                    let rhs = if !m.is_mem { format!("xmm{}", (*slice.get(off)? & 7) | if pref.rex_b { 8 } else { 0 }) } else { m.rm_str.clone() };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("xmm{}, {rhs}", m.reg & 15), note, None))
                }
                0x57 => {
                    let m = decode_modrm(&slice[off..], pref, 16, is_64)?;
                    let len = off + m.len;
                    let mnem = if pref.op_size { "xorpd" } else { "xorps" };
                    Some((len, mnem.into(), format!("xmm{}, {}", m.reg & 15, m.rm_str), None, None))
                }
                0x6e | 0x7e if pref.op_size || pref.rep_f3 => {
                    let is_q = pref.rex_w || (op2 == 0x7e && pref.rep_f3);
                    let sz = if is_q { 8 } else { 4 };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let mnem = if is_q { "movq" } else { "movd" };
                    let xmm = format!("xmm{}", m.reg & 15);
                    let operands = if op2 == 0x6e || pref.rep_f3 {
                        let rhs = if !m.is_mem && pref.rep_f3 {
                            format!("xmm{}", (*slice.get(off)? & 7) | if pref.rex_b { 8 } else { 0 })
                        } else {
                            m.rm_str.clone()
                        };
                        format!("{xmm}, {rhs}")
                    } else {
                        format!("{}, {xmm}", m.rm_str)
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), operands, note, None))
                }
                0x6f | 0x7f if pref.op_size || pref.rep_f3 => {
                    let m = decode_modrm(&slice[off..], pref, 16, is_64)?;
                    let len = off + m.len;
                    let mnem = if pref.rep_f3 { "movdqu" } else { "movdqa" };
                    let xmm = format!("xmm{}", m.reg & 15);
                    let operands = if op2 == 0x6f {
                        format!("{xmm}, {}", m.rm_str)
                    } else {
                        format!("{}, {xmm}", m.rm_str)
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), operands, note, None))
                }
                0xd6 if pref.op_size => {
                    let m = decode_modrm(&slice[off..], pref, 8, is_64)?;
                    let len = off + m.len;
                    let rhs = if !m.is_mem {
                        format!("xmm{}", (*slice.get(off)? & 7) | if pref.rex_b { 8 } else { 0 })
                    } else {
                        m.rm_str.clone()
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, "movq".into(), format!("{rhs}, xmm{}", m.reg & 15), note, None))
                }
                0xdb | 0xeb | 0xef => {
                    let op_sz = if pref.op_size { 16 } else { 8 };
                    let m = decode_modrm(&slice[off..], pref, op_sz, is_64)?;
                    let len = off + m.len;
                    let mnem = match op2 {
                        0xdb => "pand",
                        0xeb => "por",
                        _ => "pxor",
                    };
                    let lhs = if pref.op_size {
                        format!("xmm{}", m.reg & 15)
                    } else {
                        format!("mm{}", m.reg & 7)
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("{lhs}, {}", m.rm_str), note, None))
                }
                0x38 => {
                    let op3 = *slice.get(off)?;
                    off += 1;
                    if pref.rep_f2 && (op3 == 0xf0 || op3 == 0xf1) {
                        let src_sz = if op3 == 0xf0 { 1 } else { def_op_size };
                        let dst_sz = if pref.rex_w { 8 } else { 4 };
                        let m = decode_modrm(&slice[off..], pref, src_sz, is_64)?;
                        let len = off + m.len;
                        let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                        return Some((
                            len,
                            "crc32".into(),
                            format!("{}, {}", reg_name(m.reg, dst_sz, pref.rex), m.rm_str),
                            note,
                            None,
                        ));
                    }
                    if pref.op_size && (0xdb..=0xdf).contains(&op3) {
                        let m = decode_modrm(&slice[off..], pref, 16, is_64)?;
                        let len = off + m.len;
                        let mnem = match op3 {
                            0xdb => "aesimc",
                            0xdc => "aesenc",
                            0xdd => "aesenclast",
                            0xde => "aesdec",
                            _ => "aesdeclast",
                        };
                        return Some((
                            len,
                            mnem.into(),
                            format!("xmm{}, {}", m.reg & 15, m.rm_str),
                            Some("AES-NI instruction".into()),
                            None,
                        ));
                    }
                    None
                }
                0x3a => {
                    let op3 = *slice.get(off)?;
                    off += 1;
                    if pref.op_size && op3 == 0xdf {
                        let m = decode_modrm(&slice[off..], pref, 16, is_64)?;
                        let imm = *slice.get(off + m.len)?;
                        let len = off + m.len + 1;
                        return Some((
                            len,
                            "aeskeygenassist".into(),
                            format!("xmm{}, {}, 0x{imm:x}", m.reg & 15, m.rm_str),
                            Some("AES-NI keygen".into()),
                            None,
                        ));
                    }
                    None
                }
                0x80..=0x8f => {
                    let rel = read_i32(slice, off)?;
                    let len = off + 4;
                    let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
                    Some((len, format!("j{}", CC[(op2 - 0x80) as usize]), format!("0x{target:x}"), None, Some(target)))
                }
                0x90..=0x9f => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    Some((off + m.len, format!("set{}", CC[(op2 - 0x90) as usize]), m.rm_str, None, None))
                }
                0x40..=0x4f => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, format!("cmov{}", CC[(op2 - 0x40) as usize]), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note, None))
                }
                0xa3 | 0xab | 0xb3 | 0xbb => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let mnem = match op2 {
                        0xa3 => "bt",
                        0xab => "bts",
                        0xb3 => "btr",
                        _ => "btc",
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, def_op_size, pref.rex)), note, None))
                }
                0xba => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let mnem = match m.reg & 7 {
                        4 => "bt",
                        5 => "bts",
                        6 => "btr",
                        7 => "btc",
                        _ => return None,
                    };
                    let imm = *slice.get(off + m.len)?;
                    let len = off + m.len + 1;
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("{}, 0x{imm:x}", m.rm_str), note, None))
                }
                0xbc | 0xbd => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let mnem = match (op2, pref.rep_f3) {
                        (0xbc, true) => "tzcnt",
                        (0xbd, true) => "lzcnt",
                        (0xbc, false) => "bsf",
                        _ => "bsr",
                    };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note, None))
                }
                0xb0 | 0xb1 => {
                    let sz = if op2 == 0xb0 { 1 } else { def_op_size };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    let mnem = if pref.lock { "lock cmpxchg" } else { "cmpxchg" };
                    Some((len, mnem.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note, None))
                }
                0xc0 | 0xc1 => {
                    let sz = if op2 == 0xc0 { 1 } else { def_op_size };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    let mnem = if pref.lock { "lock xadd" } else { "xadd" };
                    Some((len, mnem.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note, None))
                }
                0xc3 => {
                    let sz = if pref.rex_w { 8 } else { 4 };
                    let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
                    let len = off + m.len;
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, "movnti".into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note, None))
                }
                0xaf => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    Some((off + m.len, "imul".into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), None, None))
                }
                0xb6 | 0xb7 | 0xbe | 0xbf => {
                    let src_sz = if op2 == 0xb6 || op2 == 0xbe { 1 } else { 2 };
                    let m = decode_modrm(&slice[off..], pref, src_sz, is_64)?;
                    let len = off + m.len;
                    let mnem = if op2 == 0xb6 || op2 == 0xb7 { "movzx" } else { "movsx" };
                    let note = rip_or_iat_note(va, len, &m, "RIP-rel", iat_map, sym_map);
                    Some((len, mnem.into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note, None))
                }
                _ => None,
            }
        }
        _ => None,
    }
}
