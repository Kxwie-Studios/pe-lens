use serde::Serialize;

use crate::entropy::encode_hex;

#[derive(Debug, Clone, Serialize)]
pub struct DisasmInsn {
    pub va: u64,
    pub rva: u32,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
    pub note: Option<String>,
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
    mem_disp: Option<i64>,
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
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < bytes.len() && out.len() < max_insns {
        let start = pos;
        let rva = entry_rva.saturating_add(start as u32);
        let va = image_base.wrapping_add(u64::from(rva));

        if let Some((len, mnemonic, operands, note)) = decode_one(&bytes[start..], va, is_64) {
            let actual_len = len.max(1).min(bytes.len() - start);
            out.push(DisasmInsn {
                va,
                rva,
                bytes_hex: encode_hex(&bytes[start..start + actual_len]),
                mnemonic,
                operands,
                note,
            });
            pos += actual_len;
        } else {
            out.push(DisasmInsn {
                va,
                rva,
                bytes_hex: format!("{:02x}", bytes[start]),
                mnemonic: "db".into(),
                operands: format!("0x{:02x}", bytes[start]),
                note: None,
            });
            pos += 1;
        }
    }

    out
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
        return Some(ModRmDecoded {
            reg,
            rm_str: reg_name(rm, op_size, pref.rex).to_string(),
            rip_disp: None,
            mem_disp: None,
            is_mem: false,
            len: off,
        });
    }

    let addr_regs = if is_64 { &REGS64 } else { &REGS32 };
    let seg_prefix = pref.seg.map(|s| format!("{s}:")).unwrap_or_default();
    let size_lbl = ptr_prefix(op_size);
    let mut rip_disp = None;
    let mut mem_disp = None;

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
            Some(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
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
        mem_disp,
        is_mem: true,
        len: off,
    })
}

fn peb_teb_note(pref: Prefixes, m: &ModRmDecoded, is_64: bool) -> Option<String> {
    if !m.is_mem {
        return None;
    }
    match (is_64, pref.seg, m.mem_disp) {
        (true, Some("gs"), Some(0x60)) | (false, Some("fs"), Some(0x30)) => Some("PEB access".into()),
        (true, Some("gs"), Some(0x30)) | (false, Some("fs"), Some(0x18)) => Some("TEB access".into()),
        _ => None,
    }
}

fn rip_note(va: u64, total_len: usize, rip_disp: Option<i32>, label: &str) -> Option<String> {
    let d = rip_disp?;
    let target = va
        .wrapping_add(total_len as u64)
        .wrapping_add(i64::from(d) as u64);
    Some(format!("{label} 0x{target:x}"))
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

fn decode_one(slice: &[u8], va: u64, is_64: bool) -> Option<(usize, String, String, Option<String>)> {
    if slice.len() >= 4 && slice[0] == 0xf3 && slice[1] == 0x0f && slice[2] == 0x1e {
        if slice[3] == 0xfa {
            return Some((4, "endbr64".into(), String::new(), Some("CET indirect branch target".into())));
        }
        if slice[3] == 0xfb {
            return Some((4, "endbr32".into(), String::new(), Some("CET indirect branch target".into())));
        }
    }

    let mut pref = Prefixes::default();
    let mut off = 0usize;
    while off < slice.len() && off < 4 {
        match slice[off] {
            0x66 => pref.op_size = true,
            0x67 | 0xf0 => {}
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
        0x90 => Some((off, "nop".into(), String::new(), None)),
        0x98 => Some((
            off,
            if pref.rex_w { "cdqe" } else if pref.op_size { "cbw" } else { "cwde" }.into(),
            String::new(),
            None,
        )),
        0x99 => Some((
            off,
            if pref.rex_w { "cqo" } else if pref.op_size { "cwd" } else { "cdq" }.into(),
            String::new(),
            None,
        )),
        0x9c => Some((off, if is_64 { "pushfq" } else { "pushfd" }.into(), String::new(), None)),
        0x9d => Some((off, if is_64 { "popfq" } else { "popfd" }.into(), String::new(), None)),
        0xc3 => Some((off, "ret".into(), String::new(), None)),
        0xc2 => {
            let imm = read_u16(slice, off)?;
            Some((off + 2, "ret".into(), format!("0x{imm:x}"), None))
        }
        0xc9 => Some((off, "leave".into(), String::new(), None)),
        0xcc => Some((off, "int3".into(), String::new(), Some("breakpoint".into()))),
        0xcd => {
            let imm = *slice.get(off)?;
            Some((off + 1, "int".into(), format!("0x{imm:02x}"), None))
        }
        0x60 if !is_64 => Some((off, "pushad".into(), String::new(), Some("packer stub register save".into()))),
        0x61 if !is_64 => Some((off, "popad".into(), String::new(), Some("packer stub register restore".into()))),

        0x50..=0x57 => {
            let r = (op - 0x50) as usize | if pref.rex_b { 8 } else { 0 };
            Some((off, "push".into(), reg_name(r, stack_size, pref.rex).into(), None))
        }
        0x58..=0x5f => {
            let r = (op - 0x58) as usize | if pref.rex_b { 8 } else { 0 };
            Some((off, "pop".into(), reg_name(r, stack_size, pref.rex).into(), None))
        }
        0x68 => {
            let imm = read_i32(slice, off)?;
            Some((off + 4, "push".into(), format!("0x{:x}", imm as u32), None))
        }
        0x6a => {
            let imm = *slice.get(off)? as i8;
            Some((off + 1, "push".into(), format_signed_hex(i64::from(imm)), None))
        }
        0x70..=0x7f => {
            let rel = *slice.get(off)? as i8;
            let len = off + 1;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            Some((len, format!("j{}", CC[(op - 0x70) as usize]), format!("0x{target:x}"), None))
        }
        0xe8 => {
            let rel = read_i32(slice, off)?;
            let len = off + 4;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            Some((len, "call".into(), format!("0x{target:x}"), None))
        }
        0xe9 => {
            let rel = read_i32(slice, off)?;
            let len = off + 4;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            let note = if rel.unsigned_abs() > 0x2000 {
                Some("long/tail jump".into())
            } else {
                None
            };
            Some((len, "jmp".into(), format!("0x{target:x}"), note))
        }
        0xeb => {
            let rel = *slice.get(off)? as i8;
            let len = off + 1;
            let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
            Some((len, "jmp".into(), format!("0x{target:x}"), None))
        }

        0xb0..=0xb7 => {
            let r = (op - 0xb0) as usize | if pref.rex_b { 8 } else { 0 };
            let imm = *slice.get(off)?;
            Some((off + 1, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 1, pref.rex)), None))
        }
        0xb8..=0xbf => {
            let r = (op - 0xb8) as usize | if pref.rex_b { 8 } else { 0 };
            if pref.rex_w {
                let imm = read_u64(slice, off)?;
                Some((off + 8, "movabs".into(), format!("{}, 0x{imm:x}", reg_name(r, 8, pref.rex)), None))
            } else if pref.op_size {
                let imm = read_u16(slice, off)?;
                Some((off + 2, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 2, pref.rex)), None))
            } else {
                let imm = read_i32(slice, off)? as u32;
                Some((off + 4, "mov".into(), format!("{}, 0x{imm:x}", reg_name(r, 4, pref.rex)), None))
            }
        }

        0x00..=0x3d if (op & 7) <= 5 => {
            let alu = ALU_OPS[(op >> 3) as usize];
            match op & 7 {
                0 => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
                    Some((len, alu.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, 1, pref.rex)), note))
                }
                1 => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
                    Some((len, alu.into(), format!("{}, {}", m.rm_str, reg_name(m.reg, def_op_size, pref.rex)), note))
                }
                2 => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
                    Some((len, alu.into(), format!("{}, {}", reg_name(m.reg, 1, pref.rex), m.rm_str), note))
                }
                3 => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
                    Some((len, alu.into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note))
                }
                4 => {
                    let imm = *slice.get(off)?;
                    Some((off + 1, alu.into(), format!("al, 0x{imm:x}"), None))
                }
                5 => {
                    if pref.op_size && !pref.rex_w {
                        let imm = read_u16(slice, off)?;
                        Some((off + 2, alu.into(), format!("ax, 0x{imm:x}"), None))
                    } else {
                        let imm = read_i32(slice, off)?;
                        let acc = if pref.rex_w { "rax" } else { "eax" };
                        Some((off + 4, alu.into(), format!("{acc}, {}", format_signed_hex(i64::from(imm))), None))
                    }
                }
                _ => None,
            }
        }

        0x63 if is_64 => {
            let m = decode_modrm(&slice[off..], pref, 4, is_64)?;
            let len = off + m.len;
            Some((len, "movsxd".into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), None))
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
            let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
            Some((len, alu.into(), format!("{}, {imm_str}", m.rm_str), note))
        }

        0x84 | 0x85 => {
            let sz = if op == 0x84 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let note = rip_note(va, len, m.rip_disp, "RIP-rel");
            Some((len, "test".into(), format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex)), note))
        }

        0x88..=0x8b => {
            let sz = if op == 0x88 || op == 0x8a { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let len = off + m.len;
            let note = peb_teb_note(pref, &m, is_64).or_else(|| rip_note(va, len, m.rip_disp, "RIP-rel"));
            let operands = if op == 0x88 || op == 0x89 {
                format!("{}, {}", m.rm_str, reg_name(m.reg, sz, pref.rex))
            } else {
                format!("{}, {}", reg_name(m.reg, sz, pref.rex), m.rm_str)
            };
            Some((len, "mov".into(), operands, note))
        }

        0x8d => {
            let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
            let len = off + m.len;
            let rhs = m.rm_str.trim_start_matches(ptr_prefix(def_op_size));
            let note = rip_note(va, len, m.rip_disp, "RIP-rel ->");
            Some((len, "lea".into(), format!("{}, {rhs}", reg_name(m.reg, def_op_size, pref.rex)), note))
        }

        0xc0 | 0xc1 => {
            let sz = if op == 0xc0 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let imm = *slice.get(off + m.len)?;
            Some((off + m.len + 1, SHIFT_OPS[m.reg & 7].into(), format!("{}, 0x{imm:x}", m.rm_str), None))
        }

        0xc6 | 0xc7 => {
            let sz = if op == 0xc6 { 1 } else { def_op_size };
            let m = decode_modrm(&slice[off..], pref, sz, is_64)?;
            let imm_off = off + m.len;
            let (imm_str, imm_len) = if op == 0xc6 {
                (format!("0x{:x}", *slice.get(imm_off)?), 1)
            } else if pref.op_size && !pref.rex_w {
                (format!("0x{:x}", read_u16(slice, imm_off)?), 2)
            } else {
                (format!("0x{:x}", read_i32(slice, imm_off)? as u32), 4)
            };
            let len = imm_off + imm_len;
            let note = rip_note(va, len, m.rip_disp, "RIP-rel");
            Some((len, "mov".into(), format!("{}, {imm_str}", m.rm_str), note))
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
                        (format!("0x{:x}", read_i32(slice, imm_off)? as u32), 4)
                    };
                    Some((imm_off + imm_len, "test".into(), format!("{}, {imm_str}", m.rm_str), None))
                }
                2 => Some((imm_off, "not".into(), m.rm_str, None)),
                3 => Some((imm_off, "neg".into(), m.rm_str, None)),
                4 => Some((imm_off, "mul".into(), m.rm_str, None)),
                5 => Some((imm_off, "imul".into(), m.rm_str, None)),
                6 => Some((imm_off, "div".into(), m.rm_str, None)),
                _ => Some((imm_off, "idiv".into(), m.rm_str, None)),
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
                rip_note(va, len, m.rip_disp, "indirect IAT/RIP ->")
                    .or_else(|| Some("indirect branch".into()))
            } else {
                rip_note(va, len, m.rip_disp, "RIP-rel")
            };
            Some((len, mnem.into(), m.rm_str, note))
        }

        0x0f => {
            let op2 = *slice.get(off)?;
            off += 1;
            match op2 {
                0x05 => Some((off, "syscall".into(), String::new(), Some("direct syscall".into()))),
                0x0b => Some((off, "ud2".into(), String::new(), Some("illegal-insn trap".into()))),
                0x31 => Some((off, "rdtsc".into(), String::new(), Some("timing / anti-debug".into()))),
                0xa2 => Some((off, "cpuid".into(), String::new(), Some("CPU feature / VM check".into()))),
                0x1f => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    Some((off + m.len, "nop".into(), m.rm_str, None))
                }
                0x80..=0x8f => {
                    let rel = read_i32(slice, off)?;
                    let len = off + 4;
                    let target = va.wrapping_add(len as u64).wrapping_add(i64::from(rel) as u64);
                    Some((len, format!("j{}", CC[(op2 - 0x80) as usize]), format!("0x{target:x}"), None))
                }
                0x90..=0x9f => {
                    let m = decode_modrm(&slice[off..], pref, 1, is_64)?;
                    Some((off + m.len, format!("set{}", CC[(op2 - 0x90) as usize]), m.rm_str, None))
                }
                0x40..=0x4f => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    let len = off + m.len;
                    let note = rip_note(va, len, m.rip_disp, "RIP-rel");
                    Some((len, format!("cmov{}", CC[(op2 - 0x40) as usize]), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note))
                }
                0xaf => {
                    let m = decode_modrm(&slice[off..], pref, def_op_size, is_64)?;
                    Some((off + m.len, "imul".into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), None))
                }
                0xb6 | 0xb7 | 0xbe | 0xbf => {
                    let src_sz = if op2 == 0xb6 || op2 == 0xbe { 1 } else { 2 };
                    let m = decode_modrm(&slice[off..], pref, src_sz, is_64)?;
                    let len = off + m.len;
                    let mnem = if op2 == 0xb6 || op2 == 0xb7 { "movzx" } else { "movsx" };
                    let note = rip_note(va, len, m.rip_disp, "RIP-rel");
                    Some((len, mnem.into(), format!("{}, {}", reg_name(m.reg, def_op_size, pref.rex), m.rm_str), note))
                }
                _ => None,
            }
        }
        _ => None,
    }
}
