use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::diff::diff_reports_with_bytes;
use crate::disasm::{
    build_entry_cfg, disassemble_arm64_with_symbols, disassemble_recursive_cfg, DisasmInsn,
};
use crate::elf::{is_elf, parse_elf};
use crate::macho::{is_macho, parse_macho};
use crate::pe::{section_for_offset, PeInfo};
use crate::{analyze_file_with_bytes, inspect_any_file, AnalyzeOptions, BinaryReport};

pub fn serve_mcp_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {err}") }
                });
                writeln!(out, "{resp}")?;
                out.flush()?;
                continue;
            }
        };
        if let Some(resp) = handle_rpc_request(&req) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

pub fn handle_rpc_request(req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let id_val = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "pe-lens",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_schemas() })),
        "tools/call" => handle_tool_call(&params),
        other => Err((-32601, format!("method not found: {other}"))),
    };

    Some(match result {
        Ok(val) => json!({ "jsonrpc": "2.0", "id": id_val, "result": val }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": { "code": code, "message": msg }
        }),
    })
}

pub fn mcp_tool_schemas() -> Vec<Value> {
    vec![
        json!({
            "name": "analyze_binary",
            "description": "Analyze a PE32/PE32+, ELF32/ELF64, or Mach-O 64/Universal binary (headers, sections, mitigations, imports/exports, PDB symbols, crypto constants, triage score, strings, and YARA rule).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to binary file on disk" },
                    "min_string_len": { "type": "integer", "default": 5 },
                    "include_strings": { "type": "boolean", "default": false }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "disassemble_function",
            "description": "Disassemble a function or address in a PE, ELF, or Mach-O binary using iced-x86 / ARM64 with recursive-descent CFG and IAT/PDB symbol annotations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "rva": { "type": "string", "description": "Optional hex RVA or VA (e.g. '0x1000'); defaults to entry point" },
                    "symbol": { "type": "string", "description": "Optional exported/PDB/ELF symbol name to resolve and disassemble" },
                    "max_insns": { "type": "integer", "default": 96 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "get_xrefs",
            "description": "Find cross-references (calls, jumps, RIP-relative loads) targeting a specific RVA/VA or symbol/API name inside a PE binary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "target_rva": { "type": "string", "description": "Hex RVA or VA to find references to" },
                    "symbol": { "type": "string", "description": "Substring of imported API, export, or PDB symbol name" },
                    "max_hits": { "type": "integer", "default": 64 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "search_bytes",
            "description": "Search raw binary bytes for a hex pattern with optional '??' wildcards (e.g. '48 8b ?? ?? 00 00 00') or ASCII substring.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "pattern": { "type": "string", "description": "Hex bytes with optional '??' wildcards, or ASCII string if mode='ascii'" },
                    "mode": { "type": "string", "enum": ["hex", "ascii"], "default": "hex" },
                    "max_hits": { "type": "integer", "default": 64 }
                },
                "required": ["path", "pattern"]
            }
        }),
        json!({
            "name": "diff_binaries",
            "description": "Structurally diff two PE binaries (section entropy/size deltas, added/removed imports and exports, and code changes).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "baseline_path": { "type": "string" },
                    "candidate_path": { "type": "string" }
                },
                "required": ["baseline_path", "candidate_path"]
            }
        }),
    ]
}

fn tool_ok(payload: Value) -> Result<Value, (i32, String)> {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload
    }))
}

fn parse_hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn handle_tool_call(params: &Value) -> Result<Value, (i32, String)> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "analyze_binary" => tool_analyze_binary(&args),
        "disassemble_function" => tool_disassemble_function(&args),
        "get_xrefs" => tool_get_xrefs(&args),
        "search_bytes" => tool_search_bytes(&args),
        "diff_binaries" => tool_diff_binaries(&args),
        other => Err((-32602, format!("unknown tool: {other}"))),
    }
}

fn tool_analyze_binary(args: &Value) -> Result<Value, (i32, String)> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'path'".into()))?;
    let min_str = args
        .get("min_string_len")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .max(4) as usize;
    let inc_str = args
        .get("include_strings")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let opts = AnalyzeOptions {
        min_string_len: min_str,
        include_string_sample: inc_str,
    };
    let report = inspect_any_file(Path::new(path), &opts).map_err(|e| (-32000, e))?;
    let val = match report {
        BinaryReport::Pe(r) => json!({ "kind": "pe", "report": r }),
        BinaryReport::Elf(r) => json!({ "kind": "elf", "report": r }),
        BinaryReport::MachO(r) => json!({ "kind": "macho", "report": r }),
    };
    tool_ok(val)
}

fn build_pe_maps(pe: &PeInfo) -> (BTreeMap<u64, String>, BTreeMap<u64, String>) {
    let iat_map = BTreeMap::new();
    let mut sym_map = BTreeMap::new();
    for exp in &pe.exports.entries {
        if exp.rva != 0 {
            let va = pe.image_base.wrapping_add(u64::from(exp.rva));
            let label = exp
                .name
                .clone()
                .unwrap_or_else(|| format!("#{}", exp.ordinal));
            sym_map.entry(va).or_insert_with(|| format!("fn:{label}"));
        }
    }
    for f in &pe.functions {
        if let Some(ref name) = f.name {
            let va = pe.image_base.wrapping_add(u64::from(f.rva));
            sym_map.entry(va).or_insert_with(|| format!("fn:{name}"));
        }
    }
    (iat_map, sym_map)
}

fn tool_disassemble_function(args: &Value) -> Result<Value, (i32, String)> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'path'".into()))?;
    let max_insns = args
        .get("max_insns")
        .and_then(Value::as_u64)
        .unwrap_or(96)
        .clamp(1, 512) as usize;
    let sym_query = args.get("symbol").and_then(Value::as_str);
    let rva_arg = args
        .get("rva")
        .and_then(Value::as_str)
        .and_then(parse_hex_or_dec);

    let data = fs::read(path).map_err(|e| (-32000, format!("read failed: {e}")))?;

    if is_elf(&data) {
        let rep = parse_elf(path, &data, 5).map_err(|e| (-32000, e.to_string()))?;
        let mut target_va = rva_arg.unwrap_or(rep.entry_point);
        let mut resolved_name = None;
        if let Some(sq) = sym_query {
            let sq_low = sq.to_ascii_lowercase();
            if let Some(sym) = rep
                .symbols
                .iter()
                .find(|s| s.value != 0 && s.name.to_ascii_lowercase().contains(&sq_low))
            {
                target_va = sym.value;
                resolved_name = Some(sym.name.clone());
            }
        }
        let sec = rep
            .sections
            .iter()
            .find(|s| target_va >= s.addr && target_va < s.addr.saturating_add(s.size))
            .ok_or((
                -32000,
                format!("address 0x{target_va:x} not mapped in ELF sections"),
            ))?;
        let sec_start = sec.offset as usize;
        let sec_end = sec_start.saturating_add(sec.size as usize).min(data.len());
        let rel = (target_va - sec.addr) as usize;
        let empty = BTreeMap::new();
        let sym_map: BTreeMap<u64, String> = rep
            .symbols
            .iter()
            .filter(|s| s.value != 0)
            .map(|s| (s.value, format!("fn:{}", s.name)))
            .collect();
        let (insns, cfg, jump_tables) = if rep.machine == "AArch64" {
            let slice = &data[sec_start.saturating_add(rel).min(sec_end)..sec_end];
            let ins =
                disassemble_arm64_with_symbols(slice, 0, target_va, max_insns, &empty, &sym_map);
            let c = build_entry_cfg(&ins);
            (ins, c, Vec::new())
        } else {
            let is_64 = rep.machine == "x86_64";
            disassemble_recursive_cfg(
                &data[sec_start..sec_end],
                0,
                sec.addr,
                rel,
                is_64,
                max_insns,
                &empty,
                &sym_map,
            )
        };
        return tool_ok(json!({
            "format": rep.format,
            "arch": rep.machine,
            "symbol": resolved_name,
            "start_va": format!("0x{target_va:x}"),
            "insn_count": insns.len(),
            "jump_tables": jump_tables,
            "insns": insns,
            "cfg": cfg,
        }));
    }

    if is_macho(&data) {
        let rep = parse_macho(path, &data, 5).map_err(|e| (-32000, e.to_string()))?;
        return tool_ok(json!({
            "format": rep.format,
            "arch": rep.cpu,
            "start_va": rep.entry_va.map(|v| format!("0x{v:x}")),
            "insn_count": rep.entry_disasm.len(),
            "insns": rep.entry_disasm,
            "cfg": rep.entry_cfg,
        }));
    }

    let (rep, raw) = analyze_file_with_bytes(Path::new(path), &AnalyzeOptions::default())
        .map_err(|e| (-32000, e.to_string()))?;
    let pe = &rep.pe;
    let mut target_rva = pe.entry_point_rva;
    let mut resolved_name = None;

    if let Some(sq) = sym_query {
        let sq_low = sq.to_ascii_lowercase();
        if let Some(f) = pe.functions.iter().find(|f| {
            f.name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(&sq_low))
        }) {
            target_rva = f.rva;
            resolved_name = f.name.clone();
        } else if let Some(exp) = pe.exports.entries.iter().find(|e| {
            e.rva != 0
                && e.name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&sq_low))
        }) {
            target_rva = exp.rva;
            resolved_name = exp.name.clone();
        }
    } else if let Some(v) = rva_arg {
        target_rva = if v >= pe.image_base {
            (v - pe.image_base) as u32
        } else {
            v as u32
        };
    }

    let sec = pe
        .sections
        .iter()
        .find(|s| {
            let span = s.virtual_size.max(s.raw_size);
            target_rva >= s.virtual_address && target_rva < s.virtual_address.saturating_add(span)
        })
        .ok_or((
            -32000,
            format!("RVA 0x{target_rva:x} not inside any PE section"),
        ))?;

    let raw_start = sec.raw_offset as usize;
    let raw_end = raw_start
        .saturating_add(sec.raw_size as usize)
        .min(raw.len());
    let start_in_sec = (target_rva - sec.virtual_address) as usize;
    if raw_start >= raw_end || start_in_sec >= raw_end - raw_start {
        return Err((-32000, "target RVA falls outside raw section bytes".into()));
    }

    let (iat_map, sym_map) = build_pe_maps(pe);
    let is_arm64 = pe.machine == "ARM64";
    let (insns, cfg, jump_tables) = if is_arm64 {
        let slice = &raw[raw_start + start_in_sec..raw_end];
        let ins = disassemble_arm64_with_symbols(
            slice,
            target_rva,
            pe.image_base,
            max_insns,
            &iat_map,
            &sym_map,
        );
        let c = build_entry_cfg(&ins);
        (ins, c, Vec::new())
    } else {
        let is_64 = pe.format == "PE32+";
        disassemble_recursive_cfg(
            &raw[raw_start..raw_end],
            sec.virtual_address,
            pe.image_base,
            start_in_sec,
            is_64,
            max_insns,
            &iat_map,
            &sym_map,
        )
    };

    tool_ok(json!({
        "format": pe.format,
        "arch": pe.machine,
        "symbol": resolved_name,
        "rva": format!("0x{target_rva:x}"),
        "va": format!("0x{:x}", pe.image_base.wrapping_add(u64::from(target_rva))),
        "insn_count": insns.len(),
        "jump_tables": jump_tables,
        "insns": insns,
        "cfg": cfg,
    }))
}

fn tool_get_xrefs(args: &Value) -> Result<Value, (i32, String)> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'path'".into()))?;
    let max_hits = args
        .get("max_hits")
        .and_then(Value::as_u64)
        .unwrap_or(64)
        .clamp(1, 512) as usize;
    let sym_query = args.get("symbol").and_then(Value::as_str);
    let rva_arg = args
        .get("target_rva")
        .and_then(Value::as_str)
        .and_then(parse_hex_or_dec);

    let (rep, raw) = analyze_file_with_bytes(Path::new(path), &AnalyzeOptions::default())
        .map_err(|e| (-32000, e.to_string()))?;
    let pe = &rep.pe;
    let (iat_map, sym_map) = build_pe_maps(pe);

    let mut target_vas: BTreeSet<u64> = BTreeSet::new();
    if let Some(v) = rva_arg {
        let va = if v >= pe.image_base {
            v
        } else {
            pe.image_base.wrapping_add(v)
        };
        target_vas.insert(va);
    }
    if let Some(sq) = sym_query {
        let low = sq.to_ascii_lowercase();
        for (&va, name) in &iat_map {
            if name.to_ascii_lowercase().contains(&low) {
                target_vas.insert(va);
            }
        }
        for (&va, name) in &sym_map {
            if name.to_ascii_lowercase().contains(&low) {
                target_vas.insert(va);
            }
        }
    }
    if target_vas.is_empty() {
        return Err((
            -32602,
            "provide 'target_rva' or a matching 'symbol' name".into(),
        ));
    }

    let is_64 = pe.format == "PE32+";
    let mut hits = Vec::new();
    for sec in &pe.sections {
        if !sec.is_executable || sec.raw_size == 0 {
            continue;
        }
        let s = sec.raw_offset as usize;
        let e = s.saturating_add(sec.raw_size as usize).min(raw.len());
        if s >= e {
            continue;
        }
        let sec_bytes = &raw[s..e];
        let limit = sec_bytes.len().min(512 * 1024);
        let insns: Vec<DisasmInsn> = crate::disasm::disassemble_entry_with_symbols(
            &sec_bytes[..limit],
            sec.virtual_address,
            pe.image_base,
            is_64,
            limit / 2,
            &iat_map,
            &sym_map,
        );
        for ins in insns {
            let mut matched_va = None;
            if let Some(bt) = ins.branch_target {
                if target_vas.contains(&bt) {
                    matched_va = Some(bt);
                }
            }
            if matched_va.is_none() {
                if let Some(ref note) = ins.note {
                    for &tva in &target_vas {
                        let hex_t = format!("0x{tva:x}");
                        if note.contains(&hex_t)
                            || iat_map.get(&tva).is_some_and(|n| note.contains(n))
                            || sym_map.get(&tva).is_some_and(|n| note.contains(n))
                        {
                            matched_va = Some(tva);
                            break;
                        }
                    }
                }
            }
            if let Some(tva) = matched_va {
                hits.push(json!({
                    "from_va": ins.va_hex,
                    "from_rva": format!("0x{:x}", ins.rva),
                    "section": sec.name,
                    "insn": format!("{} {}", ins.mnemonic, ins.operands).trim().to_string(),
                    "target_va": format!("0x{tva:x}"),
                    "note": ins.note,
                }));
                if hits.len() >= max_hits {
                    break;
                }
            }
        }
        if hits.len() >= max_hits {
            break;
        }
    }

    tool_ok(json!({
        "targets": target_vas.iter().map(|v| format!("0x{v:x}")).collect::<Vec<_>>(),
        "total_hits": hits.len(),
        "xrefs": hits,
    }))
}

fn parse_hex_pattern(pat: &str) -> Result<Vec<Option<u8>>, String> {
    let mut out = Vec::new();
    for tok in pat.split_whitespace() {
        if tok == "?" || tok == "??" {
            out.push(None);
        } else if tok.len() == 2 {
            let b = u8::from_str_radix(tok, 16).map_err(|_| format!("invalid hex byte '{tok}'"))?;
            out.push(Some(b));
        } else {
            return Err(format!("expected 2-char hex byte or '??', got '{tok}'"));
        }
    }
    if out.is_empty() {
        return Err("empty hex pattern".into());
    }
    Ok(out)
}

fn tool_search_bytes(args: &Value) -> Result<Value, (i32, String)> {
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'path'".into()))?;
    let pattern = args
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'pattern'".into()))?;
    let mode = args.get("mode").and_then(Value::as_str).unwrap_or("hex");
    let max_hits = args
        .get("max_hits")
        .and_then(Value::as_u64)
        .unwrap_or(64)
        .clamp(1, 512) as usize;

    let raw = fs::read(path).map_err(|e| (-32000, format!("read failed: {e}")))?;
    let pe_opt = crate::pe::parse_pe(&raw).ok();

    let needle: Vec<Option<u8>> = if mode == "ascii" {
        pattern.as_bytes().iter().map(|&b| Some(b)).collect()
    } else {
        parse_hex_pattern(pattern).map_err(|e| (-32602, e))?
    };

    let mut hits = Vec::new();
    if needle.len() <= raw.len() {
        for off in 0..=(raw.len() - needle.len()) {
            let mut ok = true;
            for (j, want) in needle.iter().enumerate() {
                if let Some(b) = want {
                    if raw[off + j] != *b {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let sec = pe_opt.as_ref().map(|p| section_for_offset(p, off));
                let rva = pe_opt.as_ref().and_then(|p| {
                    p.sections.iter().find_map(|s| {
                        let start = s.raw_offset as usize;
                        let end = start.saturating_add(s.raw_size as usize);
                        if off >= start && off < end {
                            Some(s.virtual_address.saturating_add((off - start) as u32))
                        } else {
                            None
                        }
                    })
                });
                let va = rva.and_then(|r| {
                    pe_opt
                        .as_ref()
                        .map(|p| p.image_base.wrapping_add(u64::from(r)))
                });
                hits.push(json!({
                    "offset": off,
                    "offset_hex": format!("0x{off:x}"),
                    "section": sec,
                    "rva": rva.map(|r| format!("0x{r:x}")),
                    "va": va.map(|v| format!("0x{v:x}")),
                }));
                if hits.len() >= max_hits {
                    break;
                }
            }
        }
    }

    tool_ok(json!({
        "mode": mode,
        "pattern": pattern,
        "total_hits": hits.len(),
        "hits": hits,
    }))
}

fn tool_diff_binaries(args: &Value) -> Result<Value, (i32, String)> {
    let base_path = args
        .get("baseline_path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'baseline_path'".into()))?;
    let cand_path = args
        .get("candidate_path")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing 'candidate_path'".into()))?;
    let opts = AnalyzeOptions::default();
    let (base, base_raw) = analyze_file_with_bytes(Path::new(base_path), &opts)
        .map_err(|e| (-32000, e.to_string()))?;
    let (cand, cand_raw) = analyze_file_with_bytes(Path::new(cand_path), &opts)
        .map_err(|e| (-32000, e.to_string()))?;
    let diff = diff_reports_with_bytes(&base, &base_raw, &cand, &cand_raw);
    tool_ok(serde_json::to_value(&diff).unwrap_or(Value::Null))
}
