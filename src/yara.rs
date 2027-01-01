use std::fmt::Write;

use crate::AnalysisReport;

pub fn generate_yara(report: &AnalysisReport) -> String {
    let base_name = report.target.rsplit(['/', '\\']).next().unwrap_or("sample");
    let rule_name = sanitize_ident(base_name);
    let max_size = ((report.file_size as f64 * 1.25).ceil() as usize).max(65536);
    let max_kb = max_size.div_ceil(1024);

    let mut out = String::new();
    let _ = writeln!(out, "import \"pe\"\n");
    let _ = writeln!(out, "rule pe_lens_{rule_name} {{");
    let _ = writeln!(out, "    meta:");
    let _ = writeln!(
        out,
        "        generator = \"pe-lens v{}\"",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "        target = \"{}\"", escape_yara(base_name));
    let _ = writeln!(out, "        sha256 = \"{}\"", report.sha256);
    let _ = writeln!(out, "        blake3 = \"{}\"", report.blake3);
    if let Some(imphash) = &report.pe.imphash {
        let _ = writeln!(out, "        imphash = \"{imphash}\"");
    }
    let _ = writeln!(out, "        arch = \"{}\"", report.pe.machine);
    let _ = writeln!(
        out,
        "        triage = \"{}/100 ({})\"",
        report.triage.score, report.triage.verdict
    );

    let mut has_ep = false;
    let mut has_pdb = false;
    let mut ioc_count = 0usize;
    let mut other_vars = Vec::new();
    let mut strings_block = String::new();

    if report.pe.entry_point_rva != 0 && report.pe.entry_bytes_hex.len() >= 16 {
        let ep_pattern = format_ep_pattern_with_wildcards(
            &report.pe.entry_bytes_hex,
            &report.pe.entry_disasm,
            &report.pe.machine,
            24,
        );
        let _ = writeln!(strings_block, "        $ep = {{ {ep_pattern} }}");
        has_ep = true;
    }

    if let Some(pdb) = &report.pe.pdb_path {
        let pdb_name = pdb.rsplit(['\\', '/']).next().unwrap_or(pdb);
        if pdb_name.len() >= 5 {
            let _ = writeln!(
                strings_block,
                "        $pdb = \"{}\" ascii nocase",
                escape_yara(pdb_name)
            );
            other_vars.push("$pdb".to_string());
            has_pdb = true;
        }
    }

    for (idx, ind) in report.strings.indicators.iter().take(5).enumerate() {
        if ind.value.len() >= 6 && ind.value.len() <= 120 {
            let var = format!("$ioc_{idx}");
            let _ = writeln!(
                strings_block,
                "        {var} = \"{}\" ascii wide",
                escape_yara(&ind.value)
            );
            other_vars.push(var);
            ioc_count += 1;
        }
    }

    if !strings_block.is_empty() {
        let _ = writeln!(out, "    strings:");
        out.push_str(&strings_block);
    }

    let mut conds = vec![
        "uint16(0) == 0x5A4D".to_string(),
        format!("filesize < {max_kb}KB"),
    ];
    if let Some(imphash) = &report.pe.imphash {
        conds.push(format!("pe.imphash() == \"{imphash}\""));
    }
    if has_ep {
        conds.push("$ep at pe.entry_point".to_string());
    }
    if other_vars.len() == 1 {
        conds.push(other_vars[0].clone());
    } else if other_vars.len() > 1 {
        let need = other_vars.len().div_ceil(2);
        let mut set_parts = Vec::new();
        if has_pdb {
            set_parts.push("$pdb");
        }
        if ioc_count > 0 {
            set_parts.push("$ioc_*");
        }
        conds.push(format!("{need} of ({})", set_parts.join(", ")));
    }

    let _ = writeln!(out, "    condition:");
    let _ = writeln!(out, "        {}", conds.join(" and\n        "));
    let _ = writeln!(out, "}}");
    out
}

fn sanitize_ident(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "sample".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn escape_yara(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn format_ep_pattern_with_wildcards(
    hex: &str,
    disasm: &[crate::disasm::DisasmInsn],
    machine: &str,
    max_bytes: usize,
) -> String {
    let mut raw = Vec::with_capacity(max_bytes);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() && raw.len() < max_bytes {
        if let Ok(s) = std::str::from_utf8(&bytes[i..i + 2]) {
            if let Ok(b) = u8::from_str_radix(s, 16) {
                raw.push(b);
            }
        }
        i += 2;
    }

    let is_x86 = matches!(machine, "x86_64" | "x86");
    if is_x86 && !disasm.is_empty() {
        let mut tokens: Vec<String> = Vec::with_capacity(raw.len());
        let mut cursor = 0usize;
        for ins in disasm {
            if cursor >= raw.len() {
                break;
            }
            let ilen = ins.bytes_hex.len() / 2;
            if ilen == 0 || cursor + ilen > raw.len() {
                break;
            }
            let is_rel32_branch = ins.branch_target.is_some() && ilen >= 5;
            if is_rel32_branch {
                let prefix_len = ilen - 4;
                for &b in &raw[cursor..cursor + prefix_len] {
                    tokens.push(format!("{b:02x}"));
                }
                for _ in 0..4 {
                    tokens.push("??".into());
                }
            } else {
                for &b in &raw[cursor..cursor + ilen] {
                    tokens.push(format!("{b:02x}"));
                }
            }
            cursor += ilen;
        }
        while cursor < raw.len() {
            tokens.push(format!("{:02x}", raw[cursor]));
            cursor += 1;
        }
        return tokens.join(" ");
    }

    raw.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
