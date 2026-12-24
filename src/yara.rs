use std::fmt::Write;

use crate::AnalysisReport;

pub fn generate_yara(report: &AnalysisReport) -> String {
    let base_name = report
        .target
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("sample");
    let rule_name = sanitize_ident(base_name);
    let max_size = ((report.file_size as f64 * 1.25).ceil() as usize).max(65536);
    let max_kb = max_size.div_ceil(1024);

    let mut out = String::new();
    let _ = writeln!(out, "import \"pe\"\n");
    let _ = writeln!(out, "rule pe_lens_{rule_name} {{");
    let _ = writeln!(out, "    meta:");
    let _ = writeln!(out, "        generator = \"pe-lens v{}\"", env!("CARGO_PKG_VERSION"));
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

    let mut string_vars = Vec::new();
    let mut strings_block = String::new();

    if report.pe.entry_bytes_hex.len() >= 16 {
        let hex_len = report.pe.entry_bytes_hex.len().min(48);
        let spaced = format_hex_pairs(&report.pe.entry_bytes_hex[..hex_len]);
        let _ = writeln!(strings_block, "        $ep = {{ {spaced} }}");
        string_vars.push("$ep".to_string());
    }

    if let Some(pdb) = &report.pe.pdb_path {
        let pdb_name = pdb.rsplit(['\\', '/']).next().unwrap_or(pdb);
        if pdb_name.len() >= 5 {
            let _ = writeln!(strings_block, "        $pdb = \"{}\" ascii nocase", escape_yara(pdb_name));
            string_vars.push("$pdb".to_string());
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
            string_vars.push(var);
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
    if string_vars.len() == 1 {
        conds.push(string_vars[0].clone());
    } else if string_vars.len() > 1 {
        let need = string_vars.len().div_ceil(2);
        conds.push(format!("{need} of them"));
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

fn format_hex_pairs(hex: &str) -> String {
    let bytes = hex.as_bytes();
    let mut out = String::with_capacity(hex.len() + hex.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push(bytes[i] as char);
        out.push(bytes[i + 1] as char);
        i += 2;
    }
    out
}
