use std::fmt::Write;

use crate::AnalysisReport;

pub fn format_text(report: &AnalysisReport, show_imports: bool, show_strings: bool) -> String {
    let mut out = String::new();
    let pe = &report.pe;

    let _ = writeln!(out, "pe-lens // {}", report.target);
    let _ = writeln!(
        out,
        "format={}  arch={}  subsystem={}  dll={}  size={}B",
        pe.format, pe.machine, pe.subsystem, pe.is_dll, report.file_size
    );
    let _ = writeln!(out, "sha256={}", report.sha256);
    let _ = writeln!(out, "blake3={}", report.blake3);
    if let Some(imphash) = &pe.imphash {
        let _ = writeln!(out, "imphash={imphash}");
    }
    let _ = writeln!(
        out,
        "entry=0x{:x} ({})  image_base=0x{:x}  mitigations=[ASLR:{} DEP:{} CFG:{}]",
        pe.entry_point_rva,
        pe.entry_section.as_deref().unwrap_or("unmapped"),
        pe.image_base,
        yes_no(pe.mitigations.aslr),
        yes_no(pe.mitigations.dep),
        yes_no(pe.mitigations.cfg),
    );
    if let Some(pdb) = &pe.pdb_path {
        let _ = writeln!(out, "pdb={pdb}");
    }
    if let Some(rich) = &pe.rich_header {
        let _ = writeln!(
            out,
            "rich_header=entries:{}  xor=0x{:08x}  blake3={}",
            rich.entries.len(),
            rich.xor_key,
            &rich.hash_blake3[..16]
        );
    }
    let _ = writeln!(
        out,
        "triage={}/100 ({})  imports={} ({} DLLs)  exports={}  tls_callbacks={}",
        report.triage.score,
        report.triage.verdict,
        pe.total_imports,
        pe.imports.len(),
        pe.exports.total_exports,
        pe.tls_callbacks.len()
    );

    let _ = writeln!(out, "\nSections");
    let _ = writeln!(
        out,
        "{:<10} {:<10} {:<10} {:<10} {:<5} {:<7} {:<7}",
        "NAME", "RVA", "VSIZE", "RSIZE", "PERM", "ENTROPY", "PEAK"
    );
    for s in &pe.sections {
        let _ = writeln!(
            out,
            "{:<10} 0x{:<8x} {:<10} {:<10} {:<5} {:<7.2} {:<7.2}",
            s.name, s.virtual_address, s.virtual_size, s.raw_size, s.permissions, s.entropy, s.peak_entropy
        );
    }

    if !report.triage.findings.is_empty() {
        let _ = writeln!(out, "\nFindings");
        for f in &report.triage.findings {
            let _ = writeln!(out, "  [{:<6}] {}: {}", f.severity, f.id, f.detail);
        }
    }

    if !report.triage.capabilities.is_empty() {
        let _ = writeln!(out, "\nAPI Capabilities");
        for (bucket, apis) in &report.triage.capabilities {
            let _ = writeln!(out, "  {bucket}: {}", apis.join(", "));
        }
    }

    if show_imports && !pe.imports.is_empty() {
        let _ = writeln!(out, "\nImports");
        for dll in &pe.imports {
            let _ = writeln!(out, "  {} ({}): {}", dll.dll, dll.functions.len(), dll.functions.join(", "));
        }
    }

    if show_strings {
        let _ = writeln!(
            out,
            "\nStrings (ascii={}, utf16={})",
            report.strings.ascii_count, report.strings.utf16_count
        );
        for ind in &report.strings.indicators {
            let _ = writeln!(out, "  [{}] {}", ind.kind, ind.value);
        }
        for s in &report.strings.sample {
            let _ = writeln!(out, "  {s}");
        }
    }

    out
}

fn yes_no(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}
