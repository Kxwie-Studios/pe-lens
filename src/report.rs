use std::fmt::Write;

use crate::diff::BinaryDiff;
use crate::entropy::sparkline;
use crate::AnalysisReport;

pub fn format_text(
    report: &AnalysisReport,
    show_imports: bool,
    show_strings: bool,
    show_graph: bool,
) -> String {
    format_text_extended(report, show_imports, show_strings, show_graph, false)
}

pub fn format_text_extended(
    report: &AnalysisReport,
    show_imports: bool,
    show_strings: bool,
    show_graph: bool,
    show_disasm: bool,
) -> String {
    let mut out = String::new();
    let pe = &report.pe;

    let _ = writeln!(out, "pe-lens // {}", report.target);
    let _ = writeln!(
        out,
        "format={}  arch={}  subsystem={}  dll={}  size={}B  built={}{}",
        pe.format,
        pe.machine,
        pe.subsystem,
        pe.is_dll,
        report.file_size,
        pe.timestamp_utc,
        if pe.is_repro { " [REPRO]" } else { "" }
    );
    let _ = writeln!(out, "sha256={}", report.sha256);
    let _ = writeln!(out, "blake3={}", report.blake3);
    if let Some(ah) = &pe.authentihash {
        let _ = writeln!(out, "authentihash={ah}");
    }
    if let Some(imphash) = &pe.imphash {
        let _ = writeln!(out, "imphash={imphash}");
    }
    let _ = writeln!(
        out,
        "entry=0x{:x} ({})  image_base=0x{:x}  checksum=0x{:08x} ({})  mitigations=[ASLR:{} DEP:{} CFG:{} CET:{} GS:{}]",
        pe.entry_point_rva,
        pe.entry_section.as_deref().unwrap_or("unmapped"),
        pe.image_base,
        pe.checksum_stored,
        if pe.checksum_stored == 0 {
            "none"
        } else if pe.checksum_valid {
            "valid"
        } else {
            "mismatch"
        },
        yes_no(pe.mitigations.aslr),
        yes_no(pe.mitigations.dep),
        yes_no(pe.mitigations.cfg),
        yes_no(pe.mitigations.cet_compat),
        yes_no(pe.mitigations.gs_cookie),
    );
    if let Some(pdb) = &pe.pdb_path {
        let extra = match (&pe.pdb_guid, pe.pdb_age) {
            (Some(g), Some(a)) => format!(" (guid={g} age={a})"),
            _ => String::new(),
        };
        let _ = writeln!(out, "pdb={pdb}{extra}");
    }
    if let Some(clr) = &pe.clr {
        let _ = writeln!(
            out,
            "clr=runtime:{}  asm:{}  typedefs:{}  methods:{}  streams:{}",
            clr.runtime_version.as_deref().unwrap_or("unknown"),
            clr.assembly_name.as_deref().unwrap_or("-"),
            clr.type_def_count,
            clr.method_def_count,
            clr.streams.len()
        );
    }
    if let Some(rich) = &pe.rich_header {
        let _ = writeln!(
            out,
            "rich_header=entries:{}  xor=0x{:08x}  valid={}  blake3={}",
            rich.entries.len(),
            rich.xor_key,
            rich.checksum_valid,
            &rich.hash_blake3[..16]
        );
    }
    if !report.triage.signatures.is_empty() {
        let sigs: Vec<String> = report
            .triage
            .signatures
            .iter()
            .map(|s| format!("{} [{}]", s.name, s.kind))
            .collect();
        let _ = writeln!(out, "signatures={}", sigs.join(", "));
    }
    if let Some(res) = &pe.resources {
        if let Some(vi) = &res.version_info {
            let prod = vi.product_name.as_deref().unwrap_or("-");
            let ver = vi.file_version.as_deref().unwrap_or("-");
            let co = vi.company_name.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "version_info=product:\"{prod}\"  version:\"{ver}\"  company:\"{co}\"  uac={}",
                res.uac_level.as_deref().unwrap_or("none")
            );
        }
    }
    let _ = writeln!(
        out,
        "triage={}/100 ({})  imports={} ({} DLLs, {} delay)  exports={} ({} fwd)  relocs={}  tls={}  crypto_hits={}  chi2={:.1}",
        report.triage.score,
        report.triage.verdict,
        pe.total_imports,
        pe.imports.len(),
        pe.total_delay_imports,
        pe.exports.total_exports,
        pe.exports.forwarded_count,
        pe.relocations.entries,
        pe.tls_callbacks.len(),
        report.crypto_constants.len(),
        report.byte_histogram.chi_square
    );

    if show_graph && !report.entropy_profile.is_empty() {
        let _ = writeln!(out, "\nEntropy Profile (0.0 -> 8.0 bits/byte)");
        let _ = writeln!(out, "  {}", sparkline(&report.entropy_profile, 64));
    }

    let _ = writeln!(out, "\nSections");
    let _ = writeln!(
        out,
        "{:<10} {:<10} {:<10} {:<10} {:<5} {:<7} {:<7}{}",
        "NAME",
        "RVA",
        "VSIZE",
        "RSIZE",
        "PERM",
        "ENTROPY",
        "PEAK",
        if show_graph { "  BAR" } else { "" }
    );
    for s in &pe.sections {
        let bar = if show_graph {
            let filled = ((s.entropy / 8.0) * 16.0).round().clamp(0.0, 16.0) as usize;
            format!("  [{}{}]", "#".repeat(filled), ".".repeat(16 - filled))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{:<10} 0x{:<8x} {:<10} {:<10} {:<5} {:<7.2} {:<7.2}{bar}",
            s.name,
            s.virtual_address,
            s.virtual_size,
            s.raw_size,
            s.permissions,
            s.entropy,
            s.peak_entropy
        );
    }

    if show_disasm && !pe.entry_disasm.is_empty() {
        let _ = writeln!(
            out,
            "\nEntryPoint Disassembly ({} instructions)",
            pe.entry_disasm.len()
        );
        for insn in &pe.entry_disasm {
            let note = insn
                .note
                .as_deref()
                .map(|n| format!("  ; {n}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  0x{:016x}  {:<22} {:<8} {}{}",
                insn.va, insn.bytes_hex, insn.mnemonic, insn.operands, note
            );
        }
    }

    if !report.crypto_constants.is_empty() {
        let _ = writeln!(out, "\nCrypto Constants");
        for hit in &report.crypto_constants {
            let _ = writeln!(
                out,
                "  {:<18} {:<28} off=0x{:x} ({})",
                hit.algorithm, hit.constant, hit.offset, hit.section
            );
        }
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

    if show_imports && (!pe.imports.is_empty() || !pe.delay_imports.is_empty()) {
        let _ = writeln!(out, "\nImports");
        for dll in &pe.imports {
            let _ = writeln!(
                out,
                "  {} ({}): {}",
                dll.dll,
                dll.functions.len(),
                dll.functions.join(", ")
            );
        }
        for dll in &pe.delay_imports {
            let _ = writeln!(
                out,
                "  {} [delay] ({}): {}",
                dll.dll,
                dll.functions.len(),
                dll.functions.join(", ")
            );
        }
    }

    if show_strings {
        let _ = writeln!(
            out,
            "\nStrings (ascii={}, utf16={})",
            report.strings.ascii_count, report.strings.utf16_count
        );
        for ind in &report.strings.indicators {
            let _ = writeln!(
                out,
                "  [{}] (0x{:x} {}) {}",
                ind.kind, ind.offset, ind.section, ind.value
            );
        }
        for s in &report.strings.sample {
            let _ = writeln!(out, "  {s}");
        }
    }

    out
}

pub fn format_diff_text(diff: &BinaryDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "pe-lens diff // {} -> {}",
        diff.baseline, diff.candidate
    );
    let _ = writeln!(
        out,
        "size_delta={:+}B  score_delta={:+} ({} -> {})  imphash_changed={}  authentihash_changed={}  rich_changed={}",
        diff.size_delta,
        diff.score_delta,
        diff.baseline_verdict,
        diff.candidate_verdict,
        diff.imphash_changed,
        diff.authentihash_changed,
        diff.rich_changed
    );
    if !diff.mitigation_deltas.is_empty() {
        let flags: Vec<String> = diff
            .mitigation_deltas
            .iter()
            .map(|m| format!("{}:{}->{}", m.flag, yes_no(m.baseline), yes_no(m.candidate)))
            .collect();
        let _ = writeln!(out, "mitigations_changed={}", flags.join(", "));
    }
    if !diff.added_sections.is_empty() {
        let _ = writeln!(out, "added_sections={}", diff.added_sections.join(", "));
    }
    if !diff.removed_sections.is_empty() {
        let _ = writeln!(out, "removed_sections={}", diff.removed_sections.join(", "));
    }
    if !diff.section_deltas.is_empty() {
        let _ = writeln!(out, "\nSection Deltas");
        for s in &diff.section_deltas {
            let _ = writeln!(
                out,
                "  {:<10} entropy={:.2}->{:.2} ({:+.2})  raw_delta={:+}B  changed={}",
                s.name,
                s.baseline_entropy,
                s.candidate_entropy,
                s.entropy_delta,
                s.raw_size_delta,
                s.hash_changed
            );
        }
    }
    if !diff.added_capabilities.is_empty() {
        let _ = writeln!(
            out,
            "\nAdded Capabilities: {}",
            diff.added_capabilities.join(", ")
        );
    }
    if !diff.removed_capabilities.is_empty() {
        let _ = writeln!(
            out,
            "Removed Capabilities: {}",
            diff.removed_capabilities.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "Imports delta: +{} added / -{} removed",
        diff.added_imports.len(),
        diff.removed_imports.len()
    );
    out
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}
