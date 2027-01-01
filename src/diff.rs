use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::disasm::DisasmInsn;
use crate::entropy::encode_hex;
use crate::pe::{Mitigations, SectionInfo};
use crate::AnalysisReport;

#[derive(Debug, Clone, Serialize)]
pub struct BinaryDiff {
    pub baseline: String,
    pub candidate: String,
    pub size_delta: i64,
    pub score_delta: i16,
    pub baseline_verdict: String,
    pub candidate_verdict: String,
    pub imphash_changed: bool,
    pub authentihash_changed: bool,
    pub rich_changed: bool,
    pub mitigation_deltas: Vec<MitigationDelta>,
    pub added_sections: Vec<String>,
    pub removed_sections: Vec<String>,
    pub section_deltas: Vec<SectionDelta>,
    pub section_byte_diffs: Vec<SectionByteDiff>,
    pub entry_disasm_diff: Vec<DisasmDiffLine>,
    pub added_imports: Vec<String>,
    pub removed_imports: Vec<String>,
    pub added_capabilities: Vec<String>,
    pub removed_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MitigationDelta {
    pub flag: String,
    pub baseline: bool,
    pub candidate: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionDelta {
    pub name: String,
    pub baseline_entropy: f64,
    pub candidate_entropy: f64,
    pub entropy_delta: f64,
    pub raw_size_delta: i64,
    pub permissions_changed: bool,
    pub hash_changed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ByteDiffHunk {
    pub rel_offset: usize,
    pub rva: u32,
    pub len: usize,
    pub baseline_hex: String,
    pub candidate_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionByteDiff {
    pub name: String,
    pub total_changed_bytes: usize,
    pub hunks: Vec<ByteDiffHunk>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisasmDiffLine {
    pub op: String,
    pub text: String,
}

pub fn diff_reports(baseline: &AnalysisReport, candidate: &AnalysisReport) -> BinaryDiff {
    diff_reports_internal(baseline, None, candidate, None)
}

pub fn diff_reports_with_bytes(
    baseline: &AnalysisReport,
    baseline_raw: &[u8],
    candidate: &AnalysisReport,
    candidate_raw: &[u8],
) -> BinaryDiff {
    diff_reports_internal(baseline, Some(baseline_raw), candidate, Some(candidate_raw))
}

fn diff_reports_internal(
    baseline: &AnalysisReport,
    baseline_raw: Option<&[u8]>,
    candidate: &AnalysisReport,
    candidate_raw: Option<&[u8]>,
) -> BinaryDiff {
    let base_secs = index_sections(&baseline.pe.sections);
    let cand_secs = index_sections(&candidate.pe.sections);

    let added_sections: Vec<String> = cand_secs
        .keys()
        .filter(|k| !base_secs.contains_key(*k))
        .cloned()
        .collect();
    let removed_sections: Vec<String> = base_secs
        .keys()
        .filter(|k| !cand_secs.contains_key(*k))
        .cloned()
        .collect();

    let mut section_deltas = Vec::new();
    let mut section_byte_diffs = Vec::new();
    for (name, csec) in &cand_secs {
        if let Some(bsec) = base_secs.get(name) {
            let delta = ((csec.entropy - bsec.entropy) * 1000.0).round() / 1000.0;
            let hash_changed = bsec.blake3 != csec.blake3;
            section_deltas.push(SectionDelta {
                name: name.clone(),
                baseline_entropy: bsec.entropy,
                candidate_entropy: csec.entropy,
                entropy_delta: delta,
                raw_size_delta: i64::from(csec.raw_size) - i64::from(bsec.raw_size),
                permissions_changed: bsec.permissions != csec.permissions,
                hash_changed,
            });
            if hash_changed {
                if let (Some(braw), Some(craw)) = (baseline_raw, candidate_raw) {
                    if let Some(bd) = compute_section_byte_diff(name, bsec, braw, csec, craw) {
                        section_byte_diffs.push(bd);
                    }
                }
            }
        }
    }

    let base_imports = collect_import_set(baseline);
    let cand_imports = collect_import_set(candidate);
    let added_imports: Vec<String> = cand_imports.difference(&base_imports).cloned().collect();
    let removed_imports: Vec<String> = base_imports.difference(&cand_imports).cloned().collect();

    let base_caps: BTreeSet<String> = baseline.triage.capabilities.keys().cloned().collect();
    let cand_caps: BTreeSet<String> = candidate.triage.capabilities.keys().cloned().collect();
    let added_capabilities: Vec<String> = cand_caps.difference(&base_caps).cloned().collect();
    let removed_capabilities: Vec<String> = base_caps.difference(&cand_caps).cloned().collect();

    let rich_changed = baseline
        .pe
        .rich_header
        .as_ref()
        .map(|r| r.hash_blake3.as_str())
        != candidate
            .pe
            .rich_header
            .as_ref()
            .map(|r| r.hash_blake3.as_str());
    let mitigation_deltas = diff_mitigations(&baseline.pe.mitigations, &candidate.pe.mitigations);
    let entry_disasm_diff = diff_disasm(&baseline.pe.entry_disasm, &candidate.pe.entry_disasm);

    BinaryDiff {
        baseline: baseline.target.clone(),
        candidate: candidate.target.clone(),
        size_delta: candidate.file_size as i64 - baseline.file_size as i64,
        score_delta: i16::from(candidate.triage.score) - i16::from(baseline.triage.score),
        baseline_verdict: baseline.triage.verdict.clone(),
        candidate_verdict: candidate.triage.verdict.clone(),
        imphash_changed: baseline.pe.imphash != candidate.pe.imphash,
        authentihash_changed: baseline.pe.authentihash != candidate.pe.authentihash,
        rich_changed,
        mitigation_deltas,
        added_sections,
        removed_sections,
        section_deltas,
        section_byte_diffs,
        entry_disasm_diff,
        added_imports,
        removed_imports,
        added_capabilities,
        removed_capabilities,
    }
}

fn diff_mitigations(b: &Mitigations, c: &Mitigations) -> Vec<MitigationDelta> {
    let pairs = [
        ("ASLR", b.aslr, c.aslr),
        ("HIGH_ENTROPY_VA", b.high_entropy_va, c.high_entropy_va),
        ("DEP", b.dep, c.dep),
        ("CFG", b.cfg, c.cfg),
        ("CET", b.cet_compat, c.cet_compat),
        ("GS", b.gs_cookie, c.gs_cookie),
        ("FORCE_INTEGRITY", b.force_integrity, c.force_integrity),
        ("NO_SEH", b.no_seh, c.no_seh),
    ];
    pairs
        .into_iter()
        .filter(|(_, bv, cv)| bv != cv)
        .map(|(flag, bv, cv)| MitigationDelta {
            flag: flag.into(),
            baseline: bv,
            candidate: cv,
        })
        .collect()
}

fn format_insn(i: &DisasmInsn) -> String {
    if i.operands.is_empty() {
        i.mnemonic.clone()
    } else {
        format!("{} {}", i.mnemonic, i.operands)
    }
}

fn diff_disasm(base: &[DisasmInsn], cand: &[DisasmInsn]) -> Vec<DisasmDiffLine> {
    let a: Vec<String> = base.iter().take(48).map(format_insn).collect();
    let b: Vec<String> = cand.iter().take(48).map(format_insn).collect();
    let n = a.len();
    let m = b.len();
    let mut dp = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DisasmDiffLine {
                op: "=".into(),
                text: a[i].clone(),
            });
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DisasmDiffLine {
                op: "-".into(),
                text: a[i].clone(),
            });
            i += 1;
        } else {
            out.push(DisasmDiffLine {
                op: "+".into(),
                text: b[j].clone(),
            });
            j += 1;
        }
    }
    while i < n {
        out.push(DisasmDiffLine {
            op: "-".into(),
            text: a[i].clone(),
        });
        i += 1;
    }
    while j < m {
        out.push(DisasmDiffLine {
            op: "+".into(),
            text: b[j].clone(),
        });
        j += 1;
    }
    out
}

fn section_raw<'a>(data: &'a [u8], sec: &SectionInfo) -> &'a [u8] {
    let s = (sec.raw_offset as usize).min(data.len());
    let e = s.saturating_add(sec.raw_size as usize).min(data.len());
    &data[s..e]
}

fn compute_section_byte_diff(
    name: &str,
    bsec: &SectionInfo,
    braw: &[u8],
    csec: &SectionInfo,
    craw: &[u8],
) -> Option<SectionByteDiff> {
    let bs = section_raw(braw, bsec);
    let cs = section_raw(craw, csec);
    let cap = bs.len().min(cs.len()).min(2 * 1024 * 1024);
    let mut total_changed = bs.len().abs_diff(cs.len());
    let mut hunks = Vec::new();
    let mut i = 0usize;
    while i < cap {
        if bs[i] != cs[i] {
            let start = i;
            while i < cap && bs[i] != cs[i] {
                total_changed += 1;
                i += 1;
            }
            if hunks.len() < 8 {
                let preview = (i - start).min(16);
                hunks.push(ByteDiffHunk {
                    rel_offset: start,
                    rva: csec.virtual_address.saturating_add(start as u32),
                    len: i - start,
                    baseline_hex: encode_hex(&bs[start..start + preview]),
                    candidate_hex: encode_hex(&cs[start..start + preview]),
                });
            }
        } else {
            i += 1;
        }
    }
    if total_changed == 0 {
        return None;
    }
    Some(SectionByteDiff {
        name: name.to_string(),
        total_changed_bytes: total_changed,
        hunks,
    })
}

fn index_sections(sections: &[SectionInfo]) -> BTreeMap<String, &SectionInfo> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for s in sections {
        let seen = counts.entry(s.name.as_str()).or_insert(0);
        *seen += 1;
        let key = if *seen == 1 {
            s.name.clone()
        } else {
            format!("{}#{}", s.name, *seen)
        };
        out.insert(key, s);
    }
    out
}

fn collect_import_set(report: &AnalysisReport) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for dll in report
        .pe
        .imports
        .iter()
        .chain(report.pe.delay_imports.iter())
    {
        for f in &dll.functions {
            set.insert(format!("{}!{}", dll.dll.to_ascii_lowercase(), f));
        }
    }
    set
}
