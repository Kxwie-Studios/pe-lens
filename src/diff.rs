use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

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
    pub added_sections: Vec<String>,
    pub removed_sections: Vec<String>,
    pub section_deltas: Vec<SectionDelta>,
    pub added_imports: Vec<String>,
    pub removed_imports: Vec<String>,
    pub added_capabilities: Vec<String>,
    pub removed_capabilities: Vec<String>,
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

pub fn diff_reports(baseline: &AnalysisReport, candidate: &AnalysisReport) -> BinaryDiff {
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
    for (name, csec) in &cand_secs {
        if let Some(bsec) = base_secs.get(name) {
            let delta = ((csec.entropy - bsec.entropy) * 1000.0).round() / 1000.0;
            section_deltas.push(SectionDelta {
                name: name.clone(),
                baseline_entropy: bsec.entropy,
                candidate_entropy: csec.entropy,
                entropy_delta: delta,
                raw_size_delta: i64::from(csec.raw_size) - i64::from(bsec.raw_size),
                permissions_changed: bsec.permissions != csec.permissions,
                hash_changed: bsec.blake3 != csec.blake3,
            });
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

    BinaryDiff {
        baseline: baseline.target.clone(),
        candidate: candidate.target.clone(),
        size_delta: candidate.file_size as i64 - baseline.file_size as i64,
        score_delta: i16::from(candidate.triage.score) - i16::from(baseline.triage.score),
        baseline_verdict: baseline.triage.verdict.clone(),
        candidate_verdict: candidate.triage.verdict.clone(),
        imphash_changed: baseline.pe.imphash != candidate.pe.imphash,
        added_sections,
        removed_sections,
        section_deltas,
        added_imports,
        removed_imports,
        added_capabilities,
        removed_capabilities,
    }
}

fn index_sections(sections: &[crate::pe::SectionInfo]) -> BTreeMap<String, &crate::pe::SectionInfo> {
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
    for dll in report.pe.imports.iter().chain(report.pe.delay_imports.iter()) {
        for f in &dll.functions {
            set.insert(format!("{}!{}", dll.dll.to_ascii_lowercase(), f));
        }
    }
    set
}
