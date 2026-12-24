#![forbid(unsafe_code)]

pub mod diff;
pub mod entropy;
pub mod heuristics;
pub mod html_ui;
pub mod pe;
pub mod report;
pub mod server;
pub mod strings;

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::entropy::{blake3_hex, entropy_profile, sha256_hex, EntropySample};
use crate::heuristics::{evaluate_triage, TriageReport};
use crate::pe::{parse_pe, section_for_offset, PeError, PeInfo};
use crate::strings::{extract_strings, StringTriage};

#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    pub min_string_len: usize,
    pub include_string_sample: bool,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            min_string_len: 5,
            include_string_sample: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub target: String,
    pub file_size: usize,
    pub sha256: String,
    pub blake3: String,
    pub pe: PeInfo,
    pub triage: TriageReport,
    pub entropy_profile: Vec<EntropySample>,
    pub strings: StringTriage,
}

#[derive(Debug)]
pub enum AnalyzeError {
    Io(std::io::Error),
    Pe(PeError),
}

impl std::fmt::Display for AnalyzeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Pe(err) => write!(f, "PE parse error: {err}"),
        }
    }
}

impl std::error::Error for AnalyzeError {}

impl From<std::io::Error> for AnalyzeError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<PeError> for AnalyzeError {
    fn from(value: PeError) -> Self {
        Self::Pe(value)
    }
}

pub fn analyze_bytes(
    target: impl Into<String>,
    data: &[u8],
    options: &AnalyzeOptions,
) -> Result<AnalysisReport, PeError> {
    let pe = parse_pe(data)?;
    let triage = evaluate_triage(&pe, data);
    let profile = entropy_profile(data, 160, |off| section_for_offset(&pe, off));
    let strings = extract_strings(data, options.min_string_len, options.include_string_sample);
    Ok(AnalysisReport {
        target: target.into(),
        file_size: data.len(),
        sha256: sha256_hex(data),
        blake3: blake3_hex(data),
        pe,
        triage,
        entropy_profile: profile,
        strings,
    })
}

pub fn analyze_file(
    path: impl AsRef<Path>,
    options: &AnalyzeOptions,
) -> Result<AnalysisReport, AnalyzeError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref)?;
    let report = analyze_bytes(path_ref.display().to_string(), &bytes, options)?;
    Ok(report)
}
