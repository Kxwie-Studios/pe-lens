#![forbid(unsafe_code)]

pub mod clr;
pub mod crypto;
pub mod diff;
pub mod disasm;
pub mod elf;
pub mod entropy;
pub mod heuristics;
pub mod html_ui;
pub mod macho;
pub mod mcp;
pub mod pdb;
pub mod pe;
pub mod report;
pub mod server;
pub mod strings;
pub mod yara;

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::crypto::{scan_crypto_constants, CryptoFinding};
use crate::entropy::{
    blake3_hex, byte_histogram, entropy_profile, sha256_hex, ByteHistogram, EntropySample,
};
use crate::heuristics::{evaluate_triage_with_crypto, TriageReport};
use crate::pe::{parse_pe, section_for_offset, PeError, PeInfo};
use crate::strings::{extract_strings_with_sections, StringTriage};
use crate::yara::generate_yara;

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
    pub byte_histogram: ByteHistogram,
    pub crypto_constants: Vec<CryptoFinding>,
    pub strings: StringTriage,
    pub yara_rule: String,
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
    let profile = entropy_profile(data, 160, |off| section_for_offset(&pe, off));
    let histogram = byte_histogram(data);
    let crypto_constants = scan_crypto_constants(data, &pe);
    let triage = evaluate_triage_with_crypto(&pe, data, &crypto_constants);
    let strings = extract_strings_with_sections(
        data,
        options.min_string_len,
        options.include_string_sample,
        |off| section_for_offset(&pe, off),
    );
    let mut report = AnalysisReport {
        target: target.into(),
        file_size: data.len(),
        sha256: sha256_hex(data),
        blake3: blake3_hex(data),
        pe,
        triage,
        entropy_profile: profile,
        byte_histogram: histogram,
        crypto_constants,
        strings,
        yara_rule: String::new(),
    };
    report.yara_rule = generate_yara(&report);
    Ok(report)
}

pub fn analyze_file(
    path: impl AsRef<Path>,
    options: &AnalyzeOptions,
) -> Result<AnalysisReport, AnalyzeError> {
    let (report, _) = analyze_file_with_bytes(path, options)?;
    Ok(report)
}

pub fn analyze_file_with_bytes(
    path: impl AsRef<Path>,
    options: &AnalyzeOptions,
) -> Result<(AnalysisReport, Vec<u8>), AnalyzeError> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref)?;
    let mut report = analyze_bytes(path_ref.display().to_string(), &bytes, options)?;
    let sec_rvas: Vec<u32> = report
        .pe
        .sections
        .iter()
        .map(|s| s.virtual_address)
        .collect();
    if let Some(pdb_info) =
        pdb::load_local_pdb_for_pe(path_ref, report.pe.pdb_path.as_deref(), &sec_rvas)
    {
        for func in &mut report.pe.functions {
            if func.name.is_none() {
                if let Some(sym) = pdb_info.rva_to_name.get(&func.rva) {
                    func.name = Some(sym.clone());
                }
            }
        }
        let mut known_rvas: std::collections::BTreeSet<u32> =
            report.pe.functions.iter().map(|f| f.rva).collect();
        for (&rva, name) in &pdb_info.rva_to_name {
            if known_rvas.insert(rva) && report.pe.functions.len() < 4096 {
                report.pe.functions.push(pe::PeFunctionEntry {
                    rva,
                    end_rva: rva,
                    size: 0,
                    name: Some(name.clone()),
                    kind: "pdb".into(),
                });
            }
        }
        report.pe.total_functions = report.pe.functions.len();
    }
    Ok((report, bytes))
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "format_kind", rename_all = "lowercase")]
pub enum BinaryReport {
    Pe(Box<AnalysisReport>),
    Elf(Box<elf::ElfReport>),
    MachO(Box<macho::MachoReport>),
}

pub fn inspect_any_bytes(
    target: impl Into<String>,
    data: &[u8],
    options: &AnalyzeOptions,
) -> Result<BinaryReport, String> {
    let name = target.into();
    if elf::is_elf(data) {
        return elf::parse_elf(name, data, options.min_string_len)
            .map(|r| BinaryReport::Elf(Box::new(r)))
            .map_err(|e| e.to_string());
    }
    if macho::is_macho(data) {
        return macho::parse_macho(name, data, options.min_string_len)
            .map(|r| BinaryReport::MachO(Box::new(r)))
            .map_err(|e| e.to_string());
    }
    analyze_bytes(name, data, options)
        .map(|r| BinaryReport::Pe(Box::new(r)))
        .map_err(|e| e.to_string())
}

pub fn inspect_any_file(
    path: impl AsRef<Path>,
    options: &AnalyzeOptions,
) -> Result<BinaryReport, String> {
    let path_ref = path.as_ref();
    let bytes = fs::read(path_ref).map_err(|e| format!("I/O error: {e}"))?;
    if elf::is_elf(&bytes) {
        return elf::parse_elf(
            path_ref.display().to_string(),
            &bytes,
            options.min_string_len,
        )
        .map(|r| BinaryReport::Elf(Box::new(r)))
        .map_err(|e| e.to_string());
    }
    if macho::is_macho(&bytes) {
        return macho::parse_macho(
            path_ref.display().to_string(),
            &bytes,
            options.min_string_len,
        )
        .map(|r| BinaryReport::MachO(Box::new(r)))
        .map_err(|e| e.to_string());
    }
    analyze_file_with_bytes(path_ref, options)
        .map(|(r, _)| BinaryReport::Pe(Box::new(r)))
        .map_err(|e| e.to_string())
}
