use std::collections::BTreeSet;

use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct StringTriage {
    pub ascii_count: usize,
    pub utf16_count: usize,
    pub indicators: Vec<Indicator>,
    pub sample: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Indicator {
    pub kind: String,
    pub value: String,
}

pub fn extract_strings(data: &[u8], min_len: usize, include_sample: bool) -> StringTriage {
    let min_len = min_len.max(4);
    let mut ascii_count = 0usize;
    let mut utf16_count = 0usize;
    let mut indicators = Vec::new();
    let mut seen_indicators = BTreeSet::new();
    let mut sample = Vec::new();

    let mut run = Vec::new();
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            run.push(b);
        } else {
            if run.len() >= min_len {
                ascii_count += 1;
                if let Ok(s) = std::str::from_utf8(&run) {
                    record_string(
                        s,
                        include_sample,
                        &mut sample,
                        &mut indicators,
                        &mut seen_indicators,
                    );
                }
            }
            run.clear();
        }
    }
    if run.len() >= min_len {
        ascii_count += 1;
        if let Ok(s) = std::str::from_utf8(&run) {
            record_string(
                s,
                include_sample,
                &mut sample,
                &mut indicators,
                &mut seen_indicators,
            );
        }
    }

    let mut wide_run = String::new();
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            wide_run.push(lo as char);
            i += 2;
        } else {
            if wide_run.len() >= min_len {
                utf16_count += 1;
                record_string(
                    &wide_run,
                    include_sample,
                    &mut sample,
                    &mut indicators,
                    &mut seen_indicators,
                );
            }
            wide_run.clear();
            i += 1;
        }
    }
    if wide_run.len() >= min_len {
        utf16_count += 1;
        record_string(
            &wide_run,
            include_sample,
            &mut sample,
            &mut indicators,
            &mut seen_indicators,
        );
    }

    StringTriage {
        ascii_count,
        utf16_count,
        indicators,
        sample,
    }
}

fn record_string(
    s: &str,
    include_sample: bool,
    sample: &mut Vec<String>,
    indicators: &mut Vec<Indicator>,
    seen: &mut BTreeSet<String>,
) {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return;
    }
    if include_sample && sample.len() < 80 {
        sample.push(trimmed.to_string());
    }
    if indicators.len() >= 64 {
        return;
    }
    if let Some(kind) = classify_indicator(trimmed) {
        let key = format!("{kind}:{trimmed}");
        if seen.insert(key) {
            indicators.push(Indicator {
                kind: kind.to_string(),
                value: trimmed.to_string(),
            });
        }
    }
}

fn classify_indicator(s: &str) -> Option<&'static str> {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ws://") {
        return Some("url");
    }
    if lower.contains("hkey_local_machine")
        || lower.contains("hkey_current_user")
        || lower.contains("software\\microsoft\\windows\\currentversion")
    {
        return Some("registry");
    }
    if lower.ends_with(".pdb") && (s.contains('\\') || s.contains('/')) {
        return Some("pdb");
    }
    if looks_like_ipv4(s) {
        return Some("ipv4");
    }
    None
}

fn looks_like_ipv4(s: &str) -> bool {
    if s.len() < 7 || s.len() > 15 {
        return false;
    }
    let mut parts = s.split('.');
    let mut count = 0u8;
    for part in parts.by_ref() {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4 && s != "0.0.0.0"
}
