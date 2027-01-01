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
    pub offset: usize,
    pub section: String,
}

pub fn extract_strings(data: &[u8], min_len: usize, include_sample: bool) -> StringTriage {
    extract_strings_with_sections(data, min_len, include_sample, |_| "unknown".to_string())
}

pub fn extract_strings_with_sections<F>(
    data: &[u8],
    min_len: usize,
    include_sample: bool,
    section_lookup: F,
) -> StringTriage
where
    F: Fn(usize) -> String,
{
    let min_len = min_len.max(4);
    let mut ascii_count = 0usize;
    let mut utf16_count = 0usize;
    let mut indicators = Vec::new();
    let mut seen_indicators = BTreeSet::new();
    let mut ascii_sample = Vec::new();
    let mut wide_sample = Vec::new();

    let mut run = Vec::new();
    let mut run_start = 0usize;
    for (idx, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if run.is_empty() {
                run_start = idx;
            }
            run.push(b);
        } else {
            if run.len() >= min_len {
                ascii_count += 1;
                if let Ok(s) = std::str::from_utf8(&run) {
                    record_string(
                        s,
                        run_start,
                        include_sample,
                        60,
                        &mut ascii_sample,
                        &mut indicators,
                        &mut seen_indicators,
                        &section_lookup,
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
                run_start,
                include_sample,
                60,
                &mut ascii_sample,
                &mut indicators,
                &mut seen_indicators,
                &section_lookup,
            );
        }
    }

    let mut wide_run = String::new();
    let mut wide_start = 0usize;
    let mut le_candidates: Vec<(usize, usize, String)> = Vec::new();
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            if wide_run.is_empty() {
                wide_start = i;
            }
            wide_run.push(lo as char);
            i += 2;
        } else {
            if wide_run.len() >= min_len {
                let end = wide_start + wide_run.len() * 2;
                le_candidates.push((wide_start, end, std::mem::take(&mut wide_run)));
            } else {
                wide_run.clear();
            }
            i += 1;
        }
    }
    if wide_run.len() >= min_len {
        let end = wide_start + wide_run.len() * 2;
        le_candidates.push((wide_start, end, wide_run));
    }

    let mut be_run = String::new();
    let mut be_start = 0usize;
    let mut be_candidates: Vec<(usize, usize, String)> = Vec::new();
    let mut j = 0usize;
    while j + 1 < data.len() {
        let hi = data[j];
        let lo = data[j + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            if be_run.is_empty() {
                be_start = j;
            }
            be_run.push(lo as char);
            j += 2;
        } else {
            if be_run.len() >= min_len && be_run.len() >= 6 {
                let end = be_start + be_run.len() * 2;
                be_candidates.push((be_start, end, std::mem::take(&mut be_run)));
            } else {
                be_run.clear();
            }
            j += 1;
        }
    }
    if be_run.len() >= min_len && be_run.len() >= 6 {
        let end = be_start + be_run.len() * 2;
        be_candidates.push((be_start, end, be_run));
    }

    let mut le_superseded = vec![false; le_candidates.len()];
    let mut kept_be: Vec<(usize, String)> = Vec::new();
    for (be_s, be_e, be_str) in be_candidates {
        let mut idx = le_candidates.partition_point(|&(_, le_e, _)| le_e <= be_s);
        let mut keep_be = true;
        let mut beat_indices = Vec::new();
        while idx < le_candidates.len() {
            let (le_s, _le_e, ref le_str) = le_candidates[idx];
            if le_s >= be_e {
                break;
            }
            if be_str.len() > le_str.len() {
                beat_indices.push(idx);
            } else {
                keep_be = false;
                break;
            }
            idx += 1;
        }
        if keep_be {
            for k in beat_indices {
                le_superseded[k] = true;
            }
            kept_be.push((be_s, be_str));
        }
    }

    for ((le_s, _, le_str), sup) in le_candidates.into_iter().zip(le_superseded) {
        if !sup {
            utf16_count += 1;
            record_string(
                &le_str,
                le_s,
                include_sample,
                40,
                &mut wide_sample,
                &mut indicators,
                &mut seen_indicators,
                &section_lookup,
            );
        }
    }
    for (be_s, be_str) in kept_be {
        utf16_count += 1;
        record_string(
            &be_str,
            be_s,
            include_sample,
            40,
            &mut wide_sample,
            &mut indicators,
            &mut seen_indicators,
            &section_lookup,
        );
    }

    let mut sample = ascii_sample;
    sample.extend(wide_sample);

    StringTriage {
        ascii_count,
        utf16_count,
        indicators,
        sample,
    }
}

#[allow(clippy::too_many_arguments)]
fn record_string<F>(
    s: &str,
    offset: usize,
    include_sample: bool,
    sample_cap: usize,
    sample: &mut Vec<String>,
    indicators: &mut Vec<Indicator>,
    seen: &mut BTreeSet<String>,
    section_lookup: &F,
) where
    F: Fn(usize) -> String,
{
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return;
    }
    if include_sample && sample.len() < sample_cap {
        sample.push(trimmed.to_string());
    }
    if indicators.len() >= 96 {
        return;
    }
    for (kind, value) in extract_indicators(trimmed) {
        if indicators.len() >= 96 {
            break;
        }
        let key = format!("{kind}:{value}");
        if seen.insert(key) {
            indicators.push(Indicator {
                kind: kind.to_string(),
                value,
                offset,
                section: section_lookup(offset),
            });
        }
    }
}

fn extract_indicators(s: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let lower = s.to_ascii_lowercase();

    for scheme in ["https://", "http://", "wss://", "ws://", "ftp://"] {
        if let Some(pos) = lower.find(scheme) {
            let tail = &s[pos..];
            let end = tail
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ';')
                })
                .unwrap_or(tail.len());
            let url = &tail[..end];
            if url.len() > scheme.len() + 3 {
                out.push(("url", url.to_string()));
            }
        }
    }

    if lower.contains("hkey_local_machine")
        || lower.contains("hkey_current_user")
        || lower.contains("hklm\\")
        || lower.contains("hkcu\\")
        || lower.contains("software\\microsoft\\windows\\currentversion")
    {
        out.push(("registry", s.to_string()));
    }

    if lower.ends_with(".pdb") && (s.contains('\\') || s.contains('/')) {
        out.push(("pdb", s.to_string()));
    }

    if lower.contains("\\\\.\\pipe\\") || lower.contains("\\\\?\\pipe\\") {
        out.push(("pipe", s.to_string()));
    } else if s.starts_with("\\\\")
        && s.len() > 5
        && s[2..].contains('\\')
        && !s.starts_with("\\\\?\\")
        && !s.starts_with("\\\\.\\")
    {
        out.push(("unc", s.to_string()));
    }

    if lower.contains("powershell")
        || lower.contains("-encodedcommand")
        || lower.contains("invoke-expression")
        || lower.contains("frombase64string")
    {
        out.push(("script", s.chars().take(160).collect()));
    }

    if looks_like_ipv4(s) {
        out.push(("ipv4", s.to_string()));
    }

    out
}

fn looks_like_ipv4(s: &str) -> bool {
    if s.len() < 7 || s.len() > 15 {
        return false;
    }
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4
            || part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
        let Ok(v) = part.parse::<u8>() else {
            return false;
        };
        octets[count] = v;
        count += 1;
    }
    if count != 4 {
        return false;
    }
    if octets[0] == 0
        || octets == [127, 0, 0, 1]
        || octets == [255, 255, 255, 255]
        || (octets[2] == 0 && octets[3] == 0 && octets[0] <= 12)
    {
        return false;
    }
    true
}
