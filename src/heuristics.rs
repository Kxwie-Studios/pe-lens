use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::pe::PeInfo;

#[derive(Debug, Clone, Serialize)]
pub struct TriageReport {
    pub score: u8,
    pub verdict: String,
    pub capabilities: BTreeMap<String, Vec<String>>,
    pub api_graph: ApiGraph,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiGraph {
    pub dlls: Vec<ApiGraphDll>,
    pub buckets: Vec<ApiGraphBucket>,
    pub links: Vec<ApiGraphLink>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiGraphDll {
    pub name: String,
    pub import_count: usize,
    pub tagged_count: usize,
    pub delay_loaded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiGraphBucket {
    pub id: String,
    pub label: String,
    pub risk: String,
    pub apis: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiGraphLink {
    pub dll: String,
    pub bucket: String,
    pub apis: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: String,
    pub id: String,
    pub detail: String,
}

const STANDARD_SECTIONS: &[&str] = &[
    ".text", ".rdata", ".data", ".pdata", ".xdata", ".rsrc", ".reloc", ".idata", ".edata", ".tls",
    ".bss", ".CRT", ".debug", ".00cfg", ".didat", "fothk", "_RDATA", "PAGE", "INIT",
];

pub fn evaluate_triage(pe: &PeInfo) -> TriageReport {
    let mut score: u16 = 0;
    let mut findings = Vec::new();
    let mut capabilities: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for sec in &pe.sections {
        if sec.is_rwx {
            score += 24;
            findings.push(Finding {
                severity: "high".into(),
                id: "rwx-section".into(),
                detail: format!(
                    "Section '{}' is writable and executable ({})",
                    sec.name, sec.permissions
                ),
            });
        }

        let is_resource = sec.name == ".rsrc";
        if sec.raw_size > 0 && sec.entropy >= 7.2 && (!is_resource || sec.entropy >= 7.8) {
            score += 22;
            findings.push(Finding {
                severity: "high".into(),
                id: "high-entropy-section".into(),
                detail: format!(
                    "Section '{}' has high entropy ({:.2} bits/byte; peak {:.2})",
                    sec.name, sec.entropy, sec.peak_entropy
                ),
            });
        } else if sec.raw_size > 0 && sec.entropy >= 6.8 && !is_resource {
            score += 10;
            findings.push(Finding {
                severity: "medium".into(),
                id: "elevated-entropy-section".into(),
                detail: format!(
                    "Section '{}' has elevated entropy ({:.2} bits/byte; peak {:.2})",
                    sec.name, sec.entropy, sec.peak_entropy
                ),
            });
        } else if sec.raw_size >= 1024 && !is_resource && sec.peak_entropy >= 7.6 {
            score += 8;
            findings.push(Finding {
                severity: "medium".into(),
                id: "localized-high-entropy".into(),
                detail: format!(
                    "Section '{}' contains a high-entropy region (peak {:.2} vs avg {:.2})",
                    sec.name, sec.peak_entropy, sec.entropy
                ),
            });
        }

        if sec.raw_size == 0 && sec.virtual_size >= 4096 && sec.is_executable {
            score += 18;
            findings.push(Finding {
                severity: "high".into(),
                id: "zero-raw-exec-section".into(),
                detail: format!(
                    "Executable section '{}' has raw_size=0 and virtual_size={} bytes",
                    sec.name, sec.virtual_size
                ),
            });
        }

        if !STANDARD_SECTIONS.iter().any(|&std_name| std_name == sec.name) {
            score += 5;
            findings.push(Finding {
                severity: "low".into(),
                id: "nonstandard-section".into(),
                detail: format!(
                    "Non-standard section name '{}' ({}, entropy {:.2})",
                    sec.name, sec.permissions, sec.entropy
                ),
            });
        }
    }

    if let Some(ep_sec) = &pe.entry_section {
        if ep_sec != ".text" && ep_sec != "INIT" {
            score += 12;
            findings.push(Finding {
                severity: "medium".into(),
                id: "unusual-entrypoint-section".into(),
                detail: format!(
                    "Entry point RVA 0x{:x} resides in '{}' instead of .text",
                    pe.entry_point_rva, ep_sec
                ),
            });
        }
    } else if pe.entry_point_rva != 0 {
        score += 16;
        findings.push(Finding {
            severity: "high".into(),
            id: "unmapped-entrypoint".into(),
            detail: format!(
                "Entry point RVA 0x{:x} does not map to any section",
                pe.entry_point_rva
            ),
        });
    }

    if !pe.tls_callbacks.is_empty() {
        score += 14;
        findings.push(Finding {
            severity: "medium".into(),
            id: "tls-callbacks".into(),
            detail: format!(
                "Binary registers {} TLS pre-entrypoint callback(s)",
                pe.tls_callbacks.len()
            ),
        });
    }

    if !pe.is_dll && (pe.total_imports + pe.total_delay_imports) <= 5 {
        score += 14;
        findings.push(Finding {
            severity: "medium".into(),
            id: "minimal-import-table".into(),
            detail: format!(
                "Executable imports only {} symbol(s); likely dynamic API resolution or packer stub",
                pe.total_imports + pe.total_delay_imports
            ),
        });
    }

    if let Some(ov) = &pe.overlay {
        if ov.size >= 1024 && ov.entropy >= 6.8 {
            score += 12;
            findings.push(Finding {
                severity: "medium".into(),
                id: "high-entropy-overlay".into(),
                detail: format!(
                    "High-entropy PE overlay ({} bytes, entropy {:.2}) past image end",
                    ov.size, ov.entropy
                ),
            });
        } else if ov.size > 0 {
            findings.push(Finding {
                severity: "info".into(),
                id: "pe-overlay".into(),
                detail: format!(
                    "Appended overlay of {} bytes (entropy {:.2}) at offset 0x{:x}",
                    ov.size, ov.entropy, ov.offset
                ),
            });
        }
    }

    if !pe.mitigations.aslr || !pe.mitigations.dep {
        score += 4;
        findings.push(Finding {
            severity: "low".into(),
            id: "missing-mitigations".into(),
            detail: format!(
                "Missing baseline exploit mitigations (ASLR={}, DEP={})",
                pe.mitigations.aslr, pe.mitigations.dep
            ),
        });
    }

    let mut graph_dlls = Vec::new();
    let mut link_map: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

    for (dll, delay_loaded) in pe
        .imports
        .iter()
        .map(|d| (d, false))
        .chain(pe.delay_imports.iter().map(|d| (d, true)))
    {
        let mut tagged = 0usize;
        for func in &dll.functions {
            if let Some(bucket) = classify_api(func) {
                tagged += 1;
                let entry = capabilities.entry(bucket.to_string()).or_default();
                let tag = format!("{}!{}", dll.dll, func);
                if !entry.contains(&tag) {
                    entry.push(tag);
                }
                link_map
                    .entry((dll.dll.clone(), bucket.to_string()))
                    .or_default()
                    .insert(func.clone());
            }
        }
        graph_dlls.push(ApiGraphDll {
            name: dll.dll.clone(),
            import_count: dll.functions.len(),
            tagged_count: tagged,
            delay_loaded,
        });
    }

    if let Some(ad) = capabilities.get("anti_debug") {
        let non_crt = ad.iter().any(|api| {
            let lower = api.to_ascii_lowercase();
            lower.ends_with("!checkremotedebuggerpresent")
                || lower.ends_with("!ntqueryinformationprocess")
                || lower.ends_with("!ntsetinformationthread")
        });
        if non_crt {
            score += 10;
            findings.push(Finding {
                severity: "medium".into(),
                id: "anti-debug-apis".into(),
                detail: format!("Imports active anti-debugging APIs ({})", ad.len()),
            });
        }
    }

    if capabilities.contains_key("process_injection") {
        score += 12;
        findings.push(Finding {
            severity: "high".into(),
            id: "process-injection-apis".into(),
            detail: format!(
                "Imports cross-process memory/thread manipulation APIs ({})",
                capabilities["process_injection"].len()
            ),
        });
    }

    let buckets = capabilities
        .iter()
        .map(|(id, apis)| {
            let (label, risk) = bucket_meta(id);
            ApiGraphBucket {
                id: id.clone(),
                label: label.to_string(),
                risk: risk.to_string(),
                apis: apis.clone(),
            }
        })
        .collect();

    let links = link_map
        .into_iter()
        .map(|((dll, bucket), apis)| ApiGraphLink {
            dll,
            bucket,
            apis: apis.into_iter().collect(),
        })
        .collect();

    let clamped = score.min(100) as u8;
    let verdict = if clamped >= 50 {
        "packed-or-obfuscated"
    } else if clamped >= 20 {
        "hardened"
    } else {
        "clean"
    }
    .to_string();

    TriageReport {
        score: clamped,
        verdict,
        capabilities,
        api_graph: ApiGraph {
            dlls: graph_dlls,
            buckets,
            links,
        },
        findings,
    }
}

fn bucket_meta(id: &str) -> (&'static str, &'static str) {
    match id {
        "process_injection" => ("Process Injection", "high"),
        "evasion_hooks" => ("Evasion & Hooks", "high"),
        "anti_debug" => ("Anti-Debug", "medium"),
        "memory_protection" => ("Memory Protection", "medium"),
        "dynamic_resolution" => ("Dynamic Resolution", "medium"),
        "persistence" => ("Persistence", "medium"),
        "execution" => ("Process Execution", "medium"),
        "networking" => ("Networking", "low"),
        "crypto" => ("Cryptography", "low"),
        _ => ("Capability", "info"),
    }
}

fn classify_api(func: &str) -> Option<&'static str> {
    let lower = func.to_ascii_lowercase();
    let name = lower.as_str();

    if matches!(
        name,
        "isdebuggerpresent"
            | "checkremotedebuggerpresent"
            | "ntqueryinformationprocess"
            | "ntsetinformationthread"
            | "outputdebugstringa"
            | "outputdebugstringw"
            | "setunhandledexceptionfilter"
    ) {
        return Some("anti_debug");
    }

    if matches!(
        name,
        "virtualallocex"
            | "writeprocessmemory"
            | "createremotethread"
            | "createremotethreadex"
            | "ntunmapviewofsection"
            | "queueuserapc"
            | "setthreadcontext"
            | "ntwritevirtualmemory"
    ) {
        return Some("process_injection");
    }

    if matches!(
        name,
        "loadlibrarya"
            | "loadlibraryw"
            | "loadlibraryexa"
            | "loadlibraryexw"
            | "getprocaddress"
            | "ldrloaddll"
            | "ldrgetprocedureaddress"
    ) {
        return Some("dynamic_resolution");
    }

    if matches!(
        name,
        "virtualprotect"
            | "virtualprotectex"
            | "virtualalloc"
            | "virtuallock"
            | "ntprotectvirtualmemory"
    ) {
        return Some("memory_protection");
    }

    if matches!(
        name,
        "etweventwrite"
            | "queryalltracesw"
            | "ntquerysysteminformation"
            | "setwindowshookexa"
            | "setwindowshookexw"
            | "addvectoredexceptionhandler"
    ) {
        return Some("evasion_hooks");
    }

    if name.starts_with("bcrypt")
        || name.starts_with("ncrypt")
        || matches!(
            name,
            "cryptprotectdata" | "cryptunprotectdata" | "cryptacquirecontextw" | "cryptacquirecontexta"
        )
    {
        return Some("crypto");
    }

    if name.starts_with("winhttp")
        || name.starts_with("internetopen")
        || name.starts_with("httpopenrequest")
        || matches!(
            name,
            "wsastartup" | "connect" | "send" | "recv" | "getaddrinfo" | "urldownloadtofilew" | "urldownloadtofilea"
        )
    {
        return Some("networking");
    }

    if name.starts_with("regsetvalue")
        || name.starts_with("regcreatekey")
        || matches!(
            name,
            "createservicew" | "createservicea" | "openscmanagerw" | "openscmanagera" | "startservicew"
        )
    {
        return Some("persistence");
    }

    if matches!(
        name,
        "createprocessw" | "createprocessa" | "shellexecutew" | "shellexecuteexw" | "winexec" | "ntcreateprocessex" | "ntcreatethreadex"
    ) {
        return Some("execution");
    }

    None
}
