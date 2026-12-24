use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::crypto::CryptoFinding;
use crate::pe::PeInfo;

#[derive(Debug, Clone, Serialize)]
pub struct TriageReport {
    pub score: u8,
    pub verdict: String,
    pub signatures: Vec<SignatureMatch>,
    pub capabilities: BTreeMap<String, Vec<String>>,
    pub api_graph: ApiGraph,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignatureMatch {
    pub name: String,
    pub kind: String,
    pub evidence: String,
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
    ".bss", ".CRT", ".debug", ".00cfg", ".didat", ".didata", ".mrdata", ".gfids", ".giats",
    ".gljmp", ".eh_frame", ".sdata", ".srdata", ".arch", ".rodata", "fothk", "_RDATA", "PAGE",
    "INIT",
];

pub fn evaluate_triage(pe: &PeInfo, raw: &[u8]) -> TriageReport {
    evaluate_triage_with_crypto(pe, raw, &[])
}

pub fn evaluate_triage_with_crypto(
    pe: &PeInfo,
    raw: &[u8],
    crypto_constants: &[CryptoFinding],
) -> TriageReport {
    let mut score: u16 = 0;
    let mut findings = Vec::new();
    let mut capabilities: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let signatures = detect_signatures(pe, raw);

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
        } else if sec.raw_size > 0
            && sec.is_executable
            && sec.virtual_size >= 65536
            && sec.virtual_size > sec.raw_size.saturating_mul(10)
        {
            score += 10;
            findings.push(Finding {
                severity: "medium".into(),
                id: "virtual-size-expansion".into(),
                detail: format!(
                    "Executable section '{}' expands {}x in memory (raw={}B, virtual={}B)",
                    sec.name,
                    sec.virtual_size / sec.raw_size.max(1),
                    sec.raw_size,
                    sec.virtual_size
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

    if !pe.is_dll && !pe.is_dotnet && (pe.total_imports + pe.total_delay_imports) <= 5 {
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
        let loc_note = if ov.location == "pre-authenticode" {
            " hidden before Authenticode signature"
        } else {
            " past image end"
        };
        if ov.location == "pre-authenticode" && ov.size >= 512 {
            score += 14;
            findings.push(Finding {
                severity: "high".into(),
                id: "pre-authenticode-overlay".into(),
                detail: format!(
                    "Hidden pre-Authenticode gap of {} bytes (entropy {:.2}) at offset 0x{:x}",
                    ov.size, ov.entropy, ov.offset
                ),
            });
        } else if ov.size >= 1024 && ov.entropy >= 6.8 {
            score += 12;
            findings.push(Finding {
                severity: "medium".into(),
                id: "high-entropy-overlay".into(),
                detail: format!(
                    "High-entropy PE overlay ({} bytes, entropy {:.2}){loc_note}",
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

    if pe.checksum_stored != 0 && !pe.checksum_valid {
        score += 3;
        findings.push(Finding {
            severity: "low".into(),
            id: "invalid-pe-checksum".into(),
            detail: format!(
                "Optional header CheckSum 0x{:08x} does not match computed 0x{:08x}",
                pe.checksum_stored, pe.checksum_computed
            ),
        });
    }

    if let Some(rich) = &pe.rich_header {
        if !rich.checksum_valid {
            score += 6;
            findings.push(Finding {
                severity: "low".into(),
                id: "rich-checksum-mismatch".into(),
                detail: format!(
                    "Rich header XOR key 0x{:08x} fails Rol32 checksum validation (possible tampering)",
                    rich.xor_key
                ),
            });
        }
    }

    if !pe.is_repro && pe.timestamp == 0 {
        findings.push(Finding {
            severity: "info".into(),
            id: "zero-timestamp".into(),
            detail: "COFF TimeDateStamp is zero (stripped or synthetic build)".into(),
        });
    } else if !pe.is_repro && pe.timestamp > 0x7800_0000 {
        score += 4;
        findings.push(Finding {
            severity: "low".into(),
            id: "anomalous-timestamp".into(),
            detail: format!("Future/anomalous COFF timestamp ({})", pe.timestamp_utc),
        });
    }

    if let Some(res) = &pe.resources {
        if res.uac_level.as_deref() == Some("requireAdministrator") {
            findings.push(Finding {
                severity: "info".into(),
                id: "uac-require-admin".into(),
                detail: "Embedded manifest requests requireAdministrator UAC elevation".into(),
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

    let mut dll_map: BTreeMap<String, ApiGraphDll> = BTreeMap::new();
    let mut link_map: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

    for (dll, delay_loaded) in pe
        .imports
        .iter()
        .map(|d| (d, false))
        .chain(pe.delay_imports.iter().map(|d| (d, true)))
    {
        let key = dll.dll.to_ascii_lowercase();
        let entry_dll = dll_map.entry(key).or_insert_with(|| ApiGraphDll {
            name: dll.dll.clone(),
            import_count: 0,
            tagged_count: 0,
            delay_loaded,
        });
        entry_dll.import_count += dll.functions.len();
        if !delay_loaded {
            entry_dll.delay_loaded = false;
        }
        let canonical_name = entry_dll.name.clone();

        for func in &dll.functions {
            if let Some(bucket) = classify_api(func) {
                entry_dll.tagged_count += 1;
                let entry = capabilities.entry(bucket.to_string()).or_default();
                let tag = format!("{canonical_name}!{func}");
                if !entry.contains(&tag) {
                    entry.push(tag);
                }
                link_map
                    .entry((canonical_name.clone(), bucket.to_string()))
                    .or_default()
                    .insert(func.clone());
            }
        }
    }
    let graph_dlls: Vec<ApiGraphDll> = dll_map.into_values().collect();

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

    if capabilities.contains_key("privilege_creds") {
        score += 10;
        findings.push(Finding {
            severity: "high".into(),
            id: "privilege-cred-apis".into(),
            detail: format!(
                "Imports token privilege or credential-access APIs ({})",
                capabilities["privilege_creds"].len()
            ),
        });
    }

    if capabilities.contains_key("evasion_hooks") {
        score += 10;
        findings.push(Finding {
            severity: "high".into(),
            id: "evasion-hook-apis".into(),
            detail: format!(
                "Imports ETW/AMSI/hooking evasion APIs ({})",
                capabilities["evasion_hooks"].len()
            ),
        });
    }

    if let Some(clr) = &pe.clr {
        if clr.uncompressed_tables {
            score += 12;
            findings.push(Finding {
                severity: "medium".into(),
                id: "dotnet-uncompressed-metadata".into(),
                detail: "CLR uses uncompressed '#-' metadata stream (common in .NET obfuscators)"
                    .into(),
            });
        }
    }

    if !crypto_constants.is_empty() {
        let paired_with_packing = pe
            .sections
            .iter()
            .any(|s| (s.name != ".rsrc" && s.entropy >= 6.8) || s.is_rwx);
        if paired_with_packing {
            score += 6;
        }
        let mut algos: BTreeSet<&str> = BTreeSet::new();
        for c in crypto_constants {
            algos.insert(c.algorithm.as_str());
        }
        let list: Vec<&str> = algos.into_iter().collect();
        findings.push(Finding {
            severity: if paired_with_packing { "low" } else { "info" }.into(),
            id: "crypto-constants".into(),
            detail: format!(
                "Embedded cryptographic tables/IVs detected ({}): {}",
                crypto_constants.len(),
                list.join(", ")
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
        signatures,
        capabilities,
        api_graph: ApiGraph {
            dlls: graph_dlls,
            buckets,
            links,
        },
        findings,
    }
}

fn detect_signatures(pe: &PeInfo, raw: &[u8]) -> Vec<SignatureMatch> {
    let mut out = Vec::new();
    let sec_names: Vec<String> = pe.sections.iter().map(|s| s.name.to_ascii_lowercase()).collect();
    let has_sec = |needle: &str| sec_names.iter().any(|s| s == needle || s.starts_with(needle));

    if has_sec("upx") || has_sec(".upx") {
        out.push(SignatureMatch {
            name: "UPX".into(),
            kind: "packer".into(),
            evidence: "UPX section naming".into(),
        });
    }
    if has_sec(".vmp") {
        out.push(SignatureMatch {
            name: "VMProtect".into(),
            kind: "protector".into(),
            evidence: ".vmp section table entry".into(),
        });
    }
    if has_sec(".themida") || has_sec(".winlice") {
        out.push(SignatureMatch {
            name: "Themida / WinLicense".into(),
            kind: "protector".into(),
            evidence: "Themida/WinLicense section".into(),
        });
    }
    if has_sec(".enigma") {
        out.push(SignatureMatch {
            name: "Enigma Protector".into(),
            kind: "protector".into(),
            evidence: ".enigma section".into(),
        });
    }
    if has_sec(".aspack") || has_sec(".adata") {
        out.push(SignatureMatch {
            name: "ASPack".into(),
            kind: "packer".into(),
            evidence: "ASPack section".into(),
        });
    }
    if has_sec(".mpress") {
        out.push(SignatureMatch {
            name: "MPRESS".into(),
            kind: "packer".into(),
            evidence: ".MPRESS section".into(),
        });
    }
    if has_sec(".kwsec") || contains_bytes(raw, b"kiwi-shield") {
        out.push(SignatureMatch {
            name: "Kiwi Shield".into(),
            kind: "protector".into(),
            evidence: ".kwsec vault / anti-tamper signature".into(),
        });
    }
    if pe.is_dotnet {
        out.push(SignatureMatch {
            name: ".NET / CLR".into(),
            kind: "runtime".into(),
            evidence: "Non-zero CLR Runtime Header directory".into(),
        });
    }
    if has_sec(".gopclntab") || contains_bytes(raw, b"Go build ID:") {
        out.push(SignatureMatch {
            name: "Go".into(),
            kind: "runtime".into(),
            evidence: "Go build metadata / pclntab".into(),
        });
    }
    if contains_bytes(raw, b"rustc") || contains_bytes(raw, b"rust_eh_personality") {
        out.push(SignatureMatch {
            name: "Rust".into(),
            kind: "runtime".into(),
            evidence: "Rust runtime / panic symbols".into(),
        });
    }
    if contains_bytes(raw, b"pyi-windows-manifest-filename") || contains_bytes(raw, b"MEI\x0c\x0b\x0a\x0b\x0e") {
        out.push(SignatureMatch {
            name: "PyInstaller".into(),
            kind: "packer".into(),
            evidence: "PyInstaller MEI bootloader".into(),
        });
    }
    if contains_bytes(raw, b"NullsoftInst") {
        out.push(SignatureMatch {
            name: "NSIS Installer".into(),
            kind: "installer".into(),
            evidence: "NullsoftInst payload marker".into(),
        });
    } else if contains_bytes(raw, b"Inno Setup Setup Data") {
        out.push(SignatureMatch {
            name: "Inno Setup".into(),
            kind: "installer".into(),
            evidence: "Inno Setup payload header".into(),
        });
    }

    if let Some(rich) = &pe.rich_header {
        let tool = rich
            .entries
            .iter()
            .max_by_key(|e| e.count)
            .map(|e| format!("{} (build {})", e.tool_name, e.build_id))
            .unwrap_or_else(|| "Rich Header".into());
        out.push(SignatureMatch {
            name: "MSVC".into(),
            kind: "compiler".into(),
            evidence: tool,
        });
    } else if has_sec(".eh_frame")
        || pe
            .imports
            .iter()
            .any(|d| d.dll.to_ascii_lowercase().starts_with("libgcc") || d.dll.to_ascii_lowercase().starts_with("libstdc++"))
    {
        out.push(SignatureMatch {
            name: "MinGW / GCC".into(),
            kind: "compiler".into(),
            evidence: ".eh_frame / libgcc runtime".into(),
        });
    }

    out
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let head_cap = haystack.len().min(8 * 1024 * 1024);
    if haystack[..head_cap].windows(needle.len()).any(|w| w == needle) {
        return true;
    }
    if haystack.len() > head_cap {
        let tail_start = haystack.len().saturating_sub(4 * 1024 * 1024).max(head_cap.saturating_sub(needle.len()));
        return haystack[tail_start..].windows(needle.len()).any(|w| w == needle);
    }
    false
}

fn bucket_meta(id: &str) -> (&'static str, &'static str) {
    match id {
        "process_injection" => ("Process Injection", "high"),
        "evasion_hooks" => ("Evasion & Hooks", "high"),
        "privilege_creds" => ("Privilege & Creds", "high"),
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
            | "ntallocatevirtualmemory"
            | "writeprocessmemory"
            | "createremotethread"
            | "createremotethreadex"
            | "ntunmapviewofsection"
            | "queueuserapc"
            | "setthreadcontext"
            | "ntwritevirtualmemory"
            | "createtoolhelp32snapshot"
            | "process32firstw"
    ) {
        return Some("process_injection");
    }

    if matches!(
        name,
        "openprocess"
            | "ntopenprocess"
            | "openprocesstoken"
            | "adjusttokenprivileges"
            | "lookupprivilegevaluew"
            | "lookupprivilegevaluea"
            | "minidumpwritedump"
            | "lsaretrieveprivatedata"
            | "credenumeratew"
            | "credenumeratea"
            | "samconnect"
    ) {
        return Some("privilege_creds");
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
            | "rtlmovememory"
    ) {
        return Some("memory_protection");
    }

    if matches!(
        name,
        "etweventwrite"
            | "nttraceevent"
            | "amsiscanbuffer"
            | "amsiinitialize"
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
