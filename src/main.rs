#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process;

use pe_lens::diff::diff_reports_with_bytes;
use pe_lens::elf::{format_elf_text, is_elf, parse_elf};
use pe_lens::html_ui::render_html;
use pe_lens::macho::{format_macho_text, is_macho, parse_macho};
use pe_lens::mcp::serve_mcp_stdio;
use pe_lens::report::{format_diff_text, format_text_extended};
use pe_lens::server::{serve_ui_multi, serve_ui_with_bytes};
use pe_lens::{analyze_file, analyze_file_with_bytes, AnalyzeOptions};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(err) = serve_ui_with_bytes(None, 0, true, true) {
            eprintln!("error: failed to launch GUI workstation: {err}");
            process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("pe-lens {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args[0] == "ui" {
        run_ui_command(&args[1..]);
        return;
    }

    if args[0] == "diff" {
        run_diff_command(&args[1..]);
        return;
    }

    if args[0] == "batch" {
        run_batch_command(&args[1..]);
        return;
    }

    if args[0] == "mcp" {
        if let Err(err) = serve_mcp_stdio() {
            eprintln!("error: MCP server failed: {err}");
            process::exit(1);
        }
        return;
    }

    let mut target: Option<String> = None;
    let mut json = false;
    let mut yara_only = false;
    let mut html_out: Option<String> = None;
    let mut launch_ui = false;
    let mut browser_tab = false;
    let mut port: u16 = 0;
    let mut no_open = false;
    let mut show_imports = false;
    let mut show_strings = false;
    let mut show_graph = false;
    let mut show_disasm = false;
    let mut min_str = 5usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--yara" => yara_only = true,
            "--imports" => show_imports = true,
            "--strings" => show_strings = true,
            "--graph" => show_graph = true,
            "--disasm" => show_disasm = true,
            "--ui" => launch_ui = true,
            "--browser" => browser_tab = true,
            "--no-open" => no_open = true,
            "--port" => {
                i += 1;
                port = parse_port(args.get(i));
            }
            "--html" => {
                i += 1;
                let Some(path) = args.get(i) else {
                    eprintln!("error: --html requires an output file path");
                    process::exit(2);
                };
                html_out = Some(path.clone());
            }
            "--min-str" => {
                i += 1;
                match args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v >= 4 => min_str = v,
                    _ => {
                        eprintln!("error: --min-str must be an integer >= 4");
                        process::exit(2);
                    }
                }
            }
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown flag '{flag}'");
                process::exit(2);
            }
            path => {
                if target.is_some() {
                    eprintln!("error: expected a single input PE path");
                    process::exit(2);
                }
                target = Some(path.to_string());
            }
        }
        i += 1;
    }

    let Some(path) = target else {
        if launch_ui {
            if let Err(err) = serve_ui_with_bytes(None, port, !no_open, !browser_tab) {
                eprintln!("error: failed to launch GUI server: {err}");
                process::exit(1);
            }
            return;
        }
        print_usage();
        process::exit(2);
    };

    let options = AnalyzeOptions {
        min_string_len: min_str,
        include_string_sample: show_strings || launch_ui || html_out.is_some(),
    };

    if let Ok(peek) = fs::read(&path) {
        if is_elf(&peek) {
            match parse_elf(&path, &peek, min_str) {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        print!("{}", format_elf_text(&rep, show_disasm));
                    }
                    return;
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    process::exit(1);
                }
            }
        }
        if is_macho(&peek) {
            match parse_macho(&path, &peek, min_str) {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        print!("{}", format_macho_text(&rep, show_disasm));
                    }
                    return;
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    process::exit(1);
                }
            }
        }
    }

    let (report, raw_bytes) = match analyze_file_with_bytes(&path, &options) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    };

    if let Some(out_path) = html_out {
        let html = render_html(Some(&report), false);
        if let Err(err) = fs::write(&out_path, html) {
            eprintln!("error: failed to write HTML report '{out_path}': {err}");
            process::exit(1);
        }
        println!("Wrote interactive HTML report to {out_path}");
        if !launch_ui && !json && !yara_only {
            return;
        }
    }

    if launch_ui {
        if let Err(err) =
            serve_ui_with_bytes(Some((report, raw_bytes)), port, !no_open, !browser_tab)
        {
            eprintln!("error: failed to launch GUI server: {err}");
            process::exit(1);
        }
        return;
    }

    if yara_only {
        print!("{}", report.yara_rule);
        return;
    }

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(serialized) => println!("{serialized}"),
            Err(err) => {
                eprintln!("error: failed to serialize report: {err}");
                process::exit(1);
            }
        }
    } else {
        print!(
            "{}",
            format_text_extended(&report, show_imports, show_strings, show_graph, show_disasm)
        );
    }
}

fn run_ui_command(args: &[String]) {
    let mut targets: Vec<String> = Vec::new();
    let mut port: u16 = 0;
    let mut no_open = false;
    let mut browser_tab = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = parse_port(args.get(i));
            }
            "--no-open" => no_open = true,
            "--browser" => browser_tab = true,
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown flag '{flag}'");
                process::exit(2);
            }
            path => targets.push(path.to_string()),
        }
        i += 1;
    }

    let opts = AnalyzeOptions {
        min_string_len: 5,
        include_string_sample: true,
    };
    let mut initial = Vec::with_capacity(targets.len());
    for path in targets {
        match analyze_file_with_bytes(&path, &opts) {
            Ok(r) => initial.push(r),
            Err(err) => {
                eprintln!("error ({path}): {err}");
                process::exit(1);
            }
        }
    }

    if let Err(err) = serve_ui_multi(initial, port, !no_open, !browser_tab) {
        eprintln!("error: failed to launch GUI server: {err}");
        process::exit(1);
    }
}

fn collect_pe_files(path: &std::path::Path, recursive: bool, out: &mut Vec<std::path::PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() && recursive {
            collect_pe_files(&p, true, out);
        } else if p.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(ext.as_str(), "exe" | "dll" | "sys" | "ocx" | "scr" | "efi") {
                out.push(p);
            }
        }
    }
}

fn run_batch_command(args: &[String]) {
    let mut json = false;
    let mut recursive = false;
    let mut inputs = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "--recursive" | "-r" => recursive = true,
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown flag '{flag}'");
                process::exit(2);
            }
            p => inputs.push(std::path::PathBuf::from(p)),
        }
    }
    if inputs.is_empty() {
        eprintln!("usage: pe-lens batch <file_or_dir>... [--recursive] [--json]");
        process::exit(2);
    }

    let mut files = Vec::new();
    for inp in &inputs {
        collect_pe_files(inp, recursive, &mut files);
    }
    files.sort();
    files.dedup();

    let opts = AnalyzeOptions::default();
    let mut rows = Vec::new();
    for f in &files {
        if let Ok(rep) = analyze_file(f, &opts) {
            rows.push(rep);
        }
    }
    rows.sort_by(|a, b| {
        b.triage
            .score
            .cmp(&a.triage.score)
            .then_with(|| a.target.cmp(&b.target))
    });

    if json {
        let summary: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "target": r.target,
                    "score": r.triage.score,
                    "verdict": r.triage.verdict,
                    "arch": r.pe.machine,
                    "file_size": r.file_size,
                    "sha256": r.sha256,
                    "imphash": r.pe.imphash,
                    "signatures": r.triage.signatures.iter().map(|s| &s.name).collect::<Vec<_>>(),
                    "findings": r.triage.findings.len(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).unwrap_or_default()
        );
    } else {
        println!(
            "{:<5} {:<21} {:<7} {:<10} {:<18} TARGET",
            "SCORE", "VERDICT", "ARCH", "SIZE", "IMPHASH"
        );
        for r in &rows {
            let imp =
                r.pe.imphash
                    .as_deref()
                    .map(|s| &s[..s.len().min(16)])
                    .unwrap_or("-");
            println!(
                "{:<5} {:<21} {:<7} {:<10} {:<18} {}",
                r.triage.score, r.triage.verdict, r.pe.machine, r.file_size, imp, r.target
            );
        }
        println!("\nScanned {} PE file(s).", rows.len());
    }
}

fn run_diff_command(args: &[String]) {
    let mut json = false;
    let mut paths = Vec::new();
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            eprintln!("error: unknown flag '{arg}'");
            process::exit(2);
        } else {
            paths.push(arg.as_str());
        }
    }
    if paths.len() != 2 {
        eprintln!("usage: pe-lens diff <baseline.exe> <candidate.exe> [--json]");
        process::exit(2);
    }
    let opts = AnalyzeOptions::default();
    let (base, base_raw) = match analyze_file_with_bytes(paths[0], &opts) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error reading baseline: {err}");
            process::exit(1);
        }
    };
    let (cand, cand_raw) = match analyze_file_with_bytes(paths[1], &opts) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error reading candidate: {err}");
            process::exit(1);
        }
    };
    let diff = diff_reports_with_bytes(&base, &base_raw, &cand, &cand_raw);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&diff).unwrap_or_default()
        );
    } else {
        print!("{}", format_diff_text(&diff));
    }
}

fn parse_port(val: Option<&String>) -> u16 {
    match val.and_then(|s| s.parse::<u16>().ok()) {
        Some(p) => p,
        None => {
            eprintln!("error: --port requires a valid port number (0-65535)");
            process::exit(2);
        }
    }
}

fn print_usage() {
    println!(
        "pe-lens {} - PE32+/ELF/Mach-O binary & reverse-engineering workstation\n\n\
         USAGE:\n    \
         pe-lens                           Launch visual GUI workstation (default on double-click)\n    \
         pe-lens <file> [OPTIONS]          Inspect PE32+, ELF32/64, or Mach-O 64/Universal binary\n    \
         pe-lens ui [file...] [--port <n>] [--browser] [--no-open]\n    \
         pe-lens diff <baseline> <candidate> [--json]\n    \
         pe-lens batch <file_or_dir>... [--recursive] [--json]\n    \
         pe-lens mcp                       Start stdio JSON-RPC 2.0 MCP server for LLM agents\n\n\
         OPTIONS:\n    \
         --ui              Open interactive visual workstation GUI\n    \
         --browser         Open GUI in a regular browser tab instead of standalone app window\n    \
         --html <file>     Export standalone offline interactive HTML report\n    \
         --graph           Show Unicode entropy sparkline and section bars in CLI\n    \
         --disasm          Show EntryPoint x86/x86_64 disassembly in CLI\n    \
         --yara            Emit ready-to-use YARA rule to stdout\n    \
         --json            Output structured JSON report\n    \
         --imports         Include full imported & delay-loaded symbol lists\n    \
         --strings         Include extracted string sample and indicators\n    \
         --min-str <n>     Minimum string length (default: 5, min: 4)\n    \
         --port <n>        Bind local GUI server to a specific port (default: auto)\n    \
         --no-open         Start GUI server without auto-opening a window\n    \
         -V, --version     Print version\n    \
         -h, --help        Print help",
        env!("CARGO_PKG_VERSION")
    );
}
