#![forbid(unsafe_code)]

use std::env;
use std::process;

use pe_lens::report::format_text;
use pe_lens::{analyze_file, AnalyzeOptions};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("pe-lens {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let mut target: Option<String> = None;
    let mut json = false;
    let mut show_imports = false;
    let mut show_strings = false;
    let mut min_str = 5usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--imports" => show_imports = true,
            "--strings" => show_strings = true,
            "--min-str" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --min-str requires a positive integer");
                    process::exit(2);
                }
                match args[i].parse::<usize>() {
                    Ok(v) if v >= 4 => min_str = v,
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
        print_usage();
        process::exit(2);
    };

    let options = AnalyzeOptions {
        min_string_len: min_str,
        include_string_sample: show_strings,
    };

    match analyze_file(&path, &options) {
        Ok(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(serialized) => println!("{serialized}"),
                    Err(err) => {
                        eprintln!("error: failed to serialize report: {err}");
                        process::exit(1);
                    }
                }
            } else {
                print!("{}", format_text(&report, show_imports, show_strings));
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(1);
        }
    }
}

fn print_usage() {
    println!(
        "pe-lens {} - PE32+ binary & obfuscation analyzer\n\n\
         USAGE:\n    pe-lens <file> [OPTIONS]\n\n\
         OPTIONS:\n    --json            Output structured JSON report\n    \
         --imports         Include full imported symbol list in text output\n    \
         --strings         Include extracted string sample and indicators\n    \
         --min-str <n>     Minimum string length (default: 5, min: 4)\n    \
         -V, --version     Print version\n    \
         -h, --help        Print help",
        env!("CARGO_PKG_VERSION")
    );
}
