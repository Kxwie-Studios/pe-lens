use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use pe_lens::diff::diff_reports;
use pe_lens::disasm::{
    build_entry_cfg, disassemble_arm64, disassemble_entry, disassemble_entry_with_iat,
};
use pe_lens::entropy::{byte_histogram, md5_hex};
use pe_lens::html_ui::{render_html, render_html_session};
use pe_lens::report::format_text_extended;
use pe_lens::server::{handle_connection_with_csrf, handle_connection_with_store, SessionState};
use pe_lens::strings::extract_strings;
use pe_lens::{analyze_bytes, AnalyzeOptions};

struct PeFixture {
    sec_name: [u8; 8],
    sec_chars: u32,
    sec_payload: Vec<u8>,
    with_rich: bool,
    with_tls: bool,
    with_imports: bool,
    overlay: Vec<u8>,
}

fn build_synthetic_pe64(fixture: &PeFixture) -> Vec<u8> {
    let pe_offset: usize = 0x100;
    let opt_size: usize = 240;
    let num_sections: usize = if fixture.with_imports || fixture.with_tls {
        2
    } else {
        1
    };
    let headers_raw_size: usize = 0x400;

    let mut buf = vec![0u8; headers_raw_size];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&(pe_offset as u32).to_le_bytes());

    if fixture.with_rich {
        let key: u32 = 0x1234_5678;
        let words: [u32; 6] = [
            0x536e_6144 ^ key,
            key,
            key,
            key,
            ((0x0104u32 << 16) | 30704) ^ key,
            7 ^ key,
        ];
        for (i, w) in words.iter().enumerate() {
            let off = 0x80 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        buf[0x98..0x9c].copy_from_slice(b"Rich");
        buf[0x9c..0xa0].copy_from_slice(&key.to_le_bytes());
    }

    buf[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_offset + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&(num_sections as u16).to_le_bytes());
    buf[coff + 4..coff + 8].copy_from_slice(&0x6600_0000u32.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    buf[opt + 56..opt + 60].copy_from_slice(&0x4000u32.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&(headers_raw_size as u32).to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    buf[opt + 70..opt + 72].copy_from_slice(&0x8160u16.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

    let sec0_raw_off = headers_raw_size as u32;
    let sec0_raw_size = ((fixture.sec_payload.len().max(0x200) + 0x1ff) & !0x1ff) as u32;

    let mut sec_table = opt + opt_size;
    buf[sec_table..sec_table + 8].copy_from_slice(&fixture.sec_name);
    buf[sec_table + 8..sec_table + 12]
        .copy_from_slice(&(fixture.sec_payload.len() as u32).to_le_bytes());
    buf[sec_table + 12..sec_table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec_table + 16..sec_table + 20].copy_from_slice(&sec0_raw_size.to_le_bytes());
    buf[sec_table + 20..sec_table + 24].copy_from_slice(&sec0_raw_off.to_le_bytes());
    buf[sec_table + 36..sec_table + 40].copy_from_slice(&fixture.sec_chars.to_le_bytes());

    let mut sec0 = vec![0u8; sec0_raw_size as usize];
    sec0[..fixture.sec_payload.len()].copy_from_slice(&fixture.sec_payload);
    buf.extend_from_slice(&sec0);

    if num_sections == 2 {
        let sec1_rva: u32 = 0x2000;
        let sec1_raw_off = buf.len() as u32;
        let sec1_raw_size: u32 = 0x400;
        let mut sec1 = vec![0u8; sec1_raw_size as usize];

        if fixture.with_imports {
            let dd_import = opt + 112 + 8;
            buf[dd_import..dd_import + 4].copy_from_slice(&sec1_rva.to_le_bytes());
            buf[dd_import + 4..dd_import + 8].copy_from_slice(&40u32.to_le_bytes());

            let ilt_rva = sec1_rva + 0x40;
            let name_rva = sec1_rva + 0x80;
            let hint0_rva = sec1_rva + 0xa0;
            let hint1_rva = sec1_rva + 0xc0;

            sec1[0..4].copy_from_slice(&ilt_rva.to_le_bytes());
            sec1[12..16].copy_from_slice(&name_rva.to_le_bytes());
            sec1[16..20].copy_from_slice(&ilt_rva.to_le_bytes());

            sec1[0x40..0x48].copy_from_slice(&(hint0_rva as u64).to_le_bytes());
            sec1[0x48..0x50].copy_from_slice(&(hint1_rva as u64).to_le_bytes());

            sec1[0x80..0x8c].copy_from_slice(b"KERNEL32.dll");
            sec1[0xa2..0xb3].copy_from_slice(b"IsDebuggerPresent");
            sec1[0xc2..0xd0].copy_from_slice(b"VirtualProtect");
        }

        if fixture.with_tls {
            let dd_tls = opt + 112 + 9 * 8;
            let tls_rva = sec1_rva + 0x100;
            buf[dd_tls..dd_tls + 4].copy_from_slice(&tls_rva.to_le_bytes());
            buf[dd_tls + 4..dd_tls + 8].copy_from_slice(&40u32.to_le_bytes());

            let cb_array_va = 0x0000_0001_4000_0000u64 + u64::from(sec1_rva + 0x140);
            let cb_fn_va = 0x0000_0001_4000_1020u64;
            sec1[0x118..0x120].copy_from_slice(&cb_array_va.to_le_bytes());
            sec1[0x140..0x148].copy_from_slice(&cb_fn_va.to_le_bytes());
        }

        sec_table += 40;
        buf[sec_table..sec_table + 8].copy_from_slice(b".rdata\0\0");
        buf[sec_table + 8..sec_table + 12].copy_from_slice(&sec1_raw_size.to_le_bytes());
        buf[sec_table + 12..sec_table + 16].copy_from_slice(&sec1_rva.to_le_bytes());
        buf[sec_table + 16..sec_table + 20].copy_from_slice(&sec1_raw_size.to_le_bytes());
        buf[sec_table + 20..sec_table + 24].copy_from_slice(&sec1_raw_off.to_le_bytes());
        buf[sec_table + 36..sec_table + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        buf.extend_from_slice(&sec1);
    }

    buf.extend_from_slice(&fixture.overlay);
    buf
}

#[test]
fn parses_clean_pe_rich_header_imphash_and_api_graph() {
    let mut code = vec![0x90u8; 512];
    code[0..24].copy_from_slice(b"https://example.com/api\0");
    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: code,
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });

    let report = analyze_bytes("clean.exe", &raw, &AnalyzeOptions::default()).unwrap();
    assert_eq!(report.pe.format, "PE32+");
    assert_eq!(report.pe.machine, "x86_64");
    assert_eq!(report.pe.entry_section.as_deref(), Some(".text"));
    assert!(!report.pe.entry_bytes_hex.is_empty());
    assert!(!report.entropy_profile.is_empty());
    assert_eq!(
        report.pe.imphash.as_deref(),
        Some(md5_hex(b"kernel32.isdebuggerpresent,kernel32.virtualprotect").as_str())
    );

    let rich = report.pe.rich_header.as_ref().expect("rich header");
    assert_eq!(rich.entries[0].tool_name, "Utc1900_C");
    assert_eq!(report.triage.api_graph.links.len(), 2);
    assert!(report.triage.signatures.iter().any(|s| s.name == "MSVC"));
    assert!(report
        .pe
        .data_directories
        .iter()
        .any(|d| d.name == "Import"));

    let html = render_html(Some(&report), false);
    assert!(html.contains("pe-lens"));
    assert!(html.contains("KERNEL32.dll"));
    assert!(html.contains("Utc1900_C"));
    assert!(html.contains(env!("CARGO_PKG_VERSION")));

    let text = format_text_extended(&report, true, true, true, true);
    assert!(text.contains("Entropy Profile"));
    assert!(report.yara_rule.contains("rule pe_lens_clean_exe"));
    assert!(report.yara_rule.contains("pe.imphash()"));
}

#[test]
fn disassembles_x64_entrypoint_detects_crypto_and_serves_live_hex() {
    let mut payload = vec![0x90u8; 512];
    let prologue: &[u8] = &[
        0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x83, 0xec, 0x28, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00,
        0x00, 0x00, 0xe8, 0x10, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    payload[..prologue.len()].copy_from_slice(prologue);
    payload[0x80..0x90].copy_from_slice(b"expand 32-byte k");
    payload[0xa0..0xb0].copy_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ]);

    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: payload,
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });

    let report = analyze_bytes("re_sample.exe", &raw, &AnalyzeOptions::default()).unwrap();
    assert!(report
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "endbr64"));
    assert!(report
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "sub" && i.operands.contains("rsp")));
    assert!(report
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "syscall"));
    assert!(report
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.note.as_deref() == Some("PEB access")));

    assert!(report.crypto_constants.iter().any(|c| c.algorithm == "AES"));
    assert!(report
        .crypto_constants
        .iter()
        .any(|c| c.algorithm.contains("ChaCha20")));
    assert_eq!(report.byte_histogram.bins.len(), 256);

    let dis32 = disassemble_entry(
        &[0x60, 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0xc3],
        0x1000,
        0x0040_0000,
        false,
        8,
    );
    assert!(dis32.iter().any(|i| i.mnemonic == "pushad"));

    let uniform: Vec<u8> = (0..=255).cycle().take(4096).collect();
    let hist = byte_histogram(&uniform);
    assert!(hist.chi_square < 0.01);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let index = render_html(None, true);
    let store = Arc::new(Mutex::new(SessionState::default()));
    let store_srv = Arc::clone(&store);

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            handle_connection_with_store(stream, &index, Arc::clone(&store_srv)).unwrap();
        }
    });

    let mut client = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST /api/analyze?name=re.exe HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        raw.len()
    );
    client.write_all(req.as_bytes()).unwrap();
    client.write_all(&raw).unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));

    let mut client2 = TcpStream::connect(addr).unwrap();
    let req2 = format!(
        "GET /api/hex?sha={}&offset=0x0&len=64 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        report.sha256
    );
    client2.write_all(req2.as_bytes()).unwrap();
    let mut resp2 = String::new();
    client2.read_to_string(&mut resp2).unwrap();
    assert!(resp2.starts_with("HTTP/1.1 200 OK"));
    assert!(resp2.contains("\"hex\":\"4d5a"));
    assert!(resp2.contains("\"section\":\"headers\""));
    handle.join().unwrap();
}

#[test]
fn flags_packed_binary_and_computes_binary_diff() {
    let mut packed = Vec::with_capacity(2048);
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..2048 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        packed.push((x & 0xff) as u8);
    }

    let clean_raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: vec![0x90u8; 1024],
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });
    let packed_raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".upx0\0\0\0",
        sec_chars: 0xe000_0020,
        sec_payload: packed.clone(),
        with_rich: false,
        with_tls: true,
        with_imports: false,
        overlay: packed,
    });

    let base = analyze_bytes("clean.exe", &clean_raw, &AnalyzeOptions::default()).unwrap();
    let cand = analyze_bytes("packed.exe", &packed_raw, &AnalyzeOptions::default()).unwrap();
    assert_eq!(cand.triage.verdict, "packed-or-obfuscated");
    assert!(cand
        .triage
        .signatures
        .iter()
        .any(|s| s.name == "UPX" && s.kind == "packer"));

    let diff = diff_reports(&base, &cand);
    assert!(diff.score_delta > 40);
    assert!(diff.added_sections.contains(&".upx0".to_string()));
    assert!(diff.imphash_changed);
}

#[test]
fn local_http_gui_server_serves_index_and_analyzes_uploaded_pe() {
    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: vec![0x90u8; 512],
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let index = render_html(None, true);
    let store = Arc::new(Mutex::new(SessionState::default()));

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            handle_connection_with_store(stream, &index, Arc::clone(&store)).unwrap();
        }
    });

    {
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("Sliding-Window Entropy Curve"));
    }

    {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/analyze?name=uploaded.exe HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            raw.len()
        );
        client.write_all(req.as_bytes()).unwrap();
        client.write_all(&raw).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"target\":\"uploaded.exe\""));
        assert!(resp.contains("\"api_graph\""));
    }

    handle.join().unwrap();
}

#[test]
fn rejects_non_pe_inputs_without_panicking() {
    assert!(analyze_bytes("empty", &[], &AnalyzeOptions::default()).is_err());
    assert!(analyze_bytes(
        "elf",
        b"\x7fELF\x02\x01\x01\x00",
        &AnalyzeOptions::default()
    )
    .is_err());
    let mut bogus_mz = vec![0u8; 128];
    bogus_mz[0..2].copy_from_slice(b"MZ");
    bogus_mz[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    assert!(analyze_bytes("bogus", &bogus_mz, &AnalyzeOptions::default()).is_err());
}

#[cfg(target_os = "windows")]
#[test]
fn analyzes_real_windows_system_binary() {
    let path = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
    if path.exists() {
        let report = pe_lens::analyze_file(path, &AnalyzeOptions::default()).unwrap();
        assert_eq!(report.pe.format, "PE32+");
        assert!(!report.pe.sections.is_empty());
        assert!(report.pe.total_imports > 0);
        assert!(report.pe.imphash.is_some());
        assert!(!report.entropy_profile.is_empty());
        assert!(!report.pe.entry_disasm.is_empty());
        assert!(report.pe.entry_cfg.is_some());
        assert!(report.pe.checksum_valid || report.pe.checksum_stored == 0);
        assert!(report.pe.resources.is_some());
    }
}

#[test]
fn disassembles_iat_symbols_x86_fixes_and_arm64_cfg() {
    let mut iat = BTreeMap::new();
    iat.insert(
        0x0000_0001_4000_2040u64,
        "KERNEL32.dll!IsDebuggerPresent".to_string(),
    );

    let x64_code: &[u8] = &[
        0x41, 0x90, 0x0f, 0x57, 0xc0, 0x66, 0x68, 0x34, 0x12, 0x69, 0xc0, 0x02, 0x00, 0x00, 0x00,
        0xd1, 0xe0, 0xff, 0x15, 0x29, 0x10, 0x00, 0x00, 0x85, 0xc0, 0x74, 0x02, 0xeb, 0x01, 0x90,
        0xc3,
    ];
    let insns = disassemble_entry_with_iat(x64_code, 0x1000, 0x0000_0001_4000_0000, true, 32, &iat);
    assert_eq!(insns[0].mnemonic, "xchg");
    assert!(insns[0].operands.contains("r8d"));
    assert_eq!(insns[1].mnemonic, "xorps");
    assert_eq!(insns[2].mnemonic, "push");
    assert_eq!(insns[3].mnemonic, "imul");
    assert_eq!(insns[4].mnemonic, "shl");
    assert!(insns
        .iter()
        .any(|i| i.note.as_deref() == Some("IAT -> KERNEL32.dll!IsDebuggerPresent")));

    let cfg = build_entry_cfg(&insns).expect("x64 cfg");
    assert!(cfg.blocks.len() >= 2);
    assert!(!cfg.edges.is_empty());

    let x86_code: &[u8] = &[0x40, 0x48, 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0xc3];
    let dis32 = disassemble_entry(x86_code, 0x1000, 0x0040_0000, false, 16);
    assert_eq!(dis32[0].mnemonic, "inc");
    assert_eq!(dis32[1].mnemonic, "dec");
    assert_eq!(dis32[2].mnemonic, "mov");
    assert_eq!(dis32[2].note.as_deref(), Some("PEB access"));

    let mut a64_bytes = Vec::new();
    let adrp_x16_pg1: u32 = 0x9000_0000 | (1 << 29) | 16;
    let ldr_x16_40: u32 = 0xf940_0000 | ((0x40 / 8) << 10) | (16 << 5) | 16;
    let blr_x16: u32 = 0xd63f_0000 | (16 << 5);
    let cbz_x0_8: u32 = 0xb400_0040;
    let nop: u32 = 0xd503_201f;
    let ret: u32 = 0xd65f_03c0;
    for w in [adrp_x16_pg1, ldr_x16_40, blr_x16, cbz_x0_8, nop, ret] {
        a64_bytes.extend_from_slice(&w.to_le_bytes());
    }
    let a64 = disassemble_arm64(&a64_bytes, 0x1000, 0x0000_0001_4000_0000, 16, &iat);
    assert_eq!(a64[0].mnemonic, "adrp");
    assert_eq!(a64[1].mnemonic, "ldr");
    assert_eq!(
        a64[1].note.as_deref(),
        Some("IAT -> KERNEL32.dll!IsDebuggerPresent")
    );
    assert_eq!(a64[2].mnemonic, "blr");
    assert_eq!(a64[3].mnemonic, "cbz");
    assert_eq!(a64[5].mnemonic, "ret");
    let a64_cfg = build_entry_cfg(&a64).expect("arm64 cfg");
    assert!(a64_cfg.blocks.len() >= 2);
}

#[test]
fn parses_clr_bsjb_metadata_and_flags_uncompressed_tables() {
    let mut payload = vec![0u8; 0x400];
    let cor_rva: u32 = 0x1040;
    let meta_rva: u32 = 0x1100;
    payload[0x40..0x44].copy_from_slice(&72u32.to_le_bytes());
    payload[0x44..0x46].copy_from_slice(&2u16.to_le_bytes());
    payload[0x46..0x48].copy_from_slice(&5u16.to_le_bytes());
    payload[0x48..0x4c].copy_from_slice(&meta_rva.to_le_bytes());
    payload[0x4c..0x50].copy_from_slice(&0x200u32.to_le_bytes());
    payload[0x50..0x54].copy_from_slice(&0x0009u32.to_le_bytes());

    let m = 0x100usize;
    payload[m..m + 4].copy_from_slice(b"BSJB");
    let ver = b"v4.0.30319\0\0";
    payload[m + 12..m + 16].copy_from_slice(&(ver.len() as u32).to_le_bytes());
    payload[m + 16..m + 16 + ver.len()].copy_from_slice(ver);
    let sh = m + 16 + ver.len();
    payload[sh + 2..sh + 4].copy_from_slice(&2u16.to_le_bytes());

    let s1 = sh + 4;
    payload[s1..s1 + 4].copy_from_slice(&0x80u32.to_le_bytes());
    payload[s1 + 4..s1 + 8].copy_from_slice(&0x80u32.to_le_bytes());
    payload[s1 + 8..s1 + 12].copy_from_slice(b"#-\0\0");

    let s2 = s1 + 12;
    payload[s2..s2 + 4].copy_from_slice(&0x100u32.to_le_bytes());
    payload[s2 + 4..s2 + 8].copy_from_slice(&0x40u32.to_le_bytes());
    payload[s2 + 8..s2 + 20].copy_from_slice(b"#Strings\0\0\0\0");

    let t = m + 0x80;
    let valid_mask: u64 = (1u64 << 0x20) | (1u64 << 0x23);
    payload[t + 8..t + 16].copy_from_slice(&valid_mask.to_le_bytes());
    payload[t + 24..t + 28].copy_from_slice(&1u32.to_le_bytes());
    payload[t + 28..t + 32].copy_from_slice(&1u32.to_le_bytes());
    let asm_row = t + 32;
    payload[asm_row + 18..asm_row + 20].copy_from_slice(&1u16.to_le_bytes());
    let asm_ref_row = asm_row + 22;
    payload[asm_ref_row + 14..asm_ref_row + 16].copy_from_slice(&9u16.to_le_bytes());

    let sh_off = m + 0x100;
    payload[sh_off + 1..sh_off + 9].copy_from_slice(b"DemoApp\0");
    payload[sh_off + 9..sh_off + 18].copy_from_slice(b"mscorlib\0");

    let mut raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: payload,
        with_rich: false,
        with_tls: false,
        with_imports: false,
        overlay: Vec::new(),
    });
    let dd_clr = 0x100 + 4 + 20 + 112 + 14 * 8;
    raw[dd_clr..dd_clr + 4].copy_from_slice(&cor_rva.to_le_bytes());
    raw[dd_clr + 4..dd_clr + 8].copy_from_slice(&72u32.to_le_bytes());

    let report = analyze_bytes("demo_clr.exe", &raw, &AnalyzeOptions::default()).unwrap();
    let clr = report.pe.clr.as_ref().expect("CLR metadata");
    assert_eq!(clr.runtime_version.as_deref(), Some("v4.0.30319"));
    assert!(clr.uncompressed_tables);
    assert!(clr.has_strong_name);
    assert_eq!(clr.assembly_name.as_deref(), Some("DemoApp"));
    assert_eq!(clr.assembly_refs, vec!["mscorlib".to_string()]);
    assert!(report
        .triage
        .findings
        .iter()
        .any(|f| f.id == "dotnet-uncompressed-metadata"));
}

#[test]
fn handles_ep_zero_yara_rel32_wildcards_and_utf16be_strings() {
    let mut payload = vec![0x90u8; 512];
    payload[0..6].copy_from_slice(&[0xe8, 0x12, 0x34, 0x56, 0x78, 0xc3]);
    let mut raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: payload,
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });
    let rep = analyze_bytes("ep_call.exe", &raw, &AnalyzeOptions::default()).unwrap();
    assert!(rep.yara_rule.contains("e8 ?? ?? ?? ?? c3"));
    assert!(rep.yara_rule.contains("$ep at pe.entry_point"));

    let ep_off = 0x100 + 4 + 20 + 16;
    raw[ep_off..ep_off + 4].copy_from_slice(&0u32.to_le_bytes());
    let rep0 = analyze_bytes("no_ep.dll", &raw, &AnalyzeOptions::default()).unwrap();
    assert!(rep0.pe.entry_bytes_hex.is_empty());
    assert!(rep0.pe.entry_disasm.is_empty());
    assert!(!rep0.yara_rule.contains("$ep at pe.entry_point"));

    let mut str_buf = Vec::new();
    for ch in "HelloWorld".encode_utf16() {
        str_buf.extend_from_slice(&ch.to_le_bytes());
    }
    str_buf.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
    for ch in "BigEndian".encode_utf16() {
        str_buf.extend_from_slice(&ch.to_be_bytes());
    }
    let summary = extract_strings(&str_buf, 5, true);
    assert!(summary.sample.iter().any(|s| s == "HelloWorld"));
    assert!(summary.sample.iter().any(|s| s == "BigEndian"));
    assert_eq!(summary.utf16_count, 2);
}

#[test]
fn enforces_csrf_and_serves_binary_pattern_search() {
    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: vec![0x90u8; 512],
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let token = "test-csrf-token-1234";
    let index = render_html_session(&[], true, token);
    assert!(index.contains(token));
    let store = Arc::new(Mutex::new(SessionState::default()));
    let store_srv = Arc::clone(&store);

    let handle = thread::spawn(move || {
        for _ in 0..4 {
            let (stream, _) = listener.accept().unwrap();
            handle_connection_with_csrf(stream, &index, Arc::clone(&store_srv), token).unwrap();
        }
    });

    {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/analyze?name=blocked.exe HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            raw.len()
        );
        client.write_all(req.as_bytes()).unwrap();
        client.write_all(&raw).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
    }

    let sha = {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /api/analyze?name=ok.exe HTTP/1.1\r\nHost: localhost\r\nX-PE-Lens-Token: {token}\r\nContent-Length: {}\r\n\r\n",
            raw.len()
        );
        client.write_all(req.as_bytes()).unwrap();
        client.write_all(&raw).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let body = resp.split("\r\n\r\n").nth(1).unwrap();
        let val: serde_json::Value = serde_json::from_str(body).unwrap();
        val["sha256"].as_str().unwrap().to_string()
    };

    {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/search?sha={sha}&mode=hex&q=4d%205a%20??%2000 HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"offset\":0"));
    }

    {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/search?sha={sha}&mode=ascii&q=KERNEL32 HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("\"total_hits\":1"));
    }

    handle.join().unwrap();
}

#[test]
fn v24_cfg_edges_arm64_signed_loads_host_allowlist_and_disasm_endpoint() {
    let iat = BTreeMap::new();
    let code: &[u8] = &[0x74, 0x03, 0x90, 0xeb, 0xfb, 0xc3];
    let insns = disassemble_entry(code, 0x1000, 0x0001_4000_0000, true, 16);
    let cfg = build_entry_cfg(&insns).expect("cfg");
    assert!(
        cfg.edges.iter().any(|e| e.kind == "branch_taken"),
        "edges={:?}",
        cfg.edges
    );
    assert!(
        cfg.edges.iter().any(|e| e.kind == "backedge"),
        "edges={:?}",
        cfg.edges
    );
    assert_eq!(insns[0].va_hex, "0x140001000");

    let mut a64_buf = Vec::new();
    for w in [0xb980_0820u32, 0x3dc0_0020u32, 0xd65f_03c0u32] {
        a64_buf.extend_from_slice(&w.to_le_bytes());
    }
    let a64 = disassemble_arm64(&a64_buf, 0x1000, 0x0001_4000_0000, 8, &iat);
    assert_eq!(a64[0].mnemonic, "ldrsw");
    assert_eq!(a64[1].mnemonic, "dw");

    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: vec![0x90u8; 256],
        with_rich: false,
        with_tls: false,
        with_imports: false,
        overlay: Vec::new(),
    });
    let rep = analyze_bytes("disasm_test.exe", &raw, &AnalyzeOptions::default()).unwrap();
    let sha = rep.sha256.clone();
    let store = Arc::new(Mutex::new(SessionState::default()));
    store.lock().unwrap().insert(rep, Some(raw));
    let index = render_html_session(&[], true, "tok");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let store_srv = Arc::clone(&store);
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            handle_connection_with_csrf(stream, &index, Arc::clone(&store_srv), "tok").unwrap();
        }
    });

    {
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: attacker.example:8080\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp={resp}");
    }

    {
        let mut client = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/disasm?sha={sha}&rva=0x1000&max=8 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"mnemonic\":\"nop\""));
    }

    handle.join().unwrap();
}

#[test]
fn v25_authentihash_overlay_evasion_new_opcodes_and_api_endpoints() {
    let mut text_code = vec![0x90u8; 0x200];
    let seq: &[u8] = &[
        0xf3, 0xa4, 0xa8, 0x01, 0x87, 0xc3, 0x91, 0x0f, 0xba, 0xe0, 0x05, 0x0f, 0xbc, 0xc8, 0x66,
        0x0f, 0x38, 0xdc, 0xc1, 0xf2, 0x0f, 0x38, 0xf1, 0xc1, 0x48, 0x8d, 0x0d, 0x60, 0x00, 0x00,
        0x00, 0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3,
    ];
    text_code[..seq.len()].copy_from_slice(seq);
    text_code[0x40] = 0xc3;

    let raw = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: text_code,
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });
    let rep_clean = analyze_bytes("v25_base.exe", &raw, &AnalyzeOptions::default()).unwrap();
    let ah1 = rep_clean.pe.authentihash.clone().expect("authentihash");
    assert_eq!(ah1.len(), 64);
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "rep movsb"));
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "test" && i.operands == "al, 0x1"));
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "xchg"));
    assert!(rep_clean.pe.entry_disasm.iter().any(|i| i.mnemonic == "bt"));
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "bsf"));
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "aesenc"));
    assert!(rep_clean
        .pe
        .entry_disasm
        .iter()
        .any(|i| i.mnemonic == "crc32"));

    let mut raw_auth = raw.clone();
    let gap = vec![0x5au8; 600];
    let cert_off = (raw_auth.len() + gap.len()) as u32;
    let fake_cert = vec![
        0x10, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x30, 0x82, 0, 0, 0, 0, 0, 0,
    ];
    raw_auth.extend_from_slice(&gap);
    raw_auth.extend_from_slice(&fake_cert);
    raw_auth.extend_from_slice(b"EOF1");
    let dd_sec = 0x100 + 4 + 20 + 112 + 4 * 8;
    raw_auth[dd_sec..dd_sec + 4].copy_from_slice(&cert_off.to_le_bytes());
    raw_auth[dd_sec + 4..dd_sec + 8].copy_from_slice(&(fake_cert.len() as u32).to_le_bytes());
    let rep_evade = analyze_bytes("evade.exe", &raw_auth, &AnalyzeOptions::default()).unwrap();
    assert_eq!(
        rep_evade.pe.overlay.as_ref().unwrap().location,
        "pre-authenticode+eof"
    );
    assert_eq!(rep_evade.pe.overlay.as_ref().unwrap().eof_size, Some(4));
    assert!(
        rep_evade
            .triage
            .findings
            .iter()
            .any(|f| f.id == "pre-authenticode-overlay"),
        "pre-authenticode+eof must not evade pre-authenticode-overlay finding"
    );

    let mut a64_code = Vec::new();
    for w in [
        0xd503_237fu32,
        0xd503_245fu32,
        0x0b01_0040u32,
        0xeb01_001fu32,
        0xaa01_03e0u32,
        0x3600_0040u32,
        0x5800_0040u32,
        0xd65f_03c0u32,
    ] {
        a64_code.extend_from_slice(&w.to_le_bytes());
    }
    let a64 = disassemble_arm64(&a64_code, 0x1000, 0x0001_4000_0000, 16, &BTreeMap::new());
    assert_eq!(a64[0].mnemonic, "pacibsp");
    assert_eq!(a64[1].mnemonic, "bti");
    assert_eq!(a64[2].mnemonic, "add");
    assert_eq!(a64[3].mnemonic, "cmp");
    assert_eq!(a64[4].mnemonic, "mov");
    assert_eq!(a64[5].mnemonic, "tbz");
    assert_eq!(a64[6].mnemonic, "ldr");

    let mut raw_cand = raw.clone();
    raw_cand[0x400] = 0x90;
    let rep_cand = analyze_bytes("v25_cand.exe", &raw_cand, &AnalyzeOptions::default()).unwrap();
    let sha_base = rep_clean.sha256.clone();
    let sha_cand = rep_cand.sha256.clone();
    let store = Arc::new(Mutex::new(SessionState::default()));
    {
        let mut g = store.lock().unwrap();
        g.insert(rep_clean, Some(raw));
        g.insert(rep_cand, Some(raw_cand));
    }
    let index = render_html_session(&[], true, "tok25");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let store_srv = Arc::clone(&store);
    let handle = thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().unwrap();
            handle_connection_with_csrf(stream, &index, Arc::clone(&store_srv), "tok25").unwrap();
        }
    });

    {
        let mut c = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/functions?sha={sha_base}&q=Entry HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"EntryPoint\""));
    }
    {
        let mut c = TcpStream::connect(addr).unwrap();
        let req =
            format!("GET /api/xrefs?sha={sha_base}&rva=0x1034 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"kind\":\"call\""));
    }
    {
        let mut c = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/diff?base={sha_base}&cand={sha_cand} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(resp.contains("\"section_byte_diffs\""));
        assert!(resp.contains("\"entry_disasm_diff\""));
    }

    handle.join().unwrap();
}

#[test]
fn v26_iced_avx2_recursive_cfg_elf_macho_pdb_and_mcp() {
    use pe_lens::disasm::disassemble_recursive_cfg;
    use pe_lens::elf::parse_elf;
    use pe_lens::macho::parse_macho;
    use pe_lens::mcp::handle_rpc_request;
    use pe_lens::pdb::parse_pdb_bytes;
    use pe_lens::{inspect_any_bytes, BinaryReport};

    let avx_bmi_code: &[u8] = &[
        0xf3, 0x0f, 0x1e, 0xfa, 0xc5, 0xf5, 0xef, 0xc2, 0xc4, 0xe3, 0xfb, 0xf0, 0xc1, 0x07, 0x48,
        0x8d, 0x05, 0x10, 0x00, 0x00, 0x00, 0xff, 0x24, 0xc8, 0xc3,
    ];
    let empty = BTreeMap::new();
    let (insns, cfg, jts) = disassemble_recursive_cfg(
        avx_bmi_code,
        0x1000,
        0x1_4000_0000,
        0,
        true,
        32,
        &empty,
        &empty,
    );
    assert!(
        insns.iter().any(|i| i.mnemonic == "endbr64"),
        "insns={insns:?}"
    );
    assert!(
        insns.iter().any(|i| i.mnemonic == "vpxor"),
        "insns={insns:?}"
    );
    assert!(
        insns.iter().any(|i| i.mnemonic == "rorx"),
        "insns={insns:?}"
    );
    assert!(cfg.is_some());
    assert_eq!(jts.len(), 1);
    assert_eq!(jts[0].kind, "indexed-mem-jump-table");

    let mut elf = vec![0u8; 0x300];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[40..48].copy_from_slice(&0x180u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&3u16.to_le_bytes());
    elf[62..64].copy_from_slice(&1u16.to_le_bytes());

    let ph0 = 64;
    elf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[ph0 + 4..ph0 + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[ph0 + 8..ph0 + 16].copy_from_slice(&0x240u64.to_le_bytes());
    elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x40u64.to_le_bytes());
    elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x40u64.to_le_bytes());

    let ph1 = 64 + 56;
    elf[ph1..ph1 + 4].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());

    let ph2 = 64 + 112;
    elf[ph2..ph2 + 4].copy_from_slice(&0x6474_e552u32.to_le_bytes());
    elf[ph2 + 4..ph2 + 8].copy_from_slice(&4u32.to_le_bytes());

    elf[0x240..0x244].copy_from_slice(&[0x31, 0xc0, 0xc3, 0x90]);
    elf[0x280..0x291].copy_from_slice(b"\0.shstrtab\0.text\0");

    let sh1 = 0x180 + 64;
    elf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
    elf[sh1 + 24..sh1 + 32].copy_from_slice(&0x280u64.to_le_bytes());
    elf[sh1 + 32..sh1 + 40].copy_from_slice(&17u64.to_le_bytes());

    let sh2 = 0x180 + 128;
    elf[sh2..sh2 + 4].copy_from_slice(&11u32.to_le_bytes());
    elf[sh2 + 4..sh2 + 8].copy_from_slice(&1u32.to_le_bytes());
    elf[sh2 + 8..sh2 + 16].copy_from_slice(&6u64.to_le_bytes());
    elf[sh2 + 16..sh2 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[sh2 + 24..sh2 + 32].copy_from_slice(&0x240u64.to_le_bytes());
    elf[sh2 + 32..sh2 + 40].copy_from_slice(&0x40u64.to_le_bytes());

    let elf_rep = parse_elf("demo.elf", &elf, 5).expect("parse_elf");
    assert_eq!(elf_rep.format, "ELF64");
    assert_eq!(elf_rep.machine, "x86_64");
    assert!(elf_rep.mitigations.nx);
    assert_eq!(elf_rep.mitigations.relro, "partial");
    assert!(elf_rep.entry_disasm.iter().any(|i| i.mnemonic == "xor"));
    assert!(matches!(
        inspect_any_bytes("demo.elf", &elf, &AnalyzeOptions::default()).unwrap(),
        BinaryReport::Elf(_)
    ));

    let mut macho = vec![0u8; 0x200];
    macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    macho[12..16].copy_from_slice(&2u32.to_le_bytes());
    macho[16..20].copy_from_slice(&2u32.to_le_bytes());
    macho[20..24].copy_from_slice(&(72u32 + 24u32).to_le_bytes());
    macho[24..28].copy_from_slice(&0x0120_0000u32.to_le_bytes());

    let lc0 = 32;
    macho[lc0..lc0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[lc0 + 4..lc0 + 8].copy_from_slice(&72u32.to_le_bytes());
    macho[lc0 + 8..lc0 + 14].copy_from_slice(b"__TEXT");
    macho[lc0 + 24..lc0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[lc0 + 32..lc0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[lc0 + 60..lc0 + 64].copy_from_slice(&5u32.to_le_bytes());

    let lc1 = lc0 + 72;
    macho[lc1..lc1 + 4].copy_from_slice(&0x8000_0028u32.to_le_bytes());
    macho[lc1 + 4..lc1 + 8].copy_from_slice(&24u32.to_le_bytes());
    macho[lc1 + 8..lc1 + 16].copy_from_slice(&0x100u64.to_le_bytes());
    macho[0x100..0x104].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let m_rep = parse_macho("demo.macho", &macho, 5).expect("parse_macho");
    assert_eq!(m_rep.cpu, "arm64");
    assert!(m_rep.mitigations.pie);
    assert!(m_rep.mitigations.nx_heap);
    assert!(m_rep.entry_disasm.iter().any(|i| i.mnemonic == "ret"));

    let bs = 512usize;
    let mut pdb = vec![0u8; bs * 6];
    pdb[0..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
    pdb[32..36].copy_from_slice(&(bs as u32).to_le_bytes());
    pdb[40..44].copy_from_slice(&6u32.to_le_bytes());
    pdb[44..48].copy_from_slice(&36u32.to_le_bytes());
    pdb[52..56].copy_from_slice(&1u32.to_le_bytes());

    pdb[bs..bs + 4].copy_from_slice(&2u32.to_le_bytes());

    let dir = bs * 2;
    pdb[dir..dir + 4].copy_from_slice(&5u32.to_le_bytes());
    pdb[dir + 4..dir + 8].copy_from_slice(&0u32.to_le_bytes());
    pdb[dir + 8..dir + 12].copy_from_slice(&0u32.to_le_bytes());
    pdb[dir + 12..dir + 16].copy_from_slice(&0u32.to_le_bytes());
    pdb[dir + 16..dir + 20].copy_from_slice(&64u32.to_le_bytes());
    pdb[dir + 20..dir + 24].copy_from_slice(&32u32.to_le_bytes());
    pdb[dir + 24..dir + 28].copy_from_slice(&3u32.to_le_bytes());
    pdb[dir + 28..dir + 32].copy_from_slice(&4u32.to_le_bytes());

    let dbi = bs * 3;
    pdb[dbi + 20..dbi + 22].copy_from_slice(&4u16.to_le_bytes());

    let syms = bs * 4;
    let name = b"KiwiVerifyLicense\0";
    let rec_len = (12 + name.len()) as u16;
    pdb[syms..syms + 2].copy_from_slice(&rec_len.to_le_bytes());
    pdb[syms + 2..syms + 4].copy_from_slice(&0x110eu16.to_le_bytes());
    pdb[syms + 8..syms + 12].copy_from_slice(&0x40u32.to_le_bytes());
    pdb[syms + 12..syms + 14].copy_from_slice(&1u16.to_le_bytes());
    pdb[syms + 14..syms + 14 + name.len()].copy_from_slice(name);

    let parsed_pdb = parse_pdb_bytes(&pdb, &[0x1000]).expect("parse_pdb_bytes");
    assert_eq!(
        parsed_pdb.rva_to_name.get(&0x1040).map(String::as_str),
        Some("KiwiVerifyLicense")
    );

    let init_resp = handle_rpc_request(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }))
    .unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "pe-lens");

    let list_resp = handle_rpc_request(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }))
    .unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 5);

    let tmp_pe = std::env::temp_dir().join("pe_lens_v26_mcp_test.exe");
    let raw_pe = build_synthetic_pe64(&PeFixture {
        sec_name: *b".text\0\0\0",
        sec_chars: 0x6000_0020,
        sec_payload: vec![0x90, 0x31, 0xc0, 0xc3, 0x90, 0x90],
        with_rich: true,
        with_tls: false,
        with_imports: true,
        overlay: Vec::new(),
    });
    std::fs::write(&tmp_pe, &raw_pe).unwrap();
    let search_resp = handle_rpc_request(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "search_bytes",
            "arguments": {
                "path": tmp_pe.display().to_string(),
                "pattern": "4d 5a ?? 00"
            }
        }
    }))
    .unwrap();
    assert!(
        search_resp["result"]["structuredContent"]["total_hits"]
            .as_u64()
            .unwrap()
            >= 1
    );

    let dis_resp = handle_rpc_request(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "disassemble_function",
            "arguments": {
                "path": tmp_pe.display().to_string(),
                "max_insns": 16
            }
        }
    }))
    .unwrap();
    assert!(
        dis_resp["result"]["structuredContent"]["insn_count"]
            .as_u64()
            .unwrap()
            >= 3
    );
    let _ = std::fs::remove_file(&tmp_pe);
}
