use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use pe_lens::diff::diff_reports;
use pe_lens::disasm::disassemble_entry;
use pe_lens::entropy::{byte_histogram, md5_hex};
use pe_lens::html_ui::render_html;
use pe_lens::report::format_text_extended;
use pe_lens::server::{handle_connection_with_store, SessionState};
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
    let num_sections: usize = if fixture.with_imports || fixture.with_tls { 2 } else { 1 };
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
    buf[sec_table + 8..sec_table + 12].copy_from_slice(&(fixture.sec_payload.len() as u32).to_le_bytes());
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
    assert_eq!(rich.entries[0].tool_name, "Utc1900_C_LTCG");
    assert_eq!(report.triage.api_graph.links.len(), 2);
    assert!(report.triage.signatures.iter().any(|s| s.name == "MSVC"));
    assert!(report.pe.data_directories.iter().any(|d| d.name == "Import"));

    let html = render_html(Some(&report), false);
    assert!(html.contains("pe-lens"));
    assert!(html.contains("KERNEL32.dll"));
    assert!(html.contains("Utc1900_C_LTCG"));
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
        0xf3, 0x0f, 0x1e, 0xfa,
        0x48, 0x83, 0xec, 0x28,
        0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
        0xe8, 0x10, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0x48, 0x83, 0xc4, 0x28,
        0xc3,
    ];
    payload[..prologue.len()].copy_from_slice(prologue);
    payload[0x80..0x90].copy_from_slice(b"expand 32-byte k");
    payload[0xa0..0xb0].copy_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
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
    assert!(report.pe.entry_disasm.iter().any(|i| i.mnemonic == "endbr64"));
    assert!(report.pe.entry_disasm.iter().any(|i| i.mnemonic == "sub" && i.operands.contains("rsp")));
    assert!(report.pe.entry_disasm.iter().any(|i| i.mnemonic == "syscall"));
    assert!(report.pe.entry_disasm.iter().any(|i| i.note.as_deref() == Some("PEB access")));

    assert!(report.crypto_constants.iter().any(|c| c.algorithm == "AES"));
    assert!(report.crypto_constants.iter().any(|c| c.algorithm.contains("ChaCha20")));
    assert_eq!(report.byte_histogram.bins.len(), 256);

    let dis32 = disassemble_entry(&[0x60, 0x64, 0xa1, 0x30, 0x00, 0x00, 0x00, 0xc3], 0x1000, 0x0040_0000, false, 8);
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
    assert!(cand.triage.signatures.iter().any(|s| s.name == "UPX" && s.kind == "packer"));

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
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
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
    assert!(analyze_bytes("elf", b"\x7fELF\x02\x01\x01\x00", &AnalyzeOptions::default()).is_err());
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
        assert!(report.pe.checksum_valid || report.pe.checksum_stored == 0);
        assert!(report.pe.resources.is_some());
    }
}
