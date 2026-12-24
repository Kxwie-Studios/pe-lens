use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::entropy::encode_hex;
use crate::html_ui::render_html;
use crate::pe::{offset_to_rva, rva_to_offset_pe, section_for_offset};
use crate::{analyze_bytes, AnalysisReport, AnalyzeOptions};

const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_RAW_FILES: usize = 4;
const MAX_RAW_TOTAL_BYTES: usize = 256 * 1024 * 1024;

#[derive(Default)]
pub struct SessionState {
    reports: HashMap<String, AnalysisReport>,
    raw_bytes: HashMap<String, Arc<Vec<u8>>>,
    raw_order: VecDeque<String>,
    raw_total: usize,
}

impl SessionState {
    pub fn insert(&mut self, report: AnalysisReport, raw: Option<Vec<u8>>) {
        let sha = report.sha256.clone();
        self.reports.insert(sha.clone(), report);
        if let Some(bytes) = raw {
            if let Some(old) = self.raw_bytes.remove(&sha) {
                self.raw_total = self.raw_total.saturating_sub(old.len());
                self.raw_order.retain(|k| k != &sha);
            }
            let len = bytes.len();
            while self.raw_order.len() >= MAX_RAW_FILES
                || (self.raw_total.saturating_add(len) > MAX_RAW_TOTAL_BYTES && !self.raw_order.is_empty())
            {
                if let Some(evict) = self.raw_order.pop_front() {
                    if let Some(removed) = self.raw_bytes.remove(&evict) {
                        self.raw_total = self.raw_total.saturating_sub(removed.len());
                    }
                }
            }
            if len <= MAX_RAW_TOTAL_BYTES {
                self.raw_total = self.raw_total.saturating_add(len);
                self.raw_bytes.insert(sha.clone(), Arc::new(bytes));
                self.raw_order.push_back(sha);
            }
        }
    }
}

pub type SessionStore = Arc<Mutex<SessionState>>;

pub fn serve_ui(
    initial: Option<AnalysisReport>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    serve_ui_with_bytes(initial.map(|r| (r, Vec::new())), port, open_browser, app_window)
}

pub fn serve_ui_with_bytes(
    initial: Option<(AnalysisReport, Vec<u8>)>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}", addr.port());
    let initial_report = initial.as_ref().map(|(r, _)| r);
    let html = Arc::new(render_html(initial_report, true));
    let store: SessionStore = Arc::new(Mutex::new(SessionState::default()));
    if let Some((rep, raw)) = initial {
        if let Ok(mut guard) = store.lock() {
            let opt_raw = if raw.is_empty() { None } else { Some(raw) };
            guard.insert(rep, opt_raw);
        }
    }
    let shutdown = Arc::new(AtomicBool::new(false));

    println!("pe-lens v{} GUI running at {url}", env!("CARGO_PKG_VERSION"));
    println!("Drop any .exe / .dll / .sys into the window. Press Ctrl+C or click Quit in the GUI to exit.");

    if open_browser {
        launch_ui(&url, app_window);
    }

    for stream in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(stream) = stream else {
            continue;
        };
        let page = Arc::clone(&html);
        let flag = Arc::clone(&shutdown);
        let cache = Arc::clone(&store);
        thread::spawn(move || {
            let _ = handle_connection_internal(stream, &page, Some(cache), Some((flag, addr)));
        });
    }

    Ok(())
}

pub fn handle_connection(stream: TcpStream, index_html: &str) -> std::io::Result<()> {
    handle_connection_internal(stream, index_html, None, None)
}

pub fn handle_connection_with_store(
    stream: TcpStream,
    index_html: &str,
    store: SessionStore,
) -> std::io::Result<()> {
    handle_connection_internal(stream, index_html, Some(store), None)
}

fn handle_connection_internal(
    mut stream: TcpStream,
    index_html: &str,
    store: Option<SessionStore>,
    shutdown: Option<(Arc<AtomicBool>, SocketAddr)>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if method == "GET" && (target == "/" || target.starts_with("/?")) {
        write_response(&mut stream, "200 OK", "text/html; charset=utf-8", index_html.as_bytes())?;
        return Ok(());
    }

    if method == "GET" && target == "/api/health" {
        write_response(&mut stream, "200 OK", "application/json", br#"{"status":"ok"}"#)?;
        return Ok(());
    }

    if method == "GET" && target.starts_with("/api/hex") {
        return handle_hex_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/export-html") {
        let sha = extract_query_param(target, "sha").unwrap_or_default();
        let report = store
            .as_ref()
            .and_then(|s| s.lock().ok())
            .and_then(|g| g.reports.get(&sha).cloned());
        if let Some(rep) = report {
            let exported = render_html(Some(&rep), false);
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", exported.as_bytes())?;
        } else {
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"error":"report not found in session"}"#,
            )?;
        }
        return Ok(());
    }

    if method == "POST" && target == "/api/shutdown" {
        write_response(&mut stream, "200 OK", "application/json", br#"{"status":"stopping"}"#)?;
        if let Some((flag, addr)) = shutdown {
            flag.store(true, Ordering::Release);
            let _ = TcpStream::connect(addr);
        }
        return Ok(());
    }

    if method == "POST" && target.starts_with("/api/analyze") {
        if content_length == 0 || content_length > MAX_UPLOAD_BYTES {
            write_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"invalid or oversized payload"}"#,
            )?;
            return Ok(());
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;

        let name = extract_query_param(target, "name").unwrap_or_else(|| "uploaded.bin".to_string());
        let opts = AnalyzeOptions {
            min_string_len: 5,
            include_string_sample: true,
        };
        match analyze_bytes(name, &body, &opts) {
            Ok(report) => {
                if let Some(s) = &store {
                    if let Ok(mut guard) = s.lock() {
                        guard.insert(report.clone(), Some(body));
                    }
                }
                let json = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
                write_response(&mut stream, "200 OK", "application/json", &json)?;
            }
            Err(err) => {
                let msg = serde_json::json!({ "error": err.to_string() }).to_string();
                write_response(&mut stream, "400 Bad Request", "application/json", msg.as_bytes())?;
            }
        }
        return Ok(());
    }

    write_response(
        &mut stream,
        "404 Not Found",
        "application/json",
        br#"{"error":"not found"}"#,
    )
}

fn handle_hex_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let sha = extract_query_param(target, "sha").unwrap_or_default();
    let len = extract_query_param(target, "len")
        .and_then(|s| parse_num(&s))
        .unwrap_or(512)
        .clamp(1, 4096);

    let pair = store.and_then(|s| s.lock().ok()).and_then(|g| {
        let rep = g.reports.get(&sha)?.clone();
        let raw = g.raw_bytes.get(&sha).cloned()?;
        Some((rep, raw))
    });

    let Some((rep, raw)) = pair else {
        return write_response(
            stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"raw binary bytes not cached for this sample"}"#,
        );
    };

    let offset = if let Some(rva_str) = extract_query_param(target, "rva") {
        let Some(rva_u64) = parse_num(&rva_str) else {
            return write_response(
                stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"invalid rva"}"#,
            );
        };
        let Ok(rva) = u32::try_from(rva_u64) else {
            return write_response(
                stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"rva out of 32-bit range"}"#,
            );
        };
        match rva_to_offset_pe(&rep.pe, rva) {
            Some(o) => o,
            None => {
                return write_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"rva does not map to file bytes"}"#,
                );
            }
        }
    } else {
        extract_query_param(target, "offset")
            .and_then(|s| parse_num(&s))
            .unwrap_or(0)
    };

    let start = offset.min(raw.len());
    let end = start.saturating_add(len).min(raw.len());
    let slice = &raw[start..end];
    let resp = serde_json::json!({
        "offset": start,
        "rva": offset_to_rva(&rep.pe, start),
        "len": slice.len(),
        "file_size": raw.len(),
        "section": section_for_offset(&rep.pe, start),
        "hex": encode_hex(slice),
    })
    .to_string();
    write_response(stream, "200 OK", "application/json", resp.as_bytes())
}

fn parse_num(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if let Some(hex_str) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        usize::from_str_radix(hex_str, 16).ok()
    } else {
        trimmed.parse::<usize>().ok()
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn extract_query_param(target: &str, key: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn launch_ui(url: &str, app_window: bool) {
    #[cfg(target_os = "windows")]
    {
        if app_window {
            let candidates = [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            ];
            let app_arg = format!("--app={url}");
            for bin in candidates {
                if std::path::Path::new(bin).is_file()
                    && Command::new(bin)
                        .args([app_arg.as_str(), "--window-size=1360,880"])
                        .spawn()
                        .is_ok()
                {
                    return;
                }
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = app_window;
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = app_window;
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}
