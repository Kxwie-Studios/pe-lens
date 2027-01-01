use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::diff::{diff_reports, diff_reports_with_bytes};
use crate::entropy::encode_hex;
use crate::html_ui::render_html_session;
use crate::pe::{
    build_symbol_context, disassemble_rva_with_context, find_code_xrefs, offset_to_rva,
    rva_to_offset_pe, section_for_offset, SymbolContext,
};
use crate::{analyze_bytes, AnalysisReport, AnalyzeOptions};

const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_REPORTS: usize = 32;
const MAX_RAW_FILES: usize = 4;
const MAX_RAW_TOTAL_BYTES: usize = 256 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8192;

#[derive(Default)]
pub struct SessionState {
    reports: HashMap<String, AnalysisReport>,
    report_order: VecDeque<String>,
    raw_bytes: HashMap<String, Arc<Vec<u8>>>,
    contexts: HashMap<String, Arc<SymbolContext>>,
    raw_order: VecDeque<String>,
    raw_total: usize,
}

impl SessionState {
    pub fn insert(&mut self, report: AnalysisReport, raw: Option<Vec<u8>>) {
        let sha = report.sha256.clone();
        if self.reports.contains_key(&sha) {
            self.report_order.retain(|k| k != &sha);
        } else {
            while self.report_order.len() >= MAX_REPORTS {
                if let Some(evict) = self.report_order.pop_front() {
                    self.reports.remove(&evict);
                    self.contexts.remove(&evict);
                }
            }
        }
        let ctx_opt = raw.as_ref().map(|bytes| {
            Arc::new(build_symbol_context(
                bytes,
                &report.pe,
                &report.crypto_constants,
            ))
        });
        self.reports.insert(sha.clone(), report);
        self.report_order.push_back(sha.clone());

        if let Some(bytes) = raw {
            if let Some(old) = self.raw_bytes.remove(&sha) {
                self.raw_total = self.raw_total.saturating_sub(old.len());
                self.raw_order.retain(|k| k != &sha);
                self.contexts.remove(&sha);
            }
            let len = bytes.len();
            while self.raw_order.len() >= MAX_RAW_FILES
                || (self.raw_total.saturating_add(len) > MAX_RAW_TOTAL_BYTES
                    && !self.raw_order.is_empty())
            {
                if let Some(evict) = self.raw_order.pop_front() {
                    if let Some(removed) = self.raw_bytes.remove(&evict) {
                        self.raw_total = self.raw_total.saturating_sub(removed.len());
                    }
                    self.contexts.remove(&evict);
                }
            }
            if len <= MAX_RAW_TOTAL_BYTES {
                self.raw_total = self.raw_total.saturating_add(len);
                self.raw_bytes.insert(sha.clone(), Arc::new(bytes));
                if let Some(ctx) = ctx_opt {
                    self.contexts.insert(sha.clone(), ctx);
                }
                self.raw_order.push_back(sha);
            }
        }
    }
}

pub type SessionStore = Arc<Mutex<SessionState>>;

fn generate_csrf_token() -> String {
    let mut h1 = RandomState::new().build_hasher();
    let mut h2 = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h1.write_u128(nanos);
    h1.write_u32(std::process::id());
    h2.write_u128(nanos.rotate_left(37));
    h2.write_u32(std::process::id().wrapping_mul(0x9e37_79b9));
    format!("{:016x}{:016x}", h1.finish(), h2.finish())
}

pub fn serve_ui(
    initial: Option<AnalysisReport>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    serve_ui_with_bytes(
        initial.map(|r| (r, Vec::new())),
        port,
        open_browser,
        app_window,
    )
}

pub fn serve_ui_with_bytes(
    initial: Option<(AnalysisReport, Vec<u8>)>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    let list = match initial {
        Some(pair) => vec![pair],
        None => Vec::new(),
    };
    serve_ui_multi(list, port, open_browser, app_window)
}

pub fn serve_ui_multi(
    initial: Vec<(AnalysisReport, Vec<u8>)>,
    port: u16,
    open_browser: bool,
    app_window: bool,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}", addr.port());
    let csrf = Arc::new(generate_csrf_token());
    let initial_reports: Vec<AnalysisReport> = initial.iter().map(|(r, _)| r.clone()).collect();
    let html = Arc::new(render_html_session(&initial_reports, true, &csrf));
    let store: SessionStore = Arc::new(Mutex::new(SessionState::default()));
    if let Ok(mut guard) = store.lock() {
        for (rep, raw) in initial {
            let opt_raw = if raw.is_empty() { None } else { Some(raw) };
            guard.insert(rep, opt_raw);
        }
    }
    let shutdown = Arc::new(AtomicBool::new(false));

    println!(
        "pe-lens v{} GUI running at {url}",
        env!("CARGO_PKG_VERSION")
    );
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
        let tok = Arc::clone(&csrf);
        thread::spawn(move || {
            let _ = handle_connection_internal(
                stream,
                &page,
                Some(cache),
                Some((flag, addr)),
                Some(tok.as_str()),
            );
        });
    }

    Ok(())
}

pub fn handle_connection(stream: TcpStream, index_html: &str) -> std::io::Result<()> {
    handle_connection_internal(stream, index_html, None, None, None)
}

pub fn handle_connection_with_store(
    stream: TcpStream,
    index_html: &str,
    store: SessionStore,
) -> std::io::Result<()> {
    handle_connection_internal(stream, index_html, Some(store), None, None)
}

pub fn handle_connection_with_csrf(
    stream: TcpStream,
    index_html: &str,
    store: SessionStore,
    csrf_token: &str,
) -> std::io::Result<()> {
    handle_connection_internal(stream, index_html, Some(store), None, Some(csrf_token))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "header line too long",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if total + len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header line too long",
            ));
        }
        buf.extend_from_slice(avail);
        total += len;
        reader.consume(len);
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn handle_connection_internal(
    mut stream: TcpStream,
    index_html: &str,
    store: Option<SessionStore>,
    shutdown: Option<(Arc<AtomicBool>, SocketAddr)>,
    csrf_token: Option<&str>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(request_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
        return Ok(());
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    let mut content_length = 0usize;
    let mut provided_csrf: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut header_count = 0usize;
    let mut headers_complete = false;
    while header_count < MAX_HEADER_LINES {
        let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
            headers_complete = true;
            break;
        };
        header_count += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            headers_complete = true;
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("x-pe-lens-token") {
                provided_csrf = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_string());
            }
        }
    }

    if !headers_complete {
        write_response(
            &mut stream,
            "431 Request Header Fields Too Large",
            "application/json",
            br#"{"error":"too many request headers"}"#,
        )?;
        return Ok(());
    }

    if let Some(ref host) = host_header {
        if !is_allowed_loopback_host(host) {
            write_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                br#"{"error":"disallowed Host header"}"#,
            )?;
            return Ok(());
        }
    }

    if method == "GET" && (target == "/" || target.starts_with("/?")) {
        write_html_response(&mut stream, "200 OK", index_html.as_bytes())?;
        return Ok(());
    }

    if method == "GET" && target == "/api/health" {
        write_response(
            &mut stream,
            "200 OK",
            "application/json",
            br#"{"status":"ok"}"#,
        )?;
        return Ok(());
    }

    if method == "GET" && target.starts_with("/api/hex") {
        return handle_hex_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/disasm") {
        return handle_disasm_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/functions") {
        return handle_functions_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/xrefs") {
        return handle_xrefs_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/diff") {
        return handle_diff_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/search") {
        return handle_search_request(&mut stream, target, store.as_ref());
    }

    if method == "GET" && target.starts_with("/api/export-html") {
        let sha = extract_query_param(target, "sha").unwrap_or_default();
        let report = store
            .as_ref()
            .and_then(|s| s.lock().ok())
            .and_then(|g| g.reports.get(&sha).cloned());
        if let Some(rep) = report {
            let exported = render_html_session(&[rep], false, "");
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                exported.as_bytes(),
            )?;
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

    if method == "POST" {
        if let Some(expected) = csrf_token {
            if provided_csrf.as_deref() != Some(expected) {
                if content_length > 0 {
                    let drain = (content_length as u64).min(64 * 1024);
                    let _ = std::io::copy(&mut reader.by_ref().take(drain), &mut std::io::sink());
                }
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    br#"{"error":"missing or invalid session token"}"#,
                )?;
                let _ = stream.shutdown(std::net::Shutdown::Write);
                return Ok(());
            }
        }
    }

    if method == "POST" && target == "/api/shutdown" {
        write_response(
            &mut stream,
            "200 OK",
            "application/json",
            br#"{"status":"stopping"}"#,
        )?;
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
        let mut body = Vec::with_capacity(content_length.min(64 * 1024));
        reader
            .by_ref()
            .take(content_length as u64)
            .read_to_end(&mut body)?;
        if body.len() != content_length {
            write_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"truncated request body"}"#,
            )?;
            return Ok(());
        }

        let name =
            extract_query_param(target, "name").unwrap_or_else(|| "uploaded.bin".to_string());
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
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    msg.as_bytes(),
                )?;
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

fn handle_search_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let sha = extract_query_param(target, "sha").unwrap_or_default();
    let query = extract_query_param(target, "q").unwrap_or_default();
    let mode = extract_query_param(target, "mode").unwrap_or_else(|| "hex".to_string());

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

    let pattern: Vec<Option<u8>> = match mode.as_str() {
        "hex" => match parse_hex_pattern(&query) {
            Some(p) if !p.is_empty() && p.len() <= 256 => p,
            _ => {
                return write_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid hex pattern (use e.g. '4d 5a ?? 00')"}"#,
                );
            }
        },
        "ascii" => {
            if query.is_empty() || query.len() > 256 {
                return write_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"query must be 1..=256 characters"}"#,
                );
            }
            query.bytes().map(Some).collect()
        }
        "utf16" => {
            if query.is_empty() || query.len() > 128 {
                return write_response(
                    stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"query must be 1..=128 characters"}"#,
                );
            }
            let mut pat = Vec::with_capacity(query.len() * 2);
            for u in query.encode_utf16() {
                let [lo, hi] = u.to_le_bytes();
                pat.push(Some(lo));
                pat.push(Some(hi));
            }
            pat
        }
        _ => {
            return write_response(
                stream,
                "400 Bad Request",
                "application/json",
                br#"{"error":"mode must be hex, ascii, or utf16"}"#,
            );
        }
    };

    let ascii_ci = mode == "ascii";
    let utf16_ci = mode == "utf16";
    let mut hits = Vec::new();
    let mut truncated = false;
    let plen = pattern.len();
    if raw.len() >= plen {
        let mut i = 0usize;
        let limit = raw.len() - plen;
        while i <= limit {
            let matched = pattern.iter().enumerate().all(|(k, want)| match want {
                None => true,
                Some(b) => {
                    if ascii_ci
                        || (utf16_ci && (k & 1) == 0 && pattern.get(k + 1) == Some(&Some(0)))
                    {
                        raw[i + k].eq_ignore_ascii_case(b)
                    } else {
                        raw[i + k] == *b
                    }
                }
            });
            if matched {
                if hits.len() >= 100 {
                    truncated = true;
                    break;
                }
                let prev_end = (i + plen.max(16)).min(raw.len());
                hits.push(serde_json::json!({
                    "offset": i,
                    "rva": offset_to_rva(&rep.pe, i),
                    "section": section_for_offset(&rep.pe, i),
                    "preview_hex": encode_hex(&raw[i..prev_end]),
                }));
                i += 1;
            } else {
                i += 1;
            }
        }
    }

    let resp = serde_json::json!({
        "query": query,
        "mode": mode,
        "total_hits": hits.len(),
        "truncated": truncated,
        "hits": hits,
    })
    .to_string();
    write_response(stream, "200 OK", "application/json", resp.as_bytes())
}

fn parse_hex_pattern(raw: &str) -> Option<Vec<Option<u8>>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    if trimmed.contains(' ') || trimmed.contains('\t') {
        for tok in trimmed.split_whitespace() {
            if tok == "??" || tok == "?" {
                out.push(None);
            } else if tok.len() == 2 {
                out.push(Some(u8::from_str_radix(tok, 16).ok()?));
            } else {
                return None;
            }
        }
    } else {
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if clean.len() % 2 != 0 {
            return None;
        }
        let bytes = clean.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
            if pair == "??" {
                out.push(None);
            } else {
                out.push(Some(u8::from_str_radix(pair, 16).ok()?));
            }
            i += 2;
        }
    }
    Some(out)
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
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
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
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_html_response(stream: &mut TcpStream, status: &str, body: &[u8]) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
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

fn is_allowed_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let name = match trimmed.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => trimmed,
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1"
}

fn handle_disasm_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let sha = extract_query_param(target, "sha").unwrap_or_default();
    let max_insns = extract_query_param(target, "max")
        .and_then(|s| parse_num(&s))
        .unwrap_or(96)
        .clamp(1, 256);

    let triple = store.and_then(|s| s.lock().ok()).and_then(|g| {
        let rep = g.reports.get(&sha)?.clone();
        let raw = g.raw_bytes.get(&sha).cloned()?;
        let ctx = g.contexts.get(&sha).cloned();
        Some((rep, raw, ctx))
    });
    let Some((rep, raw, ctx_opt)) = triple else {
        return write_response(
            stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"raw binary bytes not cached for this sample"}"#,
        );
    };
    let ctx = ctx_opt
        .unwrap_or_else(|| Arc::new(build_symbol_context(&raw, &rep.pe, &rep.crypto_constants)));

    let rva_u64 = extract_query_param(target, "rva")
        .and_then(|s| parse_num(&s))
        .unwrap_or(rep.pe.entry_point_rva as usize);
    let Ok(rva) = u32::try_from(rva_u64) else {
        return write_response(
            stream,
            "400 Bad Request",
            "application/json",
            br#"{"error":"rva out of 32-bit range"}"#,
        );
    };

    match disassemble_rva_with_context(&raw, &rep.pe, &ctx, rva, max_insns) {
        Ok((disasm, cfg)) => {
            let section = rva_to_offset_pe(&rep.pe, rva)
                .map(|off| section_for_offset(&rep.pe, off))
                .unwrap_or_else(|| "unknown".into());
            let resp = serde_json::json!({
                "rva": rva,
                "section": section,
                "disasm": disasm,
                "cfg": cfg,
            })
            .to_string();
            write_response(stream, "200 OK", "application/json", resp.as_bytes())
        }
        Err(msg) => {
            let err = serde_json::json!({ "error": msg }).to_string();
            write_response(
                stream,
                "400 Bad Request",
                "application/json",
                err.as_bytes(),
            )
        }
    }
}

fn handle_functions_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let sha = extract_query_param(target, "sha").unwrap_or_default();
    let q = extract_query_param(target, "q")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind_filter = extract_query_param(target, "kind")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let offset = extract_query_param(target, "offset")
        .and_then(|s| parse_num(&s))
        .unwrap_or(0);
    let limit = extract_query_param(target, "limit")
        .and_then(|s| parse_num(&s))
        .unwrap_or(200)
        .clamp(1, 500);

    let data = store.and_then(|s| s.lock().ok()).and_then(|g| {
        if let Some(ctx) = g.contexts.get(&sha) {
            return Some(ctx.all_functions.clone());
        }
        g.reports.get(&sha).map(|r| r.pe.functions.clone())
    });
    let Some(all) = data else {
        return write_response(
            stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"report not found in session"}"#,
        );
    };

    let total = all.len();
    let mut filtered: Vec<&crate::pe::PeFunctionEntry> = all
        .iter()
        .filter(|f| {
            if !kind_filter.is_empty() && kind_filter != "all" && f.kind != kind_filter {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            let rva_hex = format!("0x{:x}", f.rva);
            let name_match = f
                .name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(&q));
            name_match || rva_hex.contains(&q) || f.kind.contains(&q)
        })
        .collect();
    filtered.sort_by_key(|f| {
        let rank = match f.kind.as_str() {
            "entrypoint" => 0u8,
            "tls" => 1u8,
            "export" => 2u8,
            _ => 3u8,
        };
        (rank, f.rva)
    });
    let filtered_count = filtered.len();
    let page: Vec<&crate::pe::PeFunctionEntry> =
        filtered.into_iter().skip(offset).take(limit).collect();

    let resp = serde_json::json!({
        "total": total,
        "filtered": filtered_count,
        "offset": offset,
        "limit": limit,
        "functions": page,
    })
    .to_string();
    write_response(stream, "200 OK", "application/json", resp.as_bytes())
}

fn handle_xrefs_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let sha = extract_query_param(target, "sha").unwrap_or_default();
    let Some(rva_u64) = extract_query_param(target, "rva").and_then(|s| parse_num(&s)) else {
        return write_response(
            stream,
            "400 Bad Request",
            "application/json",
            br#"{"error":"missing or invalid rva"}"#,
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

    let triple = store.and_then(|s| s.lock().ok()).and_then(|g| {
        let rep = g.reports.get(&sha)?.clone();
        let raw = g.raw_bytes.get(&sha).cloned()?;
        let ctx = g.contexts.get(&sha).cloned();
        Some((rep, raw, ctx))
    });
    let Some((rep, raw, ctx_opt)) = triple else {
        return write_response(
            stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"raw binary bytes not cached for this sample"}"#,
        );
    };
    let funcs = ctx_opt
        .as_ref()
        .map(|c| c.all_functions.as_slice())
        .unwrap_or(rep.pe.functions.as_slice());
    let xrefs = find_code_xrefs(&raw, &rep.pe, rva, funcs, 128);
    let resp = serde_json::json!({
        "target_rva": rva,
        "total": xrefs.len(),
        "xrefs": xrefs,
    })
    .to_string();
    write_response(stream, "200 OK", "application/json", resp.as_bytes())
}

fn handle_diff_request(
    stream: &mut TcpStream,
    target: &str,
    store: Option<&SessionStore>,
) -> std::io::Result<()> {
    let base_sha = extract_query_param(target, "base").unwrap_or_default();
    let cand_sha = extract_query_param(target, "cand").unwrap_or_default();
    let pair = store.and_then(|s| s.lock().ok()).and_then(|g| {
        let base_rep = g.reports.get(&base_sha)?.clone();
        let cand_rep = g.reports.get(&cand_sha)?.clone();
        let base_raw = g.raw_bytes.get(&base_sha).cloned();
        let cand_raw = g.raw_bytes.get(&cand_sha).cloned();
        Some((base_rep, base_raw, cand_rep, cand_raw))
    });
    let Some((base_rep, base_raw, cand_rep, cand_raw)) = pair else {
        return write_response(
            stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"baseline or candidate report not found in session"}"#,
        );
    };
    let diff = match (base_raw, cand_raw) {
        (Some(br), Some(cr)) => diff_reports_with_bytes(&base_rep, &br, &cand_rep, &cr),
        _ => diff_reports(&base_rep, &cand_rep),
    };
    let json = serde_json::to_vec(&diff).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, "200 OK", "application/json", &json)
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
        out.push(bytes[i]);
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
