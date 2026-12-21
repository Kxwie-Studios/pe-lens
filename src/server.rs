use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::thread;

use crate::html_ui::render_html;
use crate::{analyze_bytes, AnalysisReport, AnalyzeOptions};

const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;

pub fn serve_ui(
    initial: Option<AnalysisReport>,
    port: u16,
    open_browser: bool,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}", addr.port());
    let html = Arc::new(render_html(initial.as_ref(), true));

    println!("pe-lens GUI running at {url}");
    println!("Press Ctrl+C to stop.");

    if open_browser {
        launch_browser(&url);
    }

    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        let page = Arc::clone(&html);
        thread::spawn(move || {
            let _ = handle_connection(stream, &page);
        });
    }

    Ok(())
}

pub fn handle_connection(mut stream: TcpStream, index_html: &str) -> std::io::Result<()> {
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

fn launch_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}
