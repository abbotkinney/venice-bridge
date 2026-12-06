//! Minimal Railway-facing HTTP process for health and deployment smoke tests.
//! This is not the mesh daemon, WireGuard endpoint, or a production API.

use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};

static REQUESTS: AtomicU64 = AtomicU64::new(0);

fn response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}",
        body.len(), body
    )?;
    stream.flush()
}

fn handle(mut stream: TcpStream) -> std::io::Result<()> {
    let mut request = [0u8; 4096];
    let size = stream.read(&mut request)?;
    if size == 0 {
        return Ok(());
    }
    REQUESTS.fetch_add(1, Ordering::Relaxed);

    let line = std::str::from_utf8(&request[..size])
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("");
    let path = line.split_whitespace().nth(1).unwrap_or("/");

    match path {
        "/health" | "/healthz" => response(
            &mut stream,
            "200 OK",
            "application/json",
            r#"{"status":"ok","service":"venice-bridge-api"}"#,
        ),
        "/api/telemetry" => {
            let body = format!(
                r#"{{"service":"venice-bridge-api","status":"ok","http_requests":{}}}"#,
                REQUESTS.load(Ordering::Relaxed)
            );
            response(&mut stream, "200 OK", "application/json", &body)
        }
        "/metrics" => {
            let body = format!(
                "# HELP venice_http_requests_total Requests handled by this process.\n# TYPE venice_http_requests_total counter\nvenice_http_requests_total {}\n",
                REQUESTS.load(Ordering::Relaxed)
            );
            response(&mut stream, "200 OK", "text/plain; version=0.0.4", &body)
        }
        _ => response(
            &mut stream,
            "404 Not Found",
            "application/json",
            r#"{"error":"not_found"}"#,
        ),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))?;
    eprintln!("Venice Bridge test API listening on 0.0.0.0:{port}");
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(error) = handle(stream) {
                    eprintln!("request error: {error}");
                }
            }
            Err(error) => eprintln!("accept error: {error}"),
        }
    }
    Ok(())
}
