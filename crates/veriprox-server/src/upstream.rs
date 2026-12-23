#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use veriprox_core::http1::Header;
use veriprox_core::ForwardRequest;

use crate::tls::build_pinned_mtls_client_config;

/// Pooled upstream connection manager with strict per-origin pool isolation.
///
/// Plain HTTP upstreams are keyed by `(route_id, endpoint)` so two routes never
/// share an upstream socket; pinned mTLS upstreams verify the exact per-origin
/// server CA, client leaf cert, and exact DNS SAN with `Host == SNI`.
#[derive(Default)]
pub struct UpstreamPool {
    plain_idle: Mutex<BTreeMap<String, Vec<TcpStream>>>,
    mtls_configs: Mutex<BTreeMap<String, Arc<rustls::ClientConfig>>>,
}

impl UpstreamPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn forward(
        &self,
        req: &ForwardRequest,
    ) -> Result<(u16, Vec<Header>, Vec<u8>), String> {
        let endpoint = req
            .upstream
            .endpoints
            .first()
            .ok_or_else(|| "no upstream endpoints available".to_string())?;
        let timeout = Duration::from_millis(req.upstream.response_header_timeout_ms.max(1000));

        let target_uri = match &req.raw_query {
            Some(q) if !q.is_empty() => format!("{}?{}", req.canonical_path, q),
            _ => req.canonical_path.clone(),
        };

        // Serialize clean HTTP/1.1 request to upstream.
        let mut wire = Vec::with_capacity(512 + req.body.len());
        wire.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.method, target_uri).as_bytes());

        let mut has_host = false;
        for h in &req.headers {
            if matches!(
                h.lower_name.as_str(),
                "connection" | "transfer-encoding" | "content-length" | "keep-alive"
            ) {
                continue;
            }
            if h.lower_name == "host" {
                has_host = true;
            }
            wire.extend_from_slice(h.name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(h.value.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        if !has_host {
            let fallback_host = req
                .upstream
                .mtls
                .as_ref()
                .map(|m| m.server_name.as_str())
                .unwrap_or(endpoint.as_str());
            wire.extend_from_slice(format!("Host: {}\r\n", fallback_host).as_bytes());
        }
        if !req.body.is_empty() || matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
        }
        if req.upstream.keepalive && req.upstream.mtls.is_none() {
            wire.extend_from_slice(b"Connection: keep-alive\r\n");
        } else {
            wire.extend_from_slice(b"Connection: close\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&req.body);

        if let Some(mtls) = &req.upstream.mtls {
            // Pinned mTLS upstream path (exact SAN + custom per-origin CA + client leaf).
            let tls_cfg = {
                let mut cache = self.mtls_configs.lock().unwrap();
                if let Some(existing) = cache.get(&req.binding.pool_key) {
                    existing.clone()
                } else {
                    let built = build_pinned_mtls_client_config(mtls)?;
                    cache.insert(req.binding.pool_key.clone(), built.clone());
                    built
                }
            };
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(endpoint))
                .await
                .map_err(|_| "upstream mTLS connect timeout".to_string())?
                .map_err(|e| format!("upstream mTLS connect error: {}", e))?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from(mtls.server_name.clone())
                .map_err(|_| format!("invalid mTLS server_name '{}'", mtls.server_name))?;
            let connector = TlsConnector::from(tls_cfg);
            let mut tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| "upstream mTLS handshake timeout".to_string())?
                .map_err(|e| format!("upstream mTLS handshake failed: {}", e))?;

            let (status, headers, body, _reusable) =
                tokio::time::timeout(timeout, exchange_http1(&mut tls_stream, &wire))
                    .await
                    .map_err(|_| "upstream mTLS response timeout".to_string())??;
            Ok((status, headers, body))
        } else {
            // Plain HTTP upstream path with per-route isolated keep-alive pool.
            let pool_key = req.binding.pool_key.clone();
            if req.upstream.keepalive {
                let cached = {
                    let mut pool = self.plain_idle.lock().unwrap();
                    pool.get_mut(&pool_key).and_then(|v| v.pop())
                };
                if let Some(mut stream) = cached {
                    if let Ok(Ok((status, headers, body, reusable))) =
                        tokio::time::timeout(timeout, exchange_http1(&mut stream, &wire)).await
                    {
                        if reusable {
                            let mut pool = self.plain_idle.lock().unwrap();
                            let bucket = pool.entry(pool_key).or_default();
                            if bucket.len() < 64 {
                                bucket.push(stream);
                            }
                        }
                        return Ok((status, headers, body));
                    }
                }
            }

            let mut stream = tokio::time::timeout(timeout, TcpStream::connect(endpoint))
                .await
                .map_err(|_| "upstream connect timeout".to_string())?
                .map_err(|e| format!("upstream connect error '{}': {}", endpoint, e))?;
            let _ = stream.set_nodelay(true);

            let (status, headers, body, reusable) =
                tokio::time::timeout(timeout, exchange_http1(&mut stream, &wire))
                    .await
                    .map_err(|_| "upstream response timeout".to_string())??;

            if req.upstream.keepalive && reusable {
                let mut pool = self.plain_idle.lock().unwrap();
                let bucket = pool.entry(pool_key).or_default();
                if bucket.len() < 64 {
                    bucket.push(stream);
                }
            }

            Ok((status, headers, body))
        }
    }
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request_wire: &[u8],
) -> Result<(u16, Vec<Header>, Vec<u8>, bool), String> {
    stream
        .write_all(request_wire)
        .await
        .map_err(|e| format!("upstream write error: {}", e))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err("upstream response headers too large".to_string());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("upstream read error: {}", e))?;
        if n == 0 {
            return Err("upstream closed before response headers".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end - 4])
        .map_err(|_| "upstream non-UTF8 response headers".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("missing upstream status line")?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts.next().ok_or("malformed upstream status line")?;
    let status: u16 = parts
        .next()
        .ok_or("missing upstream status code")?
        .parse()
        .map_err(|_| "invalid upstream status code")?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim().to_string();
            let lower = name.trim().to_ascii_lowercase();
            match lower.as_str() {
                "content-length" => {
                    content_length = trimmed.parse::<usize>().ok();
                }
                "transfer-encoding" if trimmed.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "connection" if trimmed.to_ascii_lowercase().contains("close") => {
                    conn_close = true;
                }
                _ => {}
            }
            if !matches!(lower.as_str(), "transfer-encoding" | "connection" | "keep-alive") {
                headers.push(Header::new(name.trim().to_string(), trimmed));
            }
        }
    }

    let mut rem = buf.split_off(head_end);

    let (body, reusable) = if chunked {
        let mut decoder = veriprox_core::ChunkedDecoder::new(32 * 1024 * 1024, 4 * 1024 * 1024);
        let mut out = Vec::new();
        loop {
            let (consumed, decoded) = decoder
                .decode(&rem)
                .map_err(|e| format!("upstream chunked decode error: {}", e))?;
            rem.drain(..consumed);
            out.extend_from_slice(&decoded);
            if decoder.is_finished() {
                break;
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("upstream chunk read error: {}", e))?;
            if n == 0 {
                return Err("upstream closed mid-chunked body".to_string());
            }
            rem.extend_from_slice(&tmp[..n]);
        }
        (out, !conn_close && rem.is_empty())
    } else if let Some(cl) = content_length {
        while rem.len() < cl {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("upstream body read error: {}", e))?;
            if n == 0 {
                return Err("upstream closed mid-body".to_string());
            }
            rem.extend_from_slice(&tmp[..n]);
        }
        rem.truncate(cl);
        (rem, !conn_close)
    } else if matches!(status, 204 | 304) || (100..200).contains(&status) {
        (Vec::new(), !conn_close)
    } else {
        // Read until EOF (close-delimited).
        loop {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("upstream eof read error: {}", e))?;
            if n == 0 {
                break;
            }
            rem.extend_from_slice(&tmp[..n]);
        }
        (rem, false)
    };

    Ok((status, headers, body, reusable))
}
