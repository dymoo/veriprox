#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use veriprox_core::http1::Header;
use veriprox_core::ForwardRequest;

use crate::tls::build_pinned_mtls_client_config;

#[derive(Debug, Clone)]
struct EndpointHealth {
    active_healthy: bool,
    ejected_until: Option<Instant>,
}

impl Default for EndpointHealth {
    fn default() -> Self {
        Self {
            active_healthy: true,
            ejected_until: None,
        }
    }
}

/// Pooled upstream connection manager with:
/// - Strict per-origin pool isolation (`route_id::endpoint`)
/// - Multi-endpoint round-robin & sticky-cookie load balancing
/// - Active health probe tracking + passive outlier ejection (`fail_duration_secs`)
/// - Pinned per-origin mTLS (exact DNS SAN + custom server CA + client leaf)
/// - Bidirectional WebSocket (`101 Switching Protocols`) tunnel pass-through
#[derive(Default)]
pub struct UpstreamPool {
    plain_idle: Mutex<BTreeMap<String, Vec<TcpStream>>>,
    mtls_configs: Mutex<BTreeMap<String, Arc<rustls::ClientConfig>>>,
    endpoint_health: Mutex<BTreeMap<(String, String), EndpointHealth>>,
    rr_counter: AtomicUsize,
}

impl UpstreamPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_endpoint_health(&self, route_id: &str, endpoint: &str, healthy: bool) {
        let mut map = self.endpoint_health.lock().unwrap();
        let entry = map
            .entry((route_id.to_string(), endpoint.to_string()))
            .or_default();
        entry.active_healthy = healthy;
        if healthy {
            entry.ejected_until = None;
        }
    }

    fn eject_endpoint(&self, route_id: &str, endpoint: &str, duration: Duration) {
        let mut map = self.endpoint_health.lock().unwrap();
        let entry = map
            .entry((route_id.to_string(), endpoint.to_string()))
            .or_default();
        entry.ejected_until = Some(Instant::now() + duration);
    }

    /// Select a healthy endpoint using sticky cookie (if configured & present) or round-robin.
    pub fn select_endpoint<'a>(&self, req: &'a ForwardRequest) -> Option<&'a str> {
        let eps = &req.upstream.endpoints;
        if eps.is_empty() {
            return None;
        }
        if eps.len() == 1 {
            return Some(eps[0].as_str());
        }

        let now = Instant::now();
        let healthy_indices: Vec<usize> = {
            let map = self.endpoint_health.lock().unwrap();
            eps.iter()
                .enumerate()
                .filter_map(|(i, ep)| {
                    let st = map.get(&(req.route_id.clone(), ep.clone()));
                    let ok = match st {
                        None => true,
                        Some(h) => {
                            h.active_healthy
                                && h.ejected_until.map(|until| now >= until).unwrap_or(true)
                        }
                    };
                    if ok { Some(i) } else { None }
                })
                .collect()
        };

        let candidates: Vec<usize> = if healthy_indices.is_empty() {
            (0..eps.len()).collect()
        } else {
            healthy_indices
        };

        // Sticky cookie affinity if configured.
        if let Some(cookie_name) = req
            .upstream
            .health
            .as_ref()
            .and_then(|h| h.sticky_cookie.as_deref())
        {
            if let Some(cookie_hdr) = req.headers.iter().find(|h| h.lower_name == "cookie") {
                for part in cookie_hdr.value.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=') {
                        if k.trim() == cookie_name {
                            let hash = fnv1a_usize(v.trim().as_bytes());
                            let idx = candidates[hash % candidates.len()];
                            return Some(eps[idx].as_str());
                        }
                    }
                }
            }
        }

        let rr = self.rr_counter.fetch_add(1, Ordering::Relaxed);
        let idx = candidates[rr % candidates.len()];
        Some(eps[idx].as_str())
    }

    pub async fn forward(
        &self,
        req: &ForwardRequest,
    ) -> Result<(String, u16, Vec<Header>, Vec<u8>), (String, &'static str, String)> {
        let endpoint = self
            .select_endpoint(req)
            .ok_or_else(|| ("none".to_string(), "no_endpoints", "no upstream endpoints".to_string()))?
            .to_string();
        let timeout = Duration::from_millis(req.upstream.response_header_timeout_ms.max(1000));
        let fail_dur = Duration::from_secs(
            req.upstream
                .health
                .as_ref()
                .map(|h| h.fail_duration_secs)
                .unwrap_or(30),
        );

        let target_uri = match &req.raw_query {
            Some(q) if !q.is_empty() => format!("{}?{}", req.canonical_path, q),
            _ => req.canonical_path.clone(),
        };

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
            let tls_cfg = {
                let mut cache = self.mtls_configs.lock().unwrap();
                if let Some(existing) = cache.get(&req.binding.pool_key) {
                    existing.clone()
                } else {
                    let built = build_pinned_mtls_client_config(mtls)
                        .map_err(|e| (endpoint.clone(), "tls_config", e))?;
                    cache.insert(req.binding.pool_key.clone(), built.clone());
                    built
                }
            };
            let tcp = tokio::time::timeout(timeout, TcpStream::connect(&endpoint))
                .await
                .map_err(|_| {
                    self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                    (endpoint.clone(), "timeout", "mTLS connect timeout".to_string())
                })?
                .map_err(|e| {
                    self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                    (endpoint.clone(), "connect", e.to_string())
                })?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from(mtls.server_name.clone())
                .map_err(|_| (endpoint.clone(), "san_mismatch", "invalid server_name".to_string()))?;
            let connector = TlsConnector::from(tls_cfg);
            let mut tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| (endpoint.clone(), "timeout", "mTLS handshake timeout".to_string()))?
                .map_err(|e| {
                    self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                    (endpoint.clone(), "tls_handshake", e.to_string())
                })?;

            let (status, headers, body, _reusable) =
                tokio::time::timeout(timeout, exchange_http1(&mut tls_stream, &wire))
                    .await
                    .map_err(|_| (endpoint.clone(), "timeout", "mTLS response timeout".to_string()))?
                    .map_err(|e| (endpoint.clone(), "bad_response", e))?;
            Ok((endpoint, status, headers, body))
        } else {
            let pool_key = format!("{}::{}", req.route_id, endpoint);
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
                        return Ok((endpoint, status, headers, body));
                    }
                }
            }

            let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&endpoint))
                .await
                .map_err(|_| {
                    self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                    (endpoint.clone(), "timeout", "connect timeout".to_string())
                })?
                .map_err(|e| {
                    self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                    (endpoint.clone(), "connect", e.to_string())
                })?;
            let _ = stream.set_nodelay(true);

            let (status, headers, body, reusable) =
                tokio::time::timeout(timeout, exchange_http1(&mut stream, &wire))
                    .await
                    .map_err(|_| {
                        self.eject_endpoint(&req.route_id, &endpoint, fail_dur);
                        (endpoint.clone(), "timeout", "response timeout".to_string())
                    })?
                    .map_err(|e| (endpoint.clone(), "bad_response", e))?;

            if req.upstream.keepalive && reusable {
                let mut pool = self.plain_idle.lock().unwrap();
                let bucket = pool.entry(pool_key).or_default();
                if bucket.len() < 64 {
                    bucket.push(stream);
                }
            }

            Ok((endpoint, status, headers, body))
        }
    }

    /// Perform an RFC 6455 HTTP/1.1 WebSocket (`Upgrade: websocket`) bidirectional tunnel
    /// after the request has already passed `veriprox-core`'s security gates, swarm admission,
    /// WAF inspection, and identity-header scrubbing.
    pub async fn proxy_websocket_upgrade<C: AsyncRead + AsyncWrite + Unpin>(
        &self,
        client: &mut C,
        req: &ForwardRequest,
    ) -> Result<u16, String> {
        let endpoint = self
            .select_endpoint(req)
            .ok_or_else(|| "no upstream endpoints".to_string())?;
        let target_uri = match &req.raw_query {
            Some(q) if !q.is_empty() => format!("{}?{}", req.canonical_path, q),
            _ => req.canonical_path.clone(),
        };

        let mut upstream = TcpStream::connect(endpoint)
            .await
            .map_err(|e| format!("ws upstream connect error: {}", e))?;
        let _ = upstream.set_nodelay(true);

        let mut wire = Vec::with_capacity(512);
        wire.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.method, target_uri).as_bytes());
        for h in &req.headers {
            wire.extend_from_slice(h.name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(h.value.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        upstream
            .write_all(&wire)
            .await
            .map_err(|e| format!("ws write handshake: {}", e))?;

        // Read upstream handshake response head and relay directly to client.
        let mut resp_buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        let head_end = loop {
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if resp_buf.len() > 16 * 1024 {
                return Err("ws upstream response headers too large".to_string());
            }
            let n = upstream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("ws read handshake: {}", e))?;
            if n == 0 {
                return Err("ws upstream closed during handshake".to_string());
            }
            resp_buf.extend_from_slice(&tmp[..n]);
        };

        let status = std::str::from_utf8(&resp_buf[..head_end])
            .ok()
            .and_then(|s| s.lines().next())
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(502);

        client
            .write_all(&resp_buf)
            .await
            .map_err(|e| format!("ws relay handshake to client: {}", e))?;

        if status == 101 {
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
        }
        Ok(status)
    }
}

fn fnv1a_usize(bytes: &[u8]) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h as usize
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
