#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use veriprox_core::config::SecurityGate;
use veriprox_core::http1::Header;
use veriprox_core::{
    Action, ConnState, Event, RedactedLogRecord, TransportMeta, VerifiedAccessIdentity,
};

use crate::admin::SharedRuntime;
use crate::tls::{build_quic_h3_server_config, build_tcp_tls_config, load_server_tls_material};
use crate::upstream::UpstreamPool;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Emit a provably redacted structured JSON access log via `tracing`.
fn emit_redacted_log(log: &RedactedLogRecord) {
    debug!(
        route_id = ?log.route_id,
        method = %log.method,
        host = %log.host,
        path = %log.path,
        peer_ip = %log.peer_ip,
        status = log.status,
        outcome = %log.outcome,
        "access_log"
    );
}

/// Inspect headers for `Cf-Access-Jwt-Assertion` and run fail-closed verification
/// if any route matching `host` uses `SecurityGate::AccessGated`.
pub async fn maybe_verify_access_jwt(
    rt: &SharedRuntime,
    host: &str,
    headers: &[Header],
) -> Option<VerifiedAccessIdentity> {
    let cfg = rt.config.load();
    let norm_host = veriprox_core::normalize_host(host);
    let gate_params = cfg.routes.iter().find_map(|r| {
        let host_ok = r
            .hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&norm_host) || h == "*");
        if !host_ok {
            return None;
        }
        if let SecurityGate::AccessGated {
            team_name,
            aud_tags,
            ..
        } = &r.gate
        {
            Some((team_name.clone(), aud_tags.clone()))
        } else {
            None
        }
    });

    let (team_name, aud_tags) = gate_params?;
    let token = headers
        .iter()
        .find(|h| h.lower_name == "cf-access-jwt-assertion")
        .map(|h| h.value.as_str())?;

    rt.access_verifier
        .verify(token, &team_name, &aud_tags)
        .await
        .ok()
}

/// Serve raw HTTP/1.1 directly through the Lean-verified `veriprox-core` Sans-IO parser & state machine.
pub async fn serve_http1_listener(
    listener: TcpListener,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) -> Result<(), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    info!(addr = %addr, "HTTP/1.1 Sans-IO listener active");

    loop {
        let (stream, peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let rt_c = rt.clone();
        let pool_c = pool.clone();
        tokio::spawn(async move {
            handle_raw_http1_conn(stream, peer, rt_c, pool_c).await;
        });
    }
}

async fn handle_raw_http1_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) {
    let _ = stream.set_nodelay(true);
    rt.metrics.active_connections.fetch_add(1, Ordering::Relaxed);
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let meta = TransportMeta {
        peer_ip: peer.ip(),
        tls_sni: None,
        via_tunnel: false,
        verified_access: None,
    };
    let mut state = ConnState::new(conn_id, meta);
    let mut read_buf = [0u8; 8192];

    while !state.is_closed() {
        let n = match stream.read(&mut read_buf).await {
            Ok(0) => {
                let cfg = rt.config.load();
                let mut waf = rt.waf.lock().unwrap();
                let _ = state.step(Event::ClientClosed, &cfg, &mut waf);
                break;
            }
            Ok(n) => n,
            Err(_) => break,
        };

        let cfg = rt.config.load();
        // Pre-verify Access JWT only if any configured route uses AccessGated.
        let has_access_route = cfg
            .routes
            .iter()
            .any(|r| matches!(r.gate, SecurityGate::AccessGated { .. }));
        if has_access_route {
            if let Ok(head) = veriprox_core::parse_http1_head(&read_buf[..n], &cfg.limits) {
                state.meta.verified_access =
                    maybe_verify_access_jwt(&rt, &head.host, &head.headers).await;
            }
        }

        let actions = {
            let mut waf = rt.waf.lock().unwrap();
            state.step(Event::ClientBytes(read_buf[..n].to_vec()), &cfg, &mut waf)
        };

        let mut should_close = false;
        for action in actions {
            match action {
                Action::EmitLog(log) => {
                    rt.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
                    emit_redacted_log(&log);
                }
                Action::AbortConnection { reason } => {
                    rt.metrics.requests_blocked_gate.fetch_add(1, Ordering::Relaxed);
                    debug!(conn_id, reason = %reason, "aborting HTTP/1.1 connection");
                    should_close = true;
                    break;
                }
                Action::SendResponse {
                    status,
                    headers,
                    body,
                    close_after,
                } => {
                    if status == 400 || status == 413 || status == 431 {
                        rt.metrics
                            .requests_rejected_parse
                            .fetch_add(1, Ordering::Relaxed);
                    } else if headers
                        .iter()
                        .any(|h| h.lower_name == "x-veriprox-waf")
                    {
                        rt.metrics
                            .requests_blocked_waf
                            .fetch_add(1, Ordering::Relaxed);
                    } else if status == 403 {
                        rt.metrics
                            .requests_blocked_gate
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    let wire = format_http1_response(status, &headers, &body, close_after, None);
                    if stream.write_all(&wire).await.is_err() || close_after {
                        should_close = true;
                        break;
                    }
                }
                Action::ForwardUpstream(fwd) => {
                    rt.metrics.requests_forwarded.fetch_add(1, Ordering::Relaxed);
                    let binding = fwd.binding.clone();
                    match pool.forward(&fwd).await {
                        Ok((status, resp_headers, resp_body)) => {
                            let post_actions = {
                                let mut waf = rt.waf.lock().unwrap();
                                state.step(
                                    Event::UpstreamResponse {
                                        binding,
                                        status,
                                        headers: resp_headers,
                                        body: resp_body,
                                    },
                                    &cfg,
                                    &mut waf,
                                )
                            };
                            for pa in post_actions {
                                match pa {
                                    Action::EmitLog(log) => {
                                        rt.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
                                        emit_redacted_log(&log);
                                    }
                                    Action::SendResponse {
                                        status,
                                        headers,
                                        body,
                                        close_after,
                                    } => {
                                        let wire = format_http1_response(
                                            status,
                                            &headers,
                                            &body,
                                            close_after,
                                            None,
                                        );
                                        if stream.write_all(&wire).await.is_err() || close_after {
                                            should_close = true;
                                        }
                                    }
                                    Action::AbortConnection { .. } => {
                                        should_close = true;
                                    }
                                    Action::ForwardUpstream(_) => {}
                                }
                            }
                        }
                        Err(err) => {
                            rt.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                            warn!(error = %err, route = %fwd.route_id, "upstream forward failed");
                            let wire = format_http1_response(
                                502,
                                &[Header::new("Content-Type", "application/json")],
                                br#"{"error":"bad_gateway"}"#,
                                true,
                                None,
                            );
                            let _ = stream.write_all(&wire).await;
                            should_close = true;
                        }
                    }
                }
            }
        }
        if should_close {
            break;
        }
    }

    rt.metrics.active_connections.fetch_sub(1, Ordering::Relaxed);
}

/// Process a framed request (from HTTP/2, HTTPS/1.1, HTTP/3, or native Cloudflare Tunnel)
/// through the exact same `veriprox-core` Sans-IO pipeline.
#[allow(clippy::too_many_arguments)]
pub async fn process_framed_request(
    rt: &SharedRuntime,
    pool: &UpstreamPool,
    peer_ip: IpAddr,
    tls_sni: Option<String>,
    via_tunnel: bool,
    method: String,
    raw_target: String,
    host: String,
    headers: Vec<Header>,
    body: Vec<u8>,
    alt_svc_header: Option<String>,
) -> Result<(u16, Vec<Header>, Vec<u8>), String> {
    let verified_access = maybe_verify_access_jwt(rt, &host, &headers).await;
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let mut state = ConnState::new(
        conn_id,
        TransportMeta {
            peer_ip,
            tls_sni,
            via_tunnel,
            verified_access,
        },
    );

    let cfg = rt.config.load();
    let actions = {
        let mut waf = rt.waf.lock().unwrap();
        state.step(
            Event::FramedRequest {
                method,
                raw_target,
                host,
                headers,
                body,
                keep_alive: false,
            },
            &cfg,
            &mut waf,
        )
    };

    for action in actions {
        match action {
            Action::EmitLog(log) => {
                rt.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
                emit_redacted_log(&log);
            }
            Action::AbortConnection { reason } => {
                rt.metrics.requests_blocked_gate.fetch_add(1, Ordering::Relaxed);
                return Err(reason);
            }
            Action::SendResponse {
                status,
                mut headers,
                body,
                ..
            } => {
                if let Some(alt) = &alt_svc_header {
                    headers.push(Header::new("Alt-Svc", alt.clone()));
                }
                if headers.iter().any(|h| h.lower_name == "x-veriprox-waf") {
                    rt.metrics
                        .requests_blocked_waf
                        .fetch_add(1, Ordering::Relaxed);
                } else if status == 403 {
                    rt.metrics
                        .requests_blocked_gate
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Ok((status, headers, body));
            }
            Action::ForwardUpstream(fwd) => {
                rt.metrics.requests_forwarded.fetch_add(1, Ordering::Relaxed);
                let binding = fwd.binding.clone();
                match pool.forward(&fwd).await {
                    Ok((status, resp_headers, resp_body)) => {
                        let post_actions = {
                            let mut waf = rt.waf.lock().unwrap();
                            state.step(
                                Event::UpstreamResponse {
                                    binding,
                                    status,
                                    headers: resp_headers,
                                    body: resp_body,
                                },
                                &cfg,
                                &mut waf,
                            )
                        };
                        for pa in post_actions {
                            match pa {
                                Action::EmitLog(log) => {
                                    rt.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
                                    emit_redacted_log(&log);
                                }
                                Action::SendResponse {
                                    status,
                                    mut headers,
                                    body,
                                    ..
                                } => {
                                    if let Some(alt) = &alt_svc_header {
                                        headers.push(Header::new("Alt-Svc", alt.clone()));
                                    }
                                    return Ok((status, headers, body));
                                }
                                Action::AbortConnection { reason } => return Err(reason),
                                Action::ForwardUpstream(_) => {}
                            }
                        }
                    }
                    Err(err) => {
                        rt.metrics.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        warn!(error = %err, "upstream error on framed request");
                        return Ok((
                            502,
                            vec![Header::new("Content-Type", "application/json")],
                            br#"{"error":"bad_gateway"}"#.to_vec(),
                        ));
                    }
                }
            }
        }
    }

    Ok((500, Vec::new(), Vec::new()))
}

/// Serve HTTPS (TLS 1.2/1.3, HTTP/2 + HTTP/1.1 via ALPN) and optional HTTP/3 over QUIC (`quinn` + `h3`).
pub async fn serve_https_and_http3(
    https_cfg: veriprox_core::config::HttpsListenerConfig,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) -> Result<(SocketAddr, Option<SocketAddr>), String> {
    let material = load_server_tls_material(&https_cfg)?;
    let tcp_tls = build_tcp_tls_config(&material)?;
    let tcp_listener = TcpListener::bind(&https_cfg.listen)
        .await
        .map_err(|e| format!("bind HTTPS '{}': {}", https_cfg.listen, e))?;
    let tcp_addr = tcp_listener.local_addr().map_err(|e| e.to_string())?;

    let mut quic_bound_addr = None;
    let alt_svc_header = if https_cfg.enable_http3 {
        let quic_cfg = build_quic_h3_server_config(&material)?;
        let quic_bind_str = https_cfg
            .quic_listen
            .clone()
            .unwrap_or_else(|| tcp_addr.to_string());
        let quic_sock: SocketAddr = quic_bind_str
            .parse()
            .map_err(|e| format!("invalid quic_listen '{}': {}", quic_bind_str, e))?;
        let endpoint = quinn::Endpoint::server(quic_cfg, quic_sock)
            .map_err(|e| format!("bind QUIC/HTTP3 '{}': {}", quic_sock, e))?;
        let local_quic = endpoint.local_addr().map_err(|e| e.to_string())?;
        quic_bound_addr = Some(local_quic);
        info!(addr = %local_quic, "HTTP/3 (QUIC) listener active");

        let rt_h3 = rt.clone();
        let pool_h3 = pool.clone();
        tokio::spawn(async move {
            serve_h3_endpoint(endpoint, rt_h3, pool_h3).await;
        });

        Some(format!(
            "h3=\":{}\"; ma={}",
            local_quic.port(),
            https_cfg.alt_svc_max_age
        ))
    } else {
        None
    };

    info!(addr = %tcp_addr, alt_svc = ?alt_svc_header, "HTTPS (HTTP/2 + HTTP/1.1 ALPN) listener active");
    let acceptor = TlsAcceptor::from(tcp_tls);

    tokio::spawn(async move {
        while let Ok((tcp, peer)) = tcp_listener.accept().await {
            let acceptor = acceptor.clone();
            let rt_c = rt.clone();
            let pool_c = pool.clone();
            let alt = alt_svc_header.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let sni = tls_stream.get_ref().1.server_name().map(ToString::to_string);
                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rt_i = rt_c.clone();
                    let pool_i = pool_c.clone();
                    let sni_i = sni.clone();
                    let alt_i = alt.clone();
                    async move {
                        handle_hyper_https_request(req, peer.ip(), sni_i, alt_i, rt_i, pool_i).await
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    Ok((tcp_addr, quic_bound_addr))
}

async fn handle_hyper_https_request(
    req: Request<Incoming>,
    peer_ip: IpAddr,
    tls_sni: Option<String>,
    alt_svc: Option<String>,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) -> Result<Response<Full<Bytes>>, std::io::Error> {
    let method = req.method().as_str().to_string();
    let raw_target = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
        .or_else(|| tls_sni.clone())
        .unwrap_or_default();

    let mut headers = Vec::with_capacity(req.headers().len());
    for (name, val) in req.headers() {
        if let Ok(v) = val.to_str() {
            headers.push(Header::new(name.as_str().to_string(), v.to_string()));
        }
    }
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes().to_vec())
        .unwrap_or_default();

    match process_framed_request(
        &rt,
        &pool,
        peer_ip,
        tls_sni,
        false,
        method,
        raw_target,
        host,
        headers,
        body,
        alt_svc,
    )
    .await
    {
        Ok((status, resp_headers, resp_body)) => {
            let mut builder =
                Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
            for h in resp_headers {
                if !h.lower_name.eq_ignore_ascii_case("content-length") {
                    builder = builder.header(h.name, h.value);
                }
            }
            Ok(builder.body(Full::new(Bytes::from(resp_body))).unwrap())
        }
        Err(reason) => Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, reason)),
    }
}

async fn serve_h3_endpoint(
    endpoint: quinn::Endpoint,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let rt_c = rt.clone();
        let pool_c = pool.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            let peer_ip = conn.remote_address().ip();
            let tls_sni = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|hd| hd.server_name);

            let Ok(mut h3_conn) =
                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
            else {
                return;
            };

            while let Ok(Some(resolver)) = h3_conn.accept().await {
                let rt_r = rt_c.clone();
                let pool_r = pool_c.clone();
                let sni_r = tls_sni.clone();
                tokio::spawn(async move {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let method = req.method().as_str().to_string();
                    let raw_target = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_string())
                        .unwrap_or_else(|| "/".to_string());
                    let host = req
                        .uri()
                        .authority()
                        .map(|a| a.as_str().to_string())
                        .or_else(|| {
                            req.headers()
                                .get("host")
                                .and_then(|v| v.to_str().ok())
                                .map(ToString::to_string)
                        })
                        .or_else(|| sni_r.clone())
                        .unwrap_or_default();

                    let mut headers = Vec::new();
                    for (name, val) in req.headers() {
                        if let Ok(v) = val.to_str() {
                            headers.push(Header::new(name.as_str().to_string(), v.to_string()));
                        }
                    }

                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() {
                            let slice = chunk.chunk();
                            body.extend_from_slice(slice);
                            let len = slice.len();
                            chunk.advance(len);
                        }
                    }

                    match process_framed_request(
                        &rt_r,
                        &pool_r,
                        peer_ip,
                        sni_r,
                        false,
                        method,
                        raw_target,
                        host,
                        headers,
                        body,
                        None,
                    )
                    .await
                    {
                        Ok((status, resp_headers, resp_body)) => {
                            let mut builder = Response::builder()
                                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
                            for h in resp_headers {
                                if !matches!(
                                    h.lower_name.as_str(),
                                    "connection" | "keep-alive" | "transfer-encoding" | "content-length"
                                ) {
                                    builder = builder.header(h.name, h.value);
                                }
                            }
                            if let Ok(resp) = builder.body(()) {
                                if stream.send_response(resp).await.is_ok() {
                                    if !resp_body.is_empty() {
                                        let _ = stream.send_data(Bytes::from(resp_body)).await;
                                    }
                                    let _ = stream.finish().await;
                                }
                            }
                        }
                        Err(_) => {
                            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        }
                    }
                });
            }
        });
    }
}

fn format_http1_response(
    status: u16,
    headers: &[Header],
    body: &[u8],
    close_after: bool,
    alt_svc: Option<&str>,
) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Response",
    };

    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status, reason).as_bytes());
    for h in headers {
        if matches!(
            h.lower_name.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) {
            continue;
        }
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(h.value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(alt) = alt_svc {
        out.extend_from_slice(format!("Alt-Svc: {}\r\n", alt).as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(if close_after {
        b"Connection: close\r\n\r\n"
    } else {
        b"Connection: keep-alive\r\n\r\n"
    });
    out.extend_from_slice(body);
    out
}
