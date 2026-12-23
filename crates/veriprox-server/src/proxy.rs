#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    parse_tls_client_hello_ja4, Action, ConnState, Event, TlsClientProfile, TransportMeta,
    VerifiedAccessIdentity,
};

use crate::admin::SharedRuntime;
use crate::logging::emit_structured_access_log;
use crate::tls::{build_quic_h3_server_config, build_tcp_tls_config, load_server_tls_material};
use crate::upstream::UpstreamPool;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

fn is_websocket_upgrade(headers: &[Header]) -> bool {
    let has_ws = headers
        .iter()
        .any(|h| h.lower_name == "upgrade" && h.value.eq_ignore_ascii_case("websocket"));
    let has_conn_up = headers.iter().any(|h| {
        h.lower_name == "connection" && h.value.to_ascii_lowercase().contains("upgrade")
    });
    has_ws && has_conn_up
}

async fn apply_bounded_tarpit(rt: &SharedRuntime, route_id: &str, delay_ms: u64) {
    if delay_ms == 0 {
        return;
    }
    if let Ok(_permit) = rt.tarpit_semaphore.try_acquire() {
        rt.metrics.tarpit_active.fetch_add(1, Ordering::Relaxed);
        rt.metrics.record_swarm_event(route_id, "tarpit");
        tokio::time::sleep(Duration::from_millis(delay_ms.min(2000))).await;
        rt.metrics.tarpit_active.fetch_sub(1, Ordering::Relaxed);
    }
}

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
            Some((r.id.clone(), team_name.clone(), aud_tags.clone()))
        } else {
            None
        }
    });

    let (route_id, team_name, aud_tags) = gate_params?;
    let Some(token) = headers
        .iter()
        .find(|h| h.lower_name == "cf-access-jwt-assertion")
        .map(|h| h.value.as_str())
    else {
        rt.metrics.record_access_jwt(&route_id, "missing");
        return None;
    };

    match rt
        .access_verifier
        .verify(token, &team_name, &aud_tags)
        .await
    {
        Ok(id) => {
            rt.metrics.record_access_jwt(&route_id, "ok");
            Some(id)
        }
        Err(_) => {
            rt.metrics.record_access_jwt(&route_id, "invalid");
            None
        }
    }
}

/// Serve raw HTTP/1.1 (including RFC 6455 WebSocket upgrades) directly through the
/// Lean-verified, lock-free `veriprox-core` Sans-IO pipeline.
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
        client_fingerprint: None,
    };
    let mut state = ConnState::new(conn_id, meta);
    let mut read_buf = [0u8; 8192];

    while !state.is_closed() {
        let n = match stream.read(&mut read_buf).await {
            Ok(0) => {
                let cfg = rt.config.load();
                let _ = state.step(Event::ClientClosed, &cfg, &rt.waf);
                break;
            }
            Ok(n) => n,
            Err(_) => {
                let cfg = rt.config.load();
                let _ = state.step(Event::ClientClosed, &cfg, &rt.waf);
                break;
            }
        };

        let req_start = Instant::now();
        let cfg = rt.config.load();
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

        let actions = state.step(Event::ClientBytes(read_buf[..n].to_vec()), &cfg, &rt.waf);

        let mut should_close = false;
        for action in actions {
            match action {
                Action::EmitLog(log) => {
                    let dur = req_start.elapsed().as_secs_f64();
                    let route_label = log.route_id.as_deref().unwrap_or("_unmatched");
                    rt.metrics
                        .record_http_request(route_label, "h1", &log.method, log.status, dur);
                    if log.outcome.starts_with("swarm_") {
                        rt.metrics.record_swarm_event(route_label, &log.outcome);
                    }
                    emit_structured_access_log(
                        &cfg.observability,
                        rt.loki_sink.as_ref(),
                        &log,
                        "h1",
                        dur * 1000.0,
                        None,
                        None,
                        false,
                    );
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
                    } else if headers.iter().any(|h| h.lower_name == "x-veriprox-waf") {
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
                    rt.metrics
                        .record_client_profile(fwd.client_profile.class.as_label());
                    if fwd.waf_decision.evaluated {
                        let sigs: Vec<(String, String)> = fwd
                            .waf_decision
                            .signals
                            .iter()
                            .map(|s| (s.category.clone(), s.rule.clone()))
                            .collect();
                        rt.metrics.record_waf_decision(
                            &fwd.route_id,
                            &format!("{:?}", fwd.waf_decision.action).to_ascii_lowercase(),
                            &sigs,
                        );
                    }
                    apply_bounded_tarpit(&rt, &fwd.route_id, fwd.tarpit_delay_ms).await;

                    // Handle RFC 6455 WebSocket Upgrade seamlessly!
                    if is_websocket_upgrade(&fwd.headers) {
                        rt.metrics.websocket_upgrades.fetch_add(1, Ordering::Relaxed);
                        match pool.proxy_websocket_upgrade(&mut stream, &fwd).await {
                            Ok(st) => {
                                let dur = req_start.elapsed().as_secs_f64();
                                rt.metrics.record_http_request(
                                    &fwd.route_id,
                                    "ws",
                                    &fwd.method,
                                    st,
                                    dur,
                                );
                            }
                            Err(err) => {
                                rt.metrics.record_upstream_error(&fwd.route_id, "ws", "upgrade");
                                warn!(error = %err, route = %fwd.route_id, "WebSocket upgrade failed");
                            }
                        }
                        should_close = true;
                        break;
                    }

                    rt.metrics.requests_forwarded.fetch_add(1, Ordering::Relaxed);
                    let binding = fwd.binding.clone();
                    match pool.forward(&fwd).await {
                        Ok((_ep, status, resp_headers, resp_body)) => {
                            let post_actions = state.step(
                                Event::UpstreamResponse {
                                    binding,
                                    status,
                                    headers: resp_headers,
                                    body: resp_body,
                                },
                                &cfg,
                                &rt.waf,
                            );
                            for pa in post_actions {
                                match pa {
                                    Action::EmitLog(log) => {
                                        let dur = req_start.elapsed().as_secs_f64();
                                        let route_label =
                                            log.route_id.as_deref().unwrap_or("_unmatched");
                                        rt.metrics.record_http_request(
                                            route_label,
                                            "h1",
                                            &log.method,
                                            log.status,
                                            dur,
                                        );
                                        emit_structured_access_log(
                                            &cfg.observability,
                                            rt.loki_sink.as_ref(),
                                            &log,
                                            "h1",
                                            dur * 1000.0,
                                            Some(&fwd.client_profile),
                                            Some(&fwd.waf_decision),
                                            fwd.swarm_defense_active,
                                        );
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
                        Err((ep, kind, err)) => {
                            rt.metrics.record_upstream_error(&fwd.route_id, &ep, kind);
                            warn!(error = %err, route = %fwd.route_id, endpoint = %ep, "upstream forward failed");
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
/// through the exact same lock-free `veriprox-core` Sans-IO pipeline.
#[allow(clippy::too_many_arguments)]
pub async fn process_framed_request(
    rt: &SharedRuntime,
    pool: &UpstreamPool,
    peer_ip: IpAddr,
    tls_sni: Option<String>,
    tls_profile: Option<TlsClientProfile>,
    via_tunnel: bool,
    protocol: &str,
    method: String,
    raw_target: String,
    host: String,
    headers: Vec<Header>,
    body: Vec<u8>,
    alt_svc_header: Option<String>,
) -> Result<(u16, Vec<Header>, Vec<u8>), String> {
    let req_start = Instant::now();
    let verified_access = maybe_verify_access_jwt(rt, &host, &headers).await;
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
    let mut state = ConnState::new(
        conn_id,
        TransportMeta {
            peer_ip,
            tls_sni,
            via_tunnel,
            verified_access,
            client_fingerprint: tls_profile.as_ref().map(|t| t.ja4.clone()),
        },
    )
    .with_tls_profile(tls_profile);

    let cfg = rt.config.load();
    let actions = state.step(
        Event::FramedRequest {
            method,
            raw_target,
            host,
            headers,
            body,
            keep_alive: false,
            protocol: protocol.to_string(),
        },
        &cfg,
        &rt.waf,
    );

    for action in actions {
        match action {
            Action::EmitLog(log) => {
                let dur = req_start.elapsed().as_secs_f64();
                let route_label = log.route_id.as_deref().unwrap_or("_unmatched");
                rt.metrics
                    .record_http_request(route_label, protocol, &log.method, log.status, dur);
                if log.outcome.starts_with("swarm_") {
                    rt.metrics.record_swarm_event(route_label, &log.outcome);
                }
                emit_structured_access_log(
                    &cfg.observability,
                    rt.loki_sink.as_ref(),
                    &log,
                    protocol,
                    dur * 1000.0,
                    None,
                    None,
                    false,
                );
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
                rt.metrics
                    .record_client_profile(fwd.client_profile.class.as_label());
                if fwd.waf_decision.evaluated {
                    let sigs: Vec<(String, String)> = fwd
                        .waf_decision
                        .signals
                        .iter()
                        .map(|s| (s.category.clone(), s.rule.clone()))
                        .collect();
                    rt.metrics.record_waf_decision(
                        &fwd.route_id,
                        &format!("{:?}", fwd.waf_decision.action).to_ascii_lowercase(),
                        &sigs,
                    );
                }
                apply_bounded_tarpit(rt, &fwd.route_id, fwd.tarpit_delay_ms).await;

                rt.metrics.requests_forwarded.fetch_add(1, Ordering::Relaxed);
                let binding = fwd.binding.clone();
                match pool.forward(&fwd).await {
                    Ok((_ep, status, resp_headers, resp_body)) => {
                        let post_actions = state.step(
                            Event::UpstreamResponse {
                                binding,
                                status,
                                headers: resp_headers,
                                body: resp_body,
                            },
                            &cfg,
                            &rt.waf,
                        );
                        for pa in post_actions {
                            match pa {
                                Action::EmitLog(log) => {
                                    let dur = req_start.elapsed().as_secs_f64();
                                    let route_label =
                                        log.route_id.as_deref().unwrap_or("_unmatched");
                                    rt.metrics.record_http_request(
                                        route_label,
                                        protocol,
                                        &log.method,
                                        log.status,
                                        dur,
                                    );
                                    emit_structured_access_log(
                                        &cfg.observability,
                                        rt.loki_sink.as_ref(),
                                        &log,
                                        protocol,
                                        dur * 1000.0,
                                        Some(&fwd.client_profile),
                                        Some(&fwd.waf_decision),
                                        fwd.swarm_defense_active,
                                    );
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
                    Err((ep, kind, err)) => {
                        rt.metrics.record_upstream_error(&fwd.route_id, &ep, kind);
                        warn!(error = %err, route = %fwd.route_id, endpoint = %ep, "upstream error on framed request");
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

/// Serve HTTPS (TLS 1.2/1.3, HTTP/2 + HTTP/1.1 via ALPN + real TLS ClientHello JA4 profiling)
/// and optional HTTP/3 over QUIC (`quinn` + `h3`).
pub async fn serve_https_and_http3(
    https_cfg: veriprox_core::config::HttpsListenerConfig,
    rt: Arc<SharedRuntime>,
    pool: Arc<UpstreamPool>,
) -> Result<(SocketAddr, Option<SocketAddr>), String> {
    let material = load_server_tls_material(&https_cfg)?;
    // Publish server leaf X.509 expiry to Prometheus immediately!
    if let Some(leaf) = material.cert_chain.first() {
        if let Some(ts) = crate::probe::parse_der_not_after_unix(leaf.as_ref()) {
            rt.metrics.set_tls_server_cert_expiry("server_leaf", ts);
        }
    }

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

    info!(addr = %tcp_addr, alt_svc = ?alt_svc_header, "HTTPS (HTTP/2 + HTTP/1.1 ALPN + TLS JA4) listener active");
    let acceptor = TlsAcceptor::from(tcp_tls);

    tokio::spawn(async move {
        while let Ok((tcp, peer)) = tcp_listener.accept().await {
            let acceptor = acceptor.clone();
            let rt_c = rt.clone();
            let pool_c = pool.clone();
            let alt = alt_svc_header.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                rt_c.metrics
                    .active_connections
                    .fetch_add(1, Ordering::Relaxed);

                // Non-consuming socket peek of raw TLS ClientHello for zero-unsafe JA4 profiling!
                let mut hello_buf = [0u8; 1024];
                let tls_profile = match tokio::time::timeout(
                    Duration::from_millis(500),
                    tcp.peek(&mut hello_buf),
                )
                .await
                {
                    Ok(Ok(n)) if n > 0 => parse_tls_client_hello_ja4(&hello_buf[..n]),
                    _ => None,
                };

                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    rt_c.metrics
                        .active_connections
                        .fetch_sub(1, Ordering::Relaxed);
                    return;
                };
                let sni = tls_stream.get_ref().1.server_name().map(ToString::to_string);
                let proto = match tls_stream.get_ref().1.alpn_protocol() {
                    Some(b"h2") => "h2",
                    _ => "h1s",
                };
                let io = TokioIo::new(tls_stream);
                let rt_svc = rt_c.clone();
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rt_i = rt_svc.clone();
                    let pool_i = pool_c.clone();
                    let sni_i = sni.clone();
                    let tls_p = tls_profile.clone();
                    let alt_i = alt.clone();
                    async move {
                        handle_hyper_https_request(
                            req,
                            peer.ip(),
                            sni_i,
                            tls_p,
                            proto,
                            alt_i,
                            rt_i,
                            pool_i,
                        )
                        .await
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
                rt_c.metrics
                    .active_connections
                    .fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok((tcp_addr, quic_bound_addr))
}

#[allow(clippy::too_many_arguments)]
async fn handle_hyper_https_request(
    req: Request<Incoming>,
    peer_ip: IpAddr,
    tls_sni: Option<String>,
    tls_profile: Option<TlsClientProfile>,
    protocol: &str,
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
        tls_profile,
        false,
        protocol,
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
        Err(reason) => Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            reason,
        )),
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
                        None,
                        false,
                        "h3",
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
                                    "connection"
                                        | "keep-alive"
                                        | "transfer-encoding"
                                        | "content-length"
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
