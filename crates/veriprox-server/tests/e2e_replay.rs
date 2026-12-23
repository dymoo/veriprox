#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Version};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use veriprox_core::config::*;
use veriprox_core::http1::Header;
use veriprox_server::admin::{serve_admin_api, SharedRuntime};
use veriprox_server::proxy::{process_framed_request, serve_http1_listener, serve_https_and_http3};
use veriprox_server::upstream::UpstreamPool;
use veriprox_tunnel::access_jwt::test_support::{generate_es256_test_signer, sign_test_access_jwt};
use veriprox_tunnel::{
    run_quic_tunnel_connector, spawn_mock_cf_edge, AccessJwtVerifier, JwksDocument, TunnelSession,
};

/// Spawn a deterministic echo upstream returning JSON `{method, path, headers, body}`.
async fn spawn_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head_end = pos + 4;
                    let head_str = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let mut lines = head_str.split("\r\n");
                    let req_line = lines.next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut headers = BTreeMap::new();
                    let mut cl = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let lk = k.trim().to_ascii_lowercase();
                            let val = v.trim().to_string();
                            if lk == "content-length" {
                                cl = val.parse().unwrap_or(0);
                            }
                            headers.insert(lk, val);
                        }
                    }
                    while buf.len() < head_end + cl {
                        let Ok(m) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if m == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..m]);
                    }
                    let body_str =
                        String::from_utf8_lossy(&buf[head_end..head_end + cl]).to_string();
                    buf.drain(..head_end + cl);

                    let payload = serde_json::to_vec(&json!({
                        "method": method,
                        "path": path,
                        "headers": headers,
                        "body": body_str,
                    }))
                    .unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        payload.len()
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err()
                        || sock.write_all(&payload).await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn raw_http1_exchange(addr: SocketAddr, req_bytes: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req_bytes).await.unwrap();
    let mut resp = Vec::new();
    let mut tmp = [0u8; 4096];
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match s.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    resp.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_str = String::from_utf8_lossy(&resp[..pos]);
                        let cl = head_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if resp.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
            }
        }
    })
    .await;

    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn build_test_config(upstream: SocketAddr) -> ProxyConfig {
    ProxyConfig {
        version: "v1".to_string(),
        listeners: ListenersConfig {
            http: Some("127.0.0.1:0".to_string()),
            https: None,
            admin: "127.0.0.1:0".to_string(),
            metrics: None,
        },
        limits: ResourceLimits::default(),
        trust: TrustConfig::default(),
        acme: None,
        tunnels: vec![],
        waf: GlobalWafConfig::default(),
        observability: ObservabilityConfig::default(),
        routes: vec![
            RouteConfig {
                id: "public-api".to_string(),
                hosts: vec!["api.example.com".to_string()],
                path_prefixes: vec!["/v1".to_string()],
                exact_paths: vec!["/ping".to_string()],
                deny_paths: vec!["/v1/internal".to_string()],
                methods: vec!["GET".to_string(), "POST".to_string()],
                gate: SecurityGate::Public,
                require_host_eq_sni: true,
                scrub_identity_headers: true,
                waf: Some(RouteWafConfig {
                    enabled: true,
                    mode: Some(WafAction::Block),
                    schema: Some(PositiveSchemaConfig {
                        allowed_content_types: vec!["application/json".to_string()],
                        max_json_depth: Some(4),
                        max_json_keys: Some(32),
                        max_body_bytes: Some(8192),
                        block_proto_pollution: true,
                        reject_duplicate_query_params: true,
                        query_param_types: BTreeMap::from([("id".to_string(), ParamType::Int)]),
                        required_headers: vec![],
                    }),
                }),
                swarm: None,
                mcp: None,
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec![upstream.to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: true,
                    flush_immediately: false,
                    response_header_timeout_ms: 5000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::from([(
                    "X-Content-Type-Options".to_string(),
                    "nosniff".to_string(),
                )]),
            },
            RouteConfig {
                id: "shadow-api".to_string(),
                hosts: vec!["shadow.example.com".to_string()],
                path_prefixes: vec!["/".to_string()],
                exact_paths: vec![],
                deny_paths: vec![],
                methods: vec![],
                gate: SecurityGate::Public,
                require_host_eq_sni: false,
                scrub_identity_headers: true,
                waf: Some(RouteWafConfig {
                    enabled: true,
                    mode: Some(WafAction::ShadowLog),
                    schema: None,
                }),
                swarm: None,
                mcp: None,
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec![upstream.to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: true,
                    flush_immediately: false,
                    response_header_timeout_ms: 5000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::new(),
            },
            RouteConfig {
                id: "access-app".to_string(),
                hosts: vec!["portal.example.com".to_string()],
                path_prefixes: vec!["/".to_string()],
                exact_paths: vec![],
                deny_paths: vec![],
                methods: vec![],
                gate: SecurityGate::AccessGated {
                    team_name: "example-team".to_string(),
                    aud_tags: vec!["aud-portal-001".to_string()],
                    require_tunnel: true,
                },
                require_host_eq_sni: false,
                scrub_identity_headers: true,
                waf: None,
                swarm: None,
                mcp: None,
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec![upstream.to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: true,
                    flush_immediately: false,
                    response_header_timeout_ms: 5000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::new(),
            },
        ],
    }
}

#[tokio::test]
async fn e2e_http1_routing_smuggling_waf_scrubbing_and_atomic_admin_reload() {
    let upstream = spawn_echo_upstream().await;
    let cfg = build_test_config(upstream);
    let rt = Arc::new(SharedRuntime::new(cfg.clone()));
    let pool = Arc::new(UpstreamPool::new());

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(serve_http1_listener(http_listener, rt.clone(), pool.clone()));

    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    tokio::spawn(serve_admin_api(admin_listener, rt.clone()));

    // 1. Clean GET + identity-header scrubbing + security response header verification.
    let (st, head, body) = raw_http1_exchange(
        http_addr,
        b"GET /v1/items?id=42&name=O%27Reilly HTTP/1.1\r\nHost: api.example.com\r\nX-Authentik-Email: fake@evil.test\r\nRemote-User: root\r\nX-Pgadmin-User: forged\r\nX-Forwarded-For: 10.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200, "benign request with apostrophe must pass: {}", body);
    assert!(head.contains("X-Content-Type-Options: nosniff"));
    let echo: Value = serde_json::from_str(&body).unwrap();
    let up_hdrs = echo["headers"].as_object().unwrap();
    assert!(!up_hdrs.contains_key("x-authentik-email"));
    assert!(!up_hdrs.contains_key("remote-user"));
    assert!(!up_hdrs.contains_key("x-pgadmin-user"));
    assert!(!up_hdrs.contains_key("x-forwarded-for"));

    // 2. Chunked POST body forwarding.
    let (st, _, body) = raw_http1_exchange(
        http_addr,
        b"POST /v1/events HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n11\r\n{\"event\":\"hello\"}\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200, "chunked JSON POST must succeed: {}", body);
    let echo: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(echo["body"], "{\"event\":\"hello\"}");

    // 3. Smuggling CL+TE rejected deterministically with 400.
    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"POST /v1/events HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(st, 400, "CL+TE smuggling must be rejected");

    // 4. Canonicalization anti-evasion blocks traversal & double-encoding before routing.
    for evil_target in [
        "/v1/../v1/internal",
        "/v1/%2e%2e/admin",
        "/v1/%252e%252e/admin",
        "/v1/internal",
    ] {
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
            evil_target
        );
        let (st, _, _) = raw_http1_exchange(http_addr, req.as_bytes()).await;
        assert!(
            st == 400 || st == 403,
            "expected 400/403 for '{}', got {}",
            evil_target,
            st
        );
    }

    // 5. Day-0 O(n) WAF blocks SQLi, XSS, SSRF, JSON bomb, prototype pollution, and HPP.
    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /v1/search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 403, "WAF must block SQLi");

    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /v1/search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 403, "WAF must block XSS");

    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /v1/fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 403, "WAF must block cloud metadata SSRF");

    let proto_body = br#"{"__proto__":{"admin":true}}"#;
    let proto_req = format!(
        "POST /v1/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        proto_body.len(),
        std::str::from_utf8(proto_body).unwrap()
    );
    // 5b. Prototype pollution after 3 prior WAF alerts from the same peer IP triggers
    // behavioral repeat-offender escalation (95 + 40 = 135 >= abort_threshold 100 -> Abort!).
    let (st, _, _) = raw_http1_exchange(http_addr, proto_req.as_bytes()).await;
    assert!(
        st == 403 || st == 0,
        "WAF positive schema + behavioral escalation must block (403) or abort (0), got {}",
        st
    );

    // 6. Shadow mode allows request while logging redacted WAF trace (sensitive password redacted).
    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /login?password=%27%20OR%201=1%20-- HTTP/1.1\r\nHost: shadow.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200, "ShadowLog route must allow request while recording trace");

    // 7. Admin API: verify redacted WAF traces, /explain, /health, /metrics, atomic /load, and rollback!
    let (st, _, traces_body) = raw_http1_exchange(
        admin_addr,
        b"GET /waf/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        traces_body.contains("[REDACTED]"),
        "WAF trace must redact sensitive query params: {}",
        traces_body
    );

    let (st, _, explain_body) = raw_http1_exchange(
        admin_addr,
        b"GET /explain?host=api.example.com&path=/v1/items&method=GET HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let exp: Value = serde_json::from_str(&explain_body).unwrap();
    assert_eq!(exp["matched"], true);
    assert_eq!(exp["route_id"], "public-api");

    // Invalid POST /load must return 422 and preserve existing routes (automatic rollback).
    let mut bad_cfg = cfg.clone();
    bad_cfg.listeners.admin = "0.0.0.0:2019".to_string(); // Forbidden non-loopback admin!
    let bad_json = serde_json::to_vec(&bad_cfg).unwrap();
    let load_bad = format!(
        "POST /load HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bad_json.len(),
        String::from_utf8_lossy(&bad_json)
    );
    let (st, _, load_bad_body) = raw_http1_exchange(admin_addr, load_bad.as_bytes()).await;
    assert_eq!(st, 422);
    assert!(load_bad_body.contains("ADMIN_NOT_LOOPBACK"));

    // Valid POST /load adds a new route zero-downtime.
    let mut good_cfg = cfg.clone();
    good_cfg.routes.push(RouteConfig {
        id: "reloaded-route".to_string(),
        hosts: vec!["new.example.com".to_string()],
        path_prefixes: vec!["/".to_string()],
        exact_paths: vec![],
        deny_paths: vec![],
        methods: vec![],
        gate: SecurityGate::Public,
        require_host_eq_sni: false,
        scrub_identity_headers: true,
        waf: None,
        swarm: None,
        mcp: None,
        log_policy: None,
        upstream: Some(UpstreamConfig {
            endpoints: vec![upstream.to_string()],
            mtls: None,
            override_host: None,
            preserve_original_host_header: None,
            keepalive: true,
            flush_immediately: false,
            response_header_timeout_ms: 5000,
            health: None,
        }),
        redirect: None,
        response_headers: BTreeMap::new(),
    });
    let good_json = serde_json::to_vec(&good_cfg).unwrap();
    let load_good = format!(
        "POST /load HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        good_json.len(),
        String::from_utf8_lossy(&good_json)
    );
    let (st, _, _) = raw_http1_exchange(admin_addr, load_good.as_bytes()).await;
    assert_eq!(st, 200);

    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /hello HTTP/1.1\r\nHost: new.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200, "newly loaded route must serve immediately without restart");
}

#[tokio::test]
async fn e2e_native_cloudflare_tunnel_and_fail_closed_access_jwt() {
    let upstream = spawn_echo_upstream().await;
    let (enc_key, jwk) = generate_es256_test_signer("edge-key-1");
    let verifier =
        AccessJwtVerifier::offline_with_jwks("example-team", JwksDocument { keys: vec![jwk] });

    let cfg = build_test_config(upstream);
    let rt = Arc::new(SharedRuntime::new(cfg).with_access_verifier(verifier));
    let pool = Arc::new(UpstreamPool::new());

    let tunnel_id = "00000000-0000-0000-0000-00000000cafe".to_string();
    let (mock_edge, _edge_task) = spawn_mock_cf_edge(tunnel_id.clone()).await.unwrap();

    let session = TunnelSession::new(
        tunnel_id,
        "acct-example".to_string(),
        "test-tunnel-secret",
        0,
        "connector-0".to_string(),
        vec!["mcp.internal.example.com".to_string()],
    );

    let rt_t = rt.clone();
    let pool_t = pool.clone();
    let edge_addr = mock_edge.addr;
    let edge_cert = mock_edge.cert_der.clone();
    tokio::spawn(async move {
        let _ = run_quic_tunnel_connector(
            edge_addr,
            "edge.mock.veriprox.test",
            Some(edge_cert),
            session,
            move |_sid, method, raw_target, host, hdrs, body| {
                let rt = rt_t.clone();
                let pool = pool_t.clone();
                async move {
                    let core_hdrs: Vec<Header> =
                        hdrs.into_iter().map(|(k, v)| Header::new(k, v)).collect();
                    match process_framed_request(
                        &rt,
                        &pool,
                        "127.0.0.1".parse::<IpAddr>().unwrap(),
                        None,
                        None,
                        true, // Arrived via native outbound QUIC tunnel!
                        "tunnel",
                        method,
                        raw_target,
                        host,
                        core_hdrs,
                        body,
                        None,
                    )
                    .await
                    {
                        Ok((st, out_h, out_b)) => (
                            st,
                            out_h.into_iter().map(|h| (h.name, h.value)).collect(),
                            out_b,
                        ),
                        Err(_) => (403, vec![], b"aborted".to_vec()),
                    }
                }
            },
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(150)).await;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as usize;

    // 1. Missing Access JWT -> fail-closed 403.
    let resp_no_jwt = mock_edge
        .send_http_request("GET", "/app", "portal.example.com", vec![], vec![])
        .await
        .unwrap();
    assert_eq!(resp_no_jwt.status, 403);

    // 2. Wrong AUD Access JWT -> fail-closed 403.
    let wrong_aud_jwt = sign_test_access_jwt(
        &enc_key,
        "edge-key-1",
        "example-team",
        "aud-wrong-999",
        "owner@example.com",
        now + 600,
    );
    let resp_wrong_aud = mock_edge
        .send_http_request(
            "GET",
            "/app",
            "portal.example.com",
            vec![("Cf-Access-Jwt-Assertion".to_string(), wrong_aud_jwt)],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(resp_wrong_aud.status, 403);

    // 3. Valid Access JWT -> 200 OK routed straight through veriprox-core (zero loopback hop!).
    let valid_jwt = sign_test_access_jwt(
        &enc_key,
        "edge-key-1",
        "example-team",
        "aud-portal-001",
        "owner@example.com",
        now + 600,
    );
    let resp_ok = mock_edge
        .send_http_request(
            "GET",
            "/app/dashboard",
            "portal.example.com",
            vec![("Cf-Access-Jwt-Assertion".to_string(), valid_jwt)],
            vec![],
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status, 200);
    let echo: Value = serde_json::from_slice(&resp_ok.body).unwrap();
    assert_eq!(echo["path"], "/app/dashboard");
}

#[tokio::test]
async fn e2e_http2_and_http3_quic_with_alt_svc_and_pinned_mtls_upstream() {
    // Generate ephemeral server cert for veriprox HTTPS/HTTP3 listener.
    let tmp_dir = std::env::temp_dir().join(format!("veriprox-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let front_cert = rcgen::generate_simple_self_signed(vec![
        "api.example.com".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let front_cert_pem = front_cert.cert.pem();
    let front_key_pem = front_cert.key_pair.serialize_pem();
    let front_cert_path = tmp_dir.join("front.crt");
    let front_key_path = tmp_dir.join("front.key");
    std::fs::write(&front_cert_path, &front_cert_pem).unwrap();
    std::fs::write(&front_key_path, &front_key_pem).unwrap();

    // Generate ephemeral pinned mTLS origin PKI (per-origin server CA + origin leaf + client leaf).
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let origin_san = "origin.internal.example.com".to_string();
    let origin_params = rcgen::CertificateParams::new(vec![origin_san.clone()]).unwrap();
    let origin_key = rcgen::KeyPair::generate().unwrap();
    let origin_cert = origin_params
        .signed_by(&origin_key, &ca_cert, &ca_key)
        .unwrap();

    let client_params = rcgen::CertificateParams::new(vec!["veriprox-client".to_string()]).unwrap();
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    let ca_path = tmp_dir.join("server-ca.crt");
    let cli_cert_path = tmp_dir.join("client.crt");
    let cli_key_path = tmp_dir.join("client.key");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cli_cert_path, client_cert.pem()).unwrap();
    std::fs::write(&cli_key_path, client_key.serialize_pem()).unwrap();

    // Spawn pinned mTLS origin server requiring client cert signed by `ca_cert`.
    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .unwrap();
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    let origin_tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_client_cert_verifier(client_verifier)
    .with_single_cert(
        vec![CertificateDer::from(origin_cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            origin_key.serialize_der(),
        )),
    )
    .unwrap();
    let origin_acceptor = TlsAcceptor::from(Arc::new(origin_tls));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = origin_listener.accept().await {
            let acc = origin_acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let has_matching_host = req_str
                    .to_ascii_lowercase()
                    .contains("host: origin.internal.example.com");
                let body: &[u8] = if has_matching_host {
                    b"{\"mtls\":\"verified\"}"
                } else {
                    b"{\"mtls\":\"host_mismatch\"}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.write_all(body).await;
            });
        }
    });

    let cfg = ProxyConfig {
        version: "v1".to_string(),
        listeners: ListenersConfig {
            http: None,
            https: Some(HttpsListenerConfig {
                listen: "127.0.0.1:0".to_string(),
                enable_http3: true,
                quic_listen: Some("127.0.0.1:0".to_string()),
                alt_svc_max_age: 3600,
                cert_pem_path: Some(front_cert_path.to_string_lossy().to_string()),
                key_pem_path: Some(front_key_path.to_string_lossy().to_string()),
                self_signed_dev: false,
            }),
            admin: "127.0.0.1:0".to_string(),
            metrics: None,
        },
        limits: ResourceLimits::default(),
        trust: TrustConfig::default(),
        acme: None,
        tunnels: vec![],
        waf: GlobalWafConfig::default(),
        observability: ObservabilityConfig::default(),
        routes: vec![RouteConfig {
            id: "mtls-api".to_string(),
            hosts: vec!["api.example.com".to_string()],
            path_prefixes: vec!["/".to_string()],
            exact_paths: vec![],
            deny_paths: vec![],
            methods: vec!["GET".to_string()],
            gate: SecurityGate::Public,
            require_host_eq_sni: true,
            scrub_identity_headers: true,
            waf: None,
            swarm: None,
            mcp: None,
            log_policy: None,
            upstream: Some(UpstreamConfig {
                endpoints: vec![origin_addr.to_string()],
                mtls: Some(UpstreamMtlsConfig {
                    server_name: origin_san.clone(),
                    server_ca_pem_path: ca_path.to_string_lossy().to_string(),
                    client_cert_pem_path: cli_cert_path.to_string_lossy().to_string(),
                    client_key_pem_path: cli_key_path.to_string_lossy().to_string(),
                    require_exact_san: true,
                    enforce_host_eq_sni: true,
                }),
                override_host: Some(origin_san),
                preserve_original_host_header: Some("X-Original-Host".to_string()),
                keepalive: false,
                flush_immediately: false,
                response_header_timeout_ms: 5000,
                health: None,
            }),
            redirect: None,
            response_headers: BTreeMap::new(),
        }],
    };

    let rt = Arc::new(SharedRuntime::new(cfg.clone()));
    let pool = Arc::new(UpstreamPool::new());
    let (https_addr, quic_addr) =
        serve_https_and_http3(cfg.listeners.https.unwrap(), rt, pool)
            .await
            .unwrap();
    let quic_addr = quic_addr.expect("HTTP/3 QUIC listener must bind");

    let mut front_roots = RootCertStore::empty();
    front_roots
        .add(CertificateDer::from(front_cert.cert.der().to_vec()))
        .unwrap();

    // 1. Test HTTP/2 over TLS -> pinned mTLS origin + Alt-Svc advertisement.
    let mut h2_tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(front_roots.clone())
    .with_no_client_auth();
    h2_tls.alpn_protocols = vec![b"h2".to_vec()];

    let tcp = TcpStream::connect(https_addr).await.unwrap();
    let tls_stream = TlsConnector::from(Arc::new(h2_tls))
        .connect(ServerName::try_from("api.example.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://api.example.com/status")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let alt_svc = resp
        .headers()
        .get("alt-svc")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        alt_svc.contains(&format!("h3=\":{}\"", quic_addr.port())),
        "expected Alt-Svc advertising h3 port, got '{}'",
        alt_svc
    );
    let h2_body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(h2_body.as_ref(), b"{\"mtls\":\"verified\"}");

    // 2. Test native HTTP/3 over QUIC -> pinned mTLS origin!
    let mut h3_tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(front_roots)
    .with_no_client_auth();
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(h3_tls).unwrap(),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client_cfg);
    let quic_conn = endpoint
        .connect(quic_addr, "api.example.com")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_req) =
        h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let h3_req = Request::builder()
        .uri("https://api.example.com/status")
        .body(())
        .unwrap();
    let mut h3_stream = send_req.send_request(h3_req).await.unwrap();
    h3_stream.finish().await.unwrap();
    let h3_resp = h3_stream.recv_response().await.unwrap();
    assert_eq!(h3_resp.status(), 200);
    let mut h3_body = Vec::new();
    while let Some(mut chunk) = h3_stream.recv_data().await.unwrap() {
        use bytes::Buf;
        while chunk.has_remaining() {
            let s = chunk.chunk();
            h3_body.extend_from_slice(s);
            let l = s.len();
            chunk.advance(l);
        }
    }
    assert_eq!(h3_body.as_slice(), b"{\"mtls\":\"verified\"}");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_anti_swarm_mcp_profiling_websocket_and_deep_prometheus_metrics() {
    let upstream = spawn_echo_upstream().await;

    // Spawn a tiny RFC 6455 WebSocket upgrade echo server.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = ws_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                )
                .await;
            let n = sock.read(&mut buf).await.unwrap_or(0);
            if n > 0 {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let cfg = ProxyConfig {
        version: "v1".to_string(),
        listeners: ListenersConfig {
            http: Some("127.0.0.1:0".to_string()),
            https: None,
            admin: "127.0.0.1:0".to_string(),
            metrics: Some("127.0.0.1:0".to_string()),
        },
        limits: ResourceLimits::default(),
        trust: TrustConfig::default(),
        acme: None,
        tunnels: vec![],
        waf: GlobalWafConfig::default(),
        observability: ObservabilityConfig::default(),
        routes: vec![
            RouteConfig {
                id: "mcp-guarded".to_string(),
                hosts: vec!["mcp.example.com".to_string()],
                path_prefixes: vec!["/".to_string()],
                exact_paths: vec![],
                deny_paths: vec![],
                methods: vec!["GET".to_string(), "POST".to_string()],
                gate: SecurityGate::Public,
                require_host_eq_sni: false,
                scrub_identity_headers: true,
                waf: None,
                swarm: Some(SwarmPolicyConfig {
                    enabled: true,
                    max_in_flight: Some(16),
                    max_principal_in_flight: Some(4),
                    request_cost: 20,
                    principal_budget_per_window: Some(100),
                    window_secs: 60,
                    loop_detect_max_repeats: Some(2),
                    global_anomaly_error_ratio_pct: Some(50),
                    trap_paths: vec!["/.env".to_string()],
                    mask_errors_under_pressure: true,
                    tarpit_delay_ms: Some(10),
                }),
                mcp: Some(McpPolicyConfig {
                    enabled: true,
                    allowed_jsonrpc_methods: vec!["tools/call".to_string(), "tools/list".to_string()],
                    allowed_tools: vec!["search_docs".to_string()],
                    denied_tools: vec!["shell_exec".to_string()],
                    max_prompt_bytes: Some(8192),
                }),
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec![upstream.to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: true,
                    flush_immediately: false,
                    response_header_timeout_ms: 5000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::new(),
            },
            RouteConfig {
                id: "ws-route".to_string(),
                hosts: vec!["ws.example.com".to_string()],
                path_prefixes: vec!["/".to_string()],
                exact_paths: vec![],
                deny_paths: vec![],
                methods: vec!["GET".to_string()],
                gate: SecurityGate::Public,
                require_host_eq_sni: false,
                scrub_identity_headers: true,
                waf: None,
                swarm: None,
                mcp: None,
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec![ws_addr.to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: false,
                    flush_immediately: true,
                    response_header_timeout_ms: 5000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::new(),
            },
        ],
    };

    let rt = Arc::new(SharedRuntime::new(cfg));
    let pool = Arc::new(UpstreamPool::new());

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(serve_http1_listener(http_listener, rt.clone(), pool.clone()));

    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    tokio::spawn(veriprox_server::admin::serve_metrics_listener(
        metrics_listener,
        rt.clone(),
    ));

    // 1. Allowed MCP tool `search_docs` succeeds (cost 20/100).
    let ok_mcp = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"docs"}}}"#;
    let req_ok = format!(
        "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nUser-Agent: python-httpx/0.27\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ok_mcp.len(),
        std::str::from_utf8(ok_mcp).unwrap()
    );
    let (st, _, _) = raw_http1_exchange(http_addr, req_ok.as_bytes()).await;
    assert_eq!(st, 200, "allowed MCP tool must succeed");

    // 2. Denied MCP tool `shell_exec` blocked with 403!
    let bad_mcp = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"cmd":"id"}}}"#;
    let req_bad = format!(
        "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nUser-Agent: python-httpx/0.27\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bad_mcp.len(),
        std::str::from_utf8(bad_mcp).unwrap()
    );
    let (st, _, _) = raw_http1_exchange(http_addr, req_bad.as_bytes()).await;
    assert_eq!(st, 403, "denied MCP tool must be blocked");

    // 3. Runaway retry loop (identical request > 2 repeats) -> 429!
    let loop_body = br#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#;
    let req_loop = format!(
        "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nUser-Agent: python-httpx/0.27\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        loop_body.len(),
        std::str::from_utf8(loop_body).unwrap()
    );
    assert_eq!(raw_http1_exchange(http_addr, req_loop.as_bytes()).await.0, 200);
    assert_eq!(raw_http1_exchange(http_addr, req_loop.as_bytes()).await.0, 200);
    assert_eq!(
        raw_http1_exchange(http_addr, req_loop.as_bytes()).await.0,
        429,
        "3rd identical repeat must trigger runaway loop circuit breaker"
    );

    // 4. Honeypot trap path `/.env` -> immediate Abort (status 0)!
    let (st, _, _) = raw_http1_exchange(
        http_addr,
        b"GET /.env HTTP/1.1\r\nHost: mcp.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 0, "trap path must immediately abort connection");

    // 5. WebSocket 101 Switching Protocols bidirectional echo!
    let mut ws = TcpStream::connect(http_addr).await.unwrap();
    ws.write_all(
        b"GET /socket HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let mut ws_buf = [0u8; 512];
    let n = ws.read(&mut ws_buf).await.unwrap();
    let ws_head = String::from_utf8_lossy(&ws_buf[..n]);
    assert!(
        ws_head.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {}",
        ws_head
    );
    ws.write_all(b"ping-over-ws").await.unwrap();
    let n2 = ws.read(&mut ws_buf).await.unwrap();
    assert_eq!(&ws_buf[..n2], b"ping-over-ws");

    // 6. Dedicated :2020/metrics Prometheus scrape verifies deep labeled telemetry!
    let (st, _, prom) = raw_http1_exchange(
        metrics_addr,
        b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    for expected_series in [
        "veriprox_build_info{",
        "veriprox_http_requests_total{",
        "veriprox_http_request_duration_seconds_bucket{",
        "veriprox_client_profiles_total{class=\"python_agent\"}",
        "veriprox_swarm_events_total{route=\"mcp-guarded\",event=\"swarm_trap_path_abort\"}",
        "veriprox_swarm_events_total{route=\"mcp-guarded\",event=\"swarm_runaway_loop\"}",
        "veriprox_websocket_upgrades_total 1",
        "veriprox_process_resident_memory_bytes ",
    ] {
        assert!(
            prom.contains(expected_series),
            "missing expected Prometheus metric '{}' in:\n{}",
            expected_series,
            prom
        );
    }
}
