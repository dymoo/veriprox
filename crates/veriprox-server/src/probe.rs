#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use veriprox_core::ProxyConfig;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::admin::SharedRuntime;
use crate::tls::{build_pinned_mtls_client_config, load_pem_certs};

/// Parse X.509 `notAfter` Unix timestamp directly in pure safe Rust (`x509-parser`,
/// zero `openssl` subprocesses!).
pub fn parse_der_not_after_unix(der: &[u8]) -> Option<i64> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// Inspect server TLS cert and all pinned mTLS PEM files in `cfg` and export their
/// X.509 `notAfter` timestamps to Prometheus immediately (replaces `mtls-origin-metrics.py`).
pub fn refresh_static_cert_metrics(cfg: &ProxyConfig, rt: &SharedRuntime) {
    if let Some(https) = &cfg.listeners.https {
        if let Some(cert_path) = &https.cert_pem_path {
            if let Ok(certs) = load_pem_certs(cert_path) {
                if let Some(leaf) = certs.first() {
                    if let Some(ts) = parse_der_not_after_unix(leaf.as_ref()) {
                        rt.metrics.set_tls_server_cert_expiry("server_leaf", ts);
                    }
                }
            }
        }
    }

    for route in &cfg.routes {
        if let Some(up) = &route.upstream {
            if let Some(mtls) = &up.mtls {
                if let Ok(ca) = load_pem_certs(&mtls.server_ca_pem_path) {
                    if let Some(first) = ca.first().and_then(|c| parse_der_not_after_unix(c.as_ref()))
                    {
                        rt.metrics
                            .set_mtls_cert_expiry(&route.id, "server_ca", first);
                    }
                }
                if let Ok(cli) = load_pem_certs(&mtls.client_cert_pem_path) {
                    if let Some(first) =
                        cli.first().and_then(|c| parse_der_not_after_unix(c.as_ref()))
                    {
                        rt.metrics.set_mtls_cert_expiry(&route.id, "client", first);
                    }
                }
            }
        }
    }
}

/// Spawn the native background active health & pinned-mTLS prober.
///
/// Replaces external Python textfile collectors (`mtls-origin-metrics.py`) and internal
/// blackbox probes by probing live upstream endpoints directly from `veriprox` and
/// exporting `veriprox_upstream_healthy`, `veriprox_upstream_mtls_probe_success`, and
/// live peer leaf `veriprox_upstream_mtls_cert_not_after_seconds{kind="server"}`.
pub fn spawn_background_prober(
    rt: Arc<SharedRuntime>,
    pool: Arc<crate::upstream::UpstreamPool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tick.tick() => {
                    let cfg = rt.config.load();
                    refresh_static_cert_metrics(&cfg, &rt);
                    for route in &cfg.routes {
                        let Some(up) = &route.upstream else { continue };
                        // 1. Pinned mTLS handshake + peer server leaf X.509 expiry probe.
                        if let Some(mtls) = &up.mtls {
                            if let Some(ep) = up.endpoints.first() {
                                match probe_mtls_origin(ep, mtls).await {
                                    Ok(peer_expiry) => {
                                        rt.metrics.set_mtls_probe_success(&route.id, true);
                                        rt.metrics.set_upstream_health(&route.id, ep, true);
                                        pool.mark_endpoint_health(&route.id, ep, true);
                                        if let Some(ts) = peer_expiry {
                                            rt.metrics.set_mtls_cert_expiry(&route.id, "server", ts);
                                        }
                                    }
                                    Err(err) => {
                                        warn!(route = %route.id, endpoint = %ep, error = %err, "pinned mTLS active probe failed");
                                        rt.metrics.set_mtls_probe_success(&route.id, false);
                                        rt.metrics.set_upstream_health(&route.id, ep, false);
                                        pool.mark_endpoint_health(&route.id, ep, false);
                                    }
                                }
                            }
                        } else if let Some(health) = &up.health {
                            // 2. Active HTTP health_uri probe across all endpoints.
                            if let Some(uri) = &health.health_uri {
                                for ep in &up.endpoints {
                                    let ok = probe_http_health(ep, uri).await;
                                    debug!(route = %route.id, endpoint = %ep, healthy = ok, "active health probe");
                                    rt.metrics.set_upstream_health(&route.id, ep, ok);
                                    pool.mark_endpoint_health(&route.id, ep, ok);
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

async fn probe_mtls_origin(
    endpoint: &str,
    mtls: &veriprox_core::config::UpstreamMtlsConfig,
) -> Result<Option<i64>, String> {
    let tls_cfg = build_pinned_mtls_client_config(mtls)?;
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(endpoint))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let server_name = ServerName::try_from(mtls.server_name.clone())
        .map_err(|_| "invalid server_name".to_string())?;
    let tls = tokio::time::timeout(
        Duration::from_secs(5),
        TlsConnector::from(tls_cfg).connect(server_name, tcp),
    )
    .await
    .map_err(|_| "mTLS handshake timeout".to_string())?
    .map_err(|e| e.to_string())?;

    let expiry = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|leaf| parse_der_not_after_unix(leaf.as_ref()));
    Ok(expiry)
}

async fn probe_http_health(endpoint: &str, uri: &str) -> bool {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(endpoint)).await
    else {
        return false;
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        uri, endpoint
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await else {
        return false;
    };
    let line = std::str::from_utf8(&buf[..n]).unwrap_or("");
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (200..400).contains(&status)
}
