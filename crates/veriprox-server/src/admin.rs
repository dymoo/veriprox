#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use veriprox_core::{canonicalize_target, explain_route, validate_config, ProxyConfig, WafEngine};
use veriprox_tunnel::AccessJwtVerifier;

use crate::logging::LokiSink;
use crate::metrics::ProxyMetrics;
use crate::probe::refresh_static_cert_metrics;

/// Shared lock-free runtime state across HTTP/1.1, HTTP/2, HTTP/3, Tunnel, K8s, Metrics, and Admin API.
pub struct SharedRuntime {
    pub config: Arc<ArcSwap<ProxyConfig>>,
    /// Lock-free prefilter + 64-way sharded behavioral/swarm WAF engine (NO outer Mutex!).
    pub waf: Arc<WafEngine>,
    pub metrics: Arc<ProxyMetrics>,
    pub access_verifier: AccessJwtVerifier,
    pub loki_sink: Option<LokiSink>,
    /// Bounded semaphore capping concurrent adaptive tarpit slots so tarpitting can never exhaust sockets.
    pub tarpit_semaphore: Arc<Semaphore>,
}

impl SharedRuntime {
    pub fn new(initial: ProxyConfig) -> Self {
        let waf = Arc::new(WafEngine::new(&initial.waf));
        let loki_sink = initial
            .observability
            .loki_push_url
            .clone()
            .map(LokiSink::spawn);
        let rt = Self {
            config: Arc::new(ArcSwap::from_pointee(initial.clone())),
            waf,
            metrics: Arc::new(ProxyMetrics::default()),
            access_verifier: AccessJwtVerifier::new(),
            loki_sink,
            tarpit_semaphore: Arc::new(Semaphore::new(128)),
        };
        refresh_static_cert_metrics(&initial, &rt);
        rt
    }

    pub fn with_access_verifier(mut self, verifier: AccessJwtVerifier) -> Self {
        self.access_verifier = verifier;
        self
    }

    /// Atomically replace the live configuration with automatic rollback on invalid config.
    pub fn atomic_reload(
        &self,
        candidate: ProxyConfig,
    ) -> Result<(), Vec<veriprox_core::ValidationError>> {
        match validate_config(&candidate) {
            Ok(()) => {
                refresh_static_cert_metrics(&candidate, self);
                self.config.store(Arc::new(candidate));
                self.metrics.record_reload_ok();
                Ok(())
            }
            Err(errs) => {
                self.metrics
                    .config_reloads_rejected
                    .fetch_add(1, Ordering::Relaxed);
                Err(errs)
            }
        }
    }
}

/// Serve the dedicated read-only Prometheus `/metrics`, `/healthz`, and `/readyz` listener
/// (e.g. `:2020`), strictly enforcing `observability.metrics_allowed_cidrs` on transport peer IP.
pub async fn serve_metrics_listener(
    listener: TcpListener,
    runtime: Arc<SharedRuntime>,
) -> Result<(), String> {
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    info!(addr = %local, "dedicated Prometheus metrics/health listener active");

    loop {
        let (stream, peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let rt = runtime.clone();
        tokio::spawn(async move {
            let peer_ip = peer.ip();
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let rt = rt.clone();
                async move {
                    let path = req.uri().path();
                    let resp = match path {
                        "/healthz" | "/readyz" => json_resp(StatusCode::OK, &json!({"status": "ok"})),
                        "/metrics" => {
                            let cfg = rt.config.load();
                            let allowed = cfg
                                .observability
                                .metrics_allowed_cidrs
                                .iter()
                                .any(|c| c.contains(&peer_ip));
                            if !allowed {
                                json_resp(
                                    StatusCode::FORBIDDEN,
                                    &json!({"error": "metrics_peer_denied"}),
                                )
                            } else {
                                let text = rt.metrics.render_prometheus(&rt.waf);
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("Content-Type", "text/plain; version=0.0.4")
                                    .body(Full::new(Bytes::from(text)))
                                    .unwrap()
                            }
                        }
                        _ => json_resp(StatusCode::NOT_FOUND, &json!({"error": "not_found"})),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
    }
}

/// Start the localhost-only atomic Admin API server (`GET /config`, `POST /load`,
/// `PATCH /config`, `GET /health`, `GET /healthz`, `GET /readyz`, `GET /explain`,
/// `GET /waf/traces`, `GET /metrics`).
pub async fn serve_admin_api(
    listener: TcpListener,
    runtime: Arc<SharedRuntime>,
) -> Result<(), String> {
    let local = listener.local_addr().map_err(|e| e.to_string())?;
    info!(addr = %local, "localhost Admin API listening");

    loop {
        let (stream, _peer) = listener.accept().await.map_err(|e| e.to_string())?;
        let rt = runtime.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let rt = rt.clone();
                async move { Ok::<_, std::convert::Infallible>(handle_admin_request(req, rt).await) }
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });
    }
}

async fn handle_admin_request(
    req: Request<Incoming>,
    rt: Arc<SharedRuntime>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    match (method, path.as_str()) {
        (Method::GET, "/health" | "/healthz" | "/readyz") => {
            let cfg = rt.config.load();
            json_resp(
                StatusCode::OK,
                &json!({
                    "status": "ok",
                    "version": cfg.version,
                    "config_generation": rt.metrics.config_generation.load(Ordering::Relaxed),
                    "routes": cfg.routes.len(),
                    "tunnels": cfg.tunnels.len(),
                    "waf_enabled": cfg.waf.enabled,
                }),
            )
        }
        (Method::GET, "/config") => {
            let cfg = rt.config.load();
            json_resp(StatusCode::OK, &**cfg)
        }
        (Method::GET, "/metrics") => {
            let text = rt.metrics.render_prometheus(&rt.waf);
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", "text/plain; version=0.0.4")
                .body(Full::new(Bytes::from(text)))
                .unwrap()
        }
        (Method::GET, "/waf/traces") => {
            let traces = rt.waf.recent_traces();
            json_resp(StatusCode::OK, &json!({ "traces": traces }))
        }
        (Method::GET, "/explain") => {
            let mut host = String::new();
            let mut req_path = "/".to_string();
            let mut req_method = "GET".to_string();
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k {
                        "host" => host = v.to_string(),
                        "path" => req_path = v.to_string(),
                        "method" => req_method = v.to_string(),
                        _ => {}
                    }
                }
            }
            match canonicalize_target(&req_path) {
                Ok(target) => {
                    let cfg = rt.config.load();
                    let explanation = explain_route(&cfg, &host, &target.path, &req_method);
                    json_resp(StatusCode::OK, &explanation)
                }
                Err(err) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": "canonicalization_rejected",
                        "detail": err.to_string(),
                    }),
                ),
            }
        }
        (Method::POST, "/load") => {
            let Ok(collected) = req.into_body().collect().await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": "failed_to_read_body"}),
                );
            };
            let bytes = collected.to_bytes();
            let candidate: ProxyConfig = match serde_json::from_slice(&bytes) {
                Ok(c) => c,
                Err(err) => {
                    rt.metrics
                        .config_reloads_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    warn!(error = %err, "POST /load rejected malformed JSON config (rolled back)");
                    return json_resp(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &json!({
                            "status": "rolled_back",
                            "error": "json_parse_error",
                            "detail": err.to_string(),
                        }),
                    );
                }
            };
            match rt.atomic_reload(candidate) {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &json!({
                        "status": "reloaded",
                        "generation": rt.metrics.config_generation.load(Ordering::Relaxed),
                        "routes": rt.config.load().routes.len(),
                    }),
                ),
                Err(errs) => json_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &json!({
                        "status": "rolled_back",
                        "errors": errs,
                    }),
                ),
            }
        }
        (Method::PATCH, "/config") => {
            let Ok(collected) = req.into_body().collect().await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &json!({"error": "failed_to_read_body"}),
                );
            };
            let patch: Value = match serde_json::from_slice(&collected.to_bytes()) {
                Ok(v) => v,
                Err(err) => {
                    rt.metrics
                        .config_reloads_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return json_resp(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &json!({"status": "rolled_back", "error": err.to_string()}),
                    );
                }
            };
            let mut current_val =
                serde_json::to_value(&**rt.config.load()).unwrap_or(Value::Null);
            json_merge_patch(&mut current_val, &patch);
            let candidate: ProxyConfig = match serde_json::from_value(current_val) {
                Ok(c) => c,
                Err(err) => {
                    rt.metrics
                        .config_reloads_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return json_resp(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &json!({"status": "rolled_back", "error": err.to_string()}),
                    );
                }
            };
            match rt.atomic_reload(candidate) {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &json!({
                        "status": "patched",
                        "generation": rt.metrics.config_generation.load(Ordering::Relaxed),
                        "routes": rt.config.load().routes.len(),
                    }),
                ),
                Err(errs) => json_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &json!({
                        "status": "rolled_back",
                        "errors": errs,
                    }),
                ),
            }
        }
        _ => json_resp(StatusCode::NOT_FOUND, &json!({"error": "not_found"})),
    }
}

fn json_merge_patch(target: &mut Value, patch: &Value) {
    if let Value::Object(patch_map) = patch {
        if !target.is_object() {
            *target = Value::Object(serde_json::Map::new());
        }
        let target_map = target.as_object_mut().unwrap();
        for (k, v) in patch_map {
            if v.is_null() {
                target_map.remove(k);
            } else {
                json_merge_patch(target_map.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
    } else {
        *target = patch.clone();
    }
}

fn json_resp<T: serde::Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}
