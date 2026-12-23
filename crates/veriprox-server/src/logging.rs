#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::mpsc;
use tracing::{info, warn};
use veriprox_core::config::ObservabilityConfig;
use veriprox_core::{ClientProfile, RedactedLogRecord, WafDecision};

/// Optional async batching Loki HTTP push sink for standalone VMs without a k3s Alloy DaemonSet.
/// Uses a bounded channel so backpressure drops logs rather than ever blocking request handling.
#[derive(Clone)]
pub struct LokiSink {
    tx: mpsc::Sender<(String, String)>,
}

impl LokiSink {
    pub fn spawn(push_url: String) -> Self {
        let (tx, mut rx) = mpsc::channel::<(String, String)>(4096);
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .expect("loki reqwest client");

        tokio::spawn(async move {
            let mut batch: Vec<(String, String)> = Vec::with_capacity(64);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tokio::select! {
                    maybe = rx.recv() => {
                        match maybe {
                            Some(item) => {
                                batch.push(item);
                                if batch.len() >= 64 {
                                    flush_loki_batch(&client, &push_url, &mut batch).await;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = interval.tick() => {
                        if !batch.is_empty() {
                            flush_loki_batch(&client, &push_url, &mut batch).await;
                        }
                    }
                }
            }
        });

        Self { tx }
    }

    pub fn try_push(&self, line: String) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().to_string())
            .unwrap_or_else(|_| "0".to_string());
        let _ = self.tx.try_send((nanos, line));
    }
}

async fn flush_loki_batch(
    client: &reqwest::Client,
    push_url: &str,
    batch: &mut Vec<(String, String)>,
) {
    let values: Vec<[String; 2]> = batch.drain(..).map(|(ts, line)| [ts, line]).collect();
    let payload = json!({
        "streams": [{
            "stream": {
                "app": "veriprox",
                "job": "veriprox-access"
            },
            "values": values
        }]
    });
    if let Err(err) = client.post(push_url).json(&payload).send().await {
        warn!(error = %err, "Loki push batch failed (dropped)");
    }
}

/// Emit a Loki/Alloy-native structured JSON access/security log record built strictly
/// from our Lean-verified `RedactedLogRecord`.
///
/// Automatically suppresses noisy `2xx` healthchecks configured in `drop_healthcheck_2xx_paths`
/// (eliminating manual Alloy `stage.match` drop rules), while ALWAYS logging `4xx`/`5xx`,
/// WAF alerts, swarm defense events, and security gate denials.
#[allow(clippy::too_many_arguments)]
pub fn emit_structured_access_log(
    obs: &ObservabilityConfig,
    loki: Option<&LokiSink>,
    log: &RedactedLogRecord,
    protocol: &str,
    latency_ms: f64,
    client_profile: Option<&ClientProfile>,
    waf_decision: Option<&WafDecision>,
    swarm_defense_active: bool,
) {
    if !obs.emit_access_logs {
        return;
    }

    let is_security_event = log.status >= 400
        || waf_decision.map(|w| w.total_score > 0).unwrap_or(false)
        || swarm_defense_active;

    if !is_security_event
        && (200..300).contains(&log.status)
        && obs
            .drop_healthcheck_2xx_paths
            .iter()
            .any(|p| p == &log.path)
    {
        return;
    }

    let client_class = client_profile
        .map(|c| c.class.as_label())
        .unwrap_or("unknown");
    let ja4 = client_profile.and_then(|c| c.ja4.as_deref()).unwrap_or("");
    let ja4h = client_profile.map(|c| c.ja4h.as_str()).unwrap_or("");
    let waf_score = waf_decision.map(|w| w.total_score).unwrap_or(0);
    let waf_action = waf_decision
        .map(|w| format!("{:?}", w.action))
        .unwrap_or_else(|| "None".to_string());

    info!(
        event = if is_security_event { "security_access" } else { "access" },
        route_id = ?log.route_id,
        protocol = protocol,
        method = %log.method,
        host = %log.host,
        path = %log.path,
        peer_ip = %log.peer_ip,
        status = log.status,
        latency_ms = latency_ms,
        outcome = %log.outcome,
        client_class = client_class,
        ja4 = ja4,
        ja4h = ja4h,
        waf_action = %waf_action,
        waf_score = waf_score,
        swarm_defense = swarm_defense_active,
        "veriprox_access"
    );

    if let Some(sink) = loki {
        if let Ok(line) = serde_json::to_string(&json!({
            "event": if is_security_event { "security_access" } else { "access" },
            "route_id": log.route_id,
            "protocol": protocol,
            "method": log.method,
            "host": log.host,
            "path": log.path,
            "peer_ip": log.peer_ip,
            "status": log.status,
            "latency_ms": (latency_ms * 100.0).round() / 100.0,
            "outcome": log.outcome,
            "client_class": client_class,
            "ja4": ja4,
            "ja4h": ja4h,
            "waf_action": waf_action,
            "waf_score": waf_score,
            "swarm_defense": swarm_defense_active,
            "safe_headers": log.safe_headers,
            "redacted_query": log.redacted_query,
        })) {
            sink.try_push(line);
        }
    }
}
