#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use veriprox_core::WafEngine;

/// Histogram upper bounds in seconds (1ms .. 5s).
const LATENCY_BUCKETS_SECS: [f64; 10] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0,
];

#[derive(Default)]
struct LatencyHistogram {
    buckets: [u64; 10],
    count: u64,
    sum_secs: f64,
}

impl LatencyHistogram {
    fn observe(&mut self, secs: f64) {
        for (i, &le) in LATENCY_BUCKETS_SECS.iter().enumerate() {
            if secs <= le {
                self.buckets[i] += 1;
            }
        }
        self.count += 1;
        self.sum_secs += secs;
    }
}

/// Deep, bounded-cardinality Prometheus metrics registry for `veriprox`.
///
/// Every label (`route`, `protocol`, `method`, `status_class`, `class`, `kind`, `event`)
/// is strictly config- or enum-bounded so Prometheus TSDB cardinality never explodes.
pub struct ProxyMetrics {
    // Fast global atomics (zero lock on hot path)
    pub requests_total: AtomicU64,
    pub requests_forwarded: AtomicU64,
    pub requests_blocked_gate: AtomicU64,
    pub requests_blocked_waf: AtomicU64,
    pub requests_rejected_parse: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub config_reloads_ok: AtomicU64,
    pub config_reloads_rejected: AtomicU64,
    pub config_generation: AtomicU64,
    pub config_last_reload_ts: AtomicU64,
    pub active_connections: AtomicU64,
    pub tarpit_active: AtomicU64,
    pub websocket_upgrades: AtomicU64,

    // Bounded-cardinality labeled telemetry
    http_requests: Mutex<BTreeMap<(String, String, String, &'static str), u64>>,
    http_latency: Mutex<BTreeMap<(String, String), LatencyHistogram>>,
    upstream_errors_labeled: Mutex<BTreeMap<(String, String, String), u64>>,
    upstream_healthy: Mutex<BTreeMap<(String, String), u8>>,
    gate_decisions: Mutex<BTreeMap<(String, String), u64>>,
    access_jwt: Mutex<BTreeMap<(String, String), u64>>,
    waf_decisions: Mutex<BTreeMap<(String, String), u64>>,
    waf_signals: Mutex<BTreeMap<(String, String, String), u64>>,
    client_profiles: Mutex<BTreeMap<String, u64>>,
    swarm_events: Mutex<BTreeMap<(String, String), u64>>,
    tls_server_cert_expiry: Mutex<BTreeMap<String, i64>>,
    mtls_cert_expiry: Mutex<BTreeMap<(String, String), i64>>,
    mtls_probe_success: Mutex<BTreeMap<String, u8>>,
    tunnel_ha_conns: Mutex<BTreeMap<String, u64>>,
}

impl Default for ProxyMetrics {
    fn default() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            requests_total: AtomicU64::new(0),
            requests_forwarded: AtomicU64::new(0),
            requests_blocked_gate: AtomicU64::new(0),
            requests_blocked_waf: AtomicU64::new(0),
            requests_rejected_parse: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            config_reloads_ok: AtomicU64::new(0),
            config_reloads_rejected: AtomicU64::new(0),
            config_generation: AtomicU64::new(1),
            config_last_reload_ts: AtomicU64::new(now),
            active_connections: AtomicU64::new(0),
            tarpit_active: AtomicU64::new(0),
            websocket_upgrades: AtomicU64::new(0),
            http_requests: Mutex::new(BTreeMap::new()),
            http_latency: Mutex::new(BTreeMap::new()),
            upstream_errors_labeled: Mutex::new(BTreeMap::new()),
            upstream_healthy: Mutex::new(BTreeMap::new()),
            gate_decisions: Mutex::new(BTreeMap::new()),
            access_jwt: Mutex::new(BTreeMap::new()),
            waf_decisions: Mutex::new(BTreeMap::new()),
            waf_signals: Mutex::new(BTreeMap::new()),
            client_profiles: Mutex::new(BTreeMap::new()),
            swarm_events: Mutex::new(BTreeMap::new()),
            tls_server_cert_expiry: Mutex::new(BTreeMap::new()),
            mtls_cert_expiry: Mutex::new(BTreeMap::new()),
            mtls_probe_success: Mutex::new(BTreeMap::new()),
            tunnel_ha_conns: Mutex::new(BTreeMap::new()),
        }
    }
}

fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

impl ProxyMetrics {
    pub fn record_http_request(
        &self,
        route: &str,
        protocol: &str,
        method: &str,
        status: u16,
        duration_secs: f64,
    ) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        let sc = status_class(status);
        {
            let mut m = self.http_requests.lock().unwrap();
            if m.len() < 2048 {
                *m.entry((
                    route.to_string(),
                    protocol.to_string(),
                    method.to_string(),
                    sc,
                ))
                .or_insert(0) += 1;
            }
        }
        {
            let mut h = self.http_latency.lock().unwrap();
            if h.len() < 512 {
                h.entry((route.to_string(), protocol.to_string()))
                    .or_default()
                    .observe(duration_secs);
            }
        }
    }

    pub fn record_client_profile(&self, class: &str) {
        let mut m = self.client_profiles.lock().unwrap();
        *m.entry(class.to_string()).or_insert(0) += 1;
    }

    pub fn record_gate_decision(&self, route: &str, result: &str) {
        let mut m = self.gate_decisions.lock().unwrap();
        if m.len() < 512 {
            *m.entry((route.to_string(), result.to_string())).or_insert(0) += 1;
        }
    }

    pub fn record_access_jwt(&self, route: &str, result: &str) {
        let mut m = self.access_jwt.lock().unwrap();
        if m.len() < 256 {
            *m.entry((route.to_string(), result.to_string())).or_insert(0) += 1;
        }
    }

    pub fn record_waf_decision(&self, route: &str, action: &str, signals: &[(String, String)]) {
        {
            let mut m = self.waf_decisions.lock().unwrap();
            if m.len() < 512 {
                *m.entry((route.to_string(), action.to_string())).or_insert(0) += 1;
            }
        }
        if !signals.is_empty() {
            let mut s = self.waf_signals.lock().unwrap();
            for (cat, rule) in signals {
                if s.len() < 1024 {
                    *s.entry((route.to_string(), cat.clone(), rule.clone()))
                        .or_insert(0) += 1;
                }
            }
        }
    }

    pub fn record_swarm_event(&self, route: &str, event: &str) {
        let mut m = self.swarm_events.lock().unwrap();
        if m.len() < 512 {
            *m.entry((route.to_string(), event.to_string())).or_insert(0) += 1;
        }
    }

    pub fn record_upstream_error(&self, route: &str, endpoint: &str, kind: &str) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
        let mut m = self.upstream_errors_labeled.lock().unwrap();
        if m.len() < 512 {
            *m.entry((route.to_string(), endpoint.to_string(), kind.to_string()))
                .or_insert(0) += 1;
        }
    }

    pub fn set_upstream_health(&self, route: &str, endpoint: &str, healthy: bool) {
        let mut m = self.upstream_healthy.lock().unwrap();
        m.insert(
            (route.to_string(), endpoint.to_string()),
            if healthy { 1 } else { 0 },
        );
    }

    pub fn set_tls_server_cert_expiry(&self, domain: &str, not_after_unix: i64) {
        let mut m = self.tls_server_cert_expiry.lock().unwrap();
        m.insert(domain.to_string(), not_after_unix);
    }

    pub fn set_mtls_cert_expiry(&self, route: &str, kind: &str, not_after_unix: i64) {
        let mut m = self.mtls_cert_expiry.lock().unwrap();
        m.insert((route.to_string(), kind.to_string()), not_after_unix);
    }

    pub fn set_mtls_probe_success(&self, route: &str, ok: bool) {
        let mut m = self.mtls_probe_success.lock().unwrap();
        m.insert(route.to_string(), if ok { 1 } else { 0 });
    }

    pub fn set_tunnel_ha_connections(&self, tunnel: &str, count: u64) {
        let mut m = self.tunnel_ha_conns.lock().unwrap();
        m.insert(tunnel.to_string(), count);
    }

    pub fn record_reload_ok(&self) {
        self.config_reloads_ok.fetch_add(1, Ordering::Relaxed);
        self.config_generation.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.config_last_reload_ts.store(now, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, waf: &WafEngine) -> String {
        let mut out = String::with_capacity(8192);

        // Build & Process info
        out.push_str("# HELP veriprox_build_info Build and verification metadata.\n");
        out.push_str("# TYPE veriprox_build_info gauge\n");
        out.push_str(&format!(
            "veriprox_build_info{{version=\"{}\",zero_unsafe=\"true\",lean_verified=\"true\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        ));

        if let Some(rss) = read_self_rss_bytes() {
            out.push_str("# HELP veriprox_process_resident_memory_bytes Process resident set size in bytes.\n");
            out.push_str("# TYPE veriprox_process_resident_memory_bytes gauge\n");
            out.push_str(&format!("veriprox_process_resident_memory_bytes {}\n", rss));
        }
        if let Some(fds) = read_self_open_fds() {
            out.push_str("# HELP veriprox_process_open_fds Number of open file descriptors.\n");
            out.push_str("# TYPE veriprox_process_open_fds gauge\n");
            out.push_str(&format!("veriprox_process_open_fds {}\n", fds));
        }

        // Core global counters
        out.push_str(&format!(
            "# HELP veriprox_requests_total Total HTTP requests processed.\n\
             # TYPE veriprox_requests_total counter\n\
             veriprox_requests_total {}\n\
             # HELP veriprox_requests_forwarded_total Total requests forwarded upstream.\n\
             # TYPE veriprox_requests_forwarded_total counter\n\
             veriprox_requests_forwarded_total {}\n\
             # HELP veriprox_requests_blocked_gate_total Requests denied by zero-trust gates.\n\
             # TYPE veriprox_requests_blocked_gate_total counter\n\
             veriprox_requests_blocked_gate_total {}\n\
             # HELP veriprox_requests_blocked_waf_total Requests blocked/throttled/aborted by Day-0 WAF.\n\
             # TYPE veriprox_requests_blocked_waf_total counter\n\
             veriprox_requests_blocked_waf_total {}\n\
             # HELP veriprox_requests_rejected_parse_total Requests rejected by strict framing/canonicalization.\n\
             # TYPE veriprox_requests_rejected_parse_total counter\n\
             veriprox_requests_rejected_parse_total {}\n\
             # HELP veriprox_upstream_errors_total Total upstream errors.\n\
             # TYPE veriprox_upstream_errors_total counter\n\
             veriprox_upstream_errors_total {}\n\
             # HELP veriprox_websocket_upgrades_total Total WebSocket 101 upgrades.\n\
             # TYPE veriprox_websocket_upgrades_total counter\n\
             veriprox_websocket_upgrades_total {}\n\
             # HELP veriprox_config_reloads_ok_total Successful atomic config reloads.\n\
             # TYPE veriprox_config_reloads_ok_total counter\n\
             veriprox_config_reloads_ok_total {}\n\
             # HELP veriprox_config_reloads_rejected_total Rejected config reloads (auto rolled back).\n\
             # TYPE veriprox_config_reloads_rejected_total counter\n\
             veriprox_config_reloads_rejected_total {}\n\
             # HELP veriprox_config_generation Monotonic active config generation.\n\
             # TYPE veriprox_config_generation gauge\n\
             veriprox_config_generation {}\n\
             # HELP veriprox_config_last_reload_timestamp_seconds Unix timestamp of last successful reload.\n\
             # TYPE veriprox_config_last_reload_timestamp_seconds gauge\n\
             veriprox_config_last_reload_timestamp_seconds {}\n\
             # HELP veriprox_active_connections Current active client connections.\n\
             # TYPE veriprox_active_connections gauge\n\
             veriprox_active_connections {}\n\
             # HELP veriprox_tarpit_active Current connections held in bounded adaptive tarpit.\n\
             # TYPE veriprox_tarpit_active gauge\n\
             veriprox_tarpit_active {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.requests_forwarded.load(Ordering::Relaxed),
            self.requests_blocked_gate.load(Ordering::Relaxed),
            self.requests_blocked_waf.load(Ordering::Relaxed),
            self.requests_rejected_parse.load(Ordering::Relaxed),
            self.upstream_errors.load(Ordering::Relaxed),
            self.websocket_upgrades.load(Ordering::Relaxed),
            self.config_reloads_ok.load(Ordering::Relaxed),
            self.config_reloads_rejected.load(Ordering::Relaxed),
            self.config_generation.load(Ordering::Relaxed),
            self.config_last_reload_ts.load(Ordering::Relaxed),
            self.active_connections.load(Ordering::Relaxed),
            self.tarpit_active.load(Ordering::Relaxed),
        ));

        // Labeled HTTP RED counters
        {
            let m = self.http_requests.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_http_requests_total Labeled HTTP requests by route, protocol, method, and status_class.\n");
                out.push_str("# TYPE veriprox_http_requests_total counter\n");
                for ((route, proto, method, sc), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_http_requests_total{{route=\"{}\",protocol=\"{}\",method=\"{}\",status_class=\"{}\"}} {}\n",
                        esc(route), esc(proto), esc(method), sc, val
                    ));
                }
            }
        }

        // Labeled HTTP latency histograms
        {
            let h = self.http_latency.lock().unwrap();
            if !h.is_empty() {
                out.push_str("# HELP veriprox_http_request_duration_seconds End-to-end request latency histogram.\n");
                out.push_str("# TYPE veriprox_http_request_duration_seconds histogram\n");
                for ((route, proto), hist) in h.iter() {
                    for (i, &le) in LATENCY_BUCKETS_SECS.iter().enumerate() {
                        out.push_str(&format!(
                            "veriprox_http_request_duration_seconds_bucket{{route=\"{}\",protocol=\"{}\",le=\"{}\"}} {}\n",
                            esc(route), esc(proto), le, hist.buckets[i]
                        ));
                    }
                    out.push_str(&format!(
                        "veriprox_http_request_duration_seconds_bucket{{route=\"{}\",protocol=\"{}\",le=\"+Inf\"}} {}\n",
                        esc(route), esc(proto), hist.count
                    ));
                    out.push_str(&format!(
                        "veriprox_http_request_duration_seconds_sum{{route=\"{}\",protocol=\"{}\"}} {:.6}\n",
                        esc(route), esc(proto), hist.sum_secs
                    ));
                    out.push_str(&format!(
                        "veriprox_http_request_duration_seconds_count{{route=\"{}\",protocol=\"{}\"}} {}\n",
                        esc(route), esc(proto), hist.count
                    ));
                }
            }
        }

        // Client TLS/HTTP profiling breakdown
        {
            let m = self.client_profiles.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_client_profiles_total Observed client classifications from JA4/JA4H profiling.\n");
                out.push_str("# TYPE veriprox_client_profiles_total counter\n");
                for (cls, val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_client_profiles_total{{class=\"{}\"}} {}\n",
                        esc(cls), val
                    ));
                }
            }
        }

        // Gate, Access JWT, WAF, Swarm labeled metrics
        {
            let m = self.gate_decisions.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_gate_decisions_total Zero-trust security gate outcomes.\n");
                out.push_str("# TYPE veriprox_gate_decisions_total counter\n");
                for ((route, res), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_gate_decisions_total{{route=\"{}\",result=\"{}\"}} {}\n",
                        esc(route), esc(res), val
                    ));
                }
            }
        }
        {
            let m = self.access_jwt.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_access_jwt_verifications_total Fail-closed Cloudflare Access JWT checks.\n");
                out.push_str("# TYPE veriprox_access_jwt_verifications_total counter\n");
                for ((route, res), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_access_jwt_verifications_total{{route=\"{}\",result=\"{}\"}} {}\n",
                        esc(route), esc(res), val
                    ));
                }
            }
        }
        {
            let m = self.waf_decisions.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_waf_decisions_total Day-0 O(n) WAF decisions by route and action.\n");
                out.push_str("# TYPE veriprox_waf_decisions_total counter\n");
                for ((route, act), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_waf_decisions_total{{route=\"{}\",action=\"{}\"}} {}\n",
                        esc(route), esc(act), val
                    ));
                }
            }
        }
        {
            let m = self.waf_signals.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_waf_signals_total Fired WAF/MCP/profile signals by category and rule.\n");
                out.push_str("# TYPE veriprox_waf_signals_total counter\n");
                for ((route, cat, rule), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_waf_signals_total{{route=\"{}\",category=\"{}\",rule=\"{}\"}} {}\n",
                        esc(route), esc(cat), esc(rule), val
                    ));
                }
            }
        }
        {
            let m = self.swarm_events.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_swarm_events_total Anti-agent-swarm defense actions.\n");
                out.push_str("# TYPE veriprox_swarm_events_total counter\n");
                for ((route, ev), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_swarm_events_total{{route=\"{}\",event=\"{}\"}} {}\n",
                        esc(route), esc(ev), val
                    ));
                }
            }
        }

        // Live swarm route pressure & in-flight concurrency gauges
        let pressure = waf.swarm.route_pressure_snapshot();
        if !pressure.is_empty() {
            out.push_str("# HELP veriprox_swarm_pressure_percent Current rolling 4xx anomaly percentage per route.\n");
            out.push_str("# TYPE veriprox_swarm_pressure_percent gauge\n");
            for (route, pct, _) in &pressure {
                out.push_str(&format!(
                    "veriprox_swarm_pressure_percent{{route=\"{}\"}} {}\n",
                    esc(route), pct
                ));
            }
            out.push_str("# HELP veriprox_swarm_in_flight_requests Current tracked in-flight requests per swarm-guarded route.\n");
            out.push_str("# TYPE veriprox_swarm_in_flight_requests gauge\n");
            for (route, _, inflight) in &pressure {
                out.push_str(&format!(
                    "veriprox_swarm_in_flight_requests{{route=\"{}\"}} {}\n",
                    esc(route), inflight
                ));
            }
        }

        // Upstream health & errors
        {
            let m = self.upstream_healthy.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_upstream_healthy Active/passive health state (1=healthy, 0=unhealthy).\n");
                out.push_str("# TYPE veriprox_upstream_healthy gauge\n");
                for ((route, ep), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_upstream_healthy{{route=\"{}\",endpoint=\"{}\"}} {}\n",
                        esc(route), esc(ep), val
                    ));
                }
            }
        }
        {
            let m = self.upstream_errors_labeled.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_upstream_errors_labeled_total Upstream errors by route, endpoint, and kind.\n");
                out.push_str("# TYPE veriprox_upstream_errors_labeled_total counter\n");
                for ((route, ep, kind), val) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_upstream_errors_labeled_total{{route=\"{}\",endpoint=\"{}\",kind=\"{}\"}} {}\n",
                        esc(route), esc(ep), esc(kind), val
                    ));
                }
            }
        }

        // TLS & Pinned mTLS Certificate Expiries & Probes
        {
            let m = self.tls_server_cert_expiry.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_tls_server_cert_not_after_seconds Server TLS certificate X.509 notAfter Unix epoch.\n");
                out.push_str("# TYPE veriprox_tls_server_cert_not_after_seconds gauge\n");
                for (dom, ts) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_tls_server_cert_not_after_seconds{{domain=\"{}\"}} {}\n",
                        esc(dom), ts
                    ));
                }
            }
        }
        {
            let m = self.mtls_cert_expiry.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_upstream_mtls_cert_not_after_seconds Pinned mTLS X.509 notAfter Unix epoch.\n");
                out.push_str("# TYPE veriprox_upstream_mtls_cert_not_after_seconds gauge\n");
                for ((route, kind), ts) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_upstream_mtls_cert_not_after_seconds{{route=\"{}\",kind=\"{}\"}} {}\n",
                        esc(route), esc(kind), ts
                    ));
                }
            }
        }
        {
            let m = self.mtls_probe_success.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_upstream_mtls_probe_success Whether the pinned mTLS origin handshake succeeded (1=ok, 0=fail).\n");
                out.push_str("# TYPE veriprox_upstream_mtls_probe_success gauge\n");
                for (route, ok) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_upstream_mtls_probe_success{{route=\"{}\"}} {}\n",
                        esc(route), ok
                    ));
                }
            }
        }

        // Native Cloudflare Tunnel HA metrics
        {
            let m = self.tunnel_ha_conns.lock().unwrap();
            if !m.is_empty() {
                out.push_str("# HELP veriprox_tunnel_ha_connections Active outbound HA connections per native Cloudflare Tunnel.\n");
                out.push_str("# TYPE veriprox_tunnel_ha_connections gauge\n");
                for (tun, cnt) in m.iter() {
                    out.push_str(&format!(
                        "veriprox_tunnel_ha_connections{{tunnel=\"{}\"}} {}\n",
                        esc(tun), cnt
                    ));
                }
            }
        }

        out
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn read_self_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib * 1024);
        }
    }
    None
}

fn read_self_open_fds() -> Option<u64> {
    let entries = std::fs::read_dir("/proc/self/fd").ok()?;
    Some(entries.count() as u64)
}
