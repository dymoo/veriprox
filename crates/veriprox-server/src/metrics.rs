#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-free atomic metrics exported in Prometheus text format at `/metrics`.
#[derive(Default)]
pub struct ProxyMetrics {
    pub requests_total: AtomicU64,
    pub requests_forwarded: AtomicU64,
    pub requests_blocked_gate: AtomicU64,
    pub requests_blocked_waf: AtomicU64,
    pub requests_rejected_parse: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub config_reloads_ok: AtomicU64,
    pub config_reloads_rejected: AtomicU64,
    pub active_connections: AtomicU64,
}

impl ProxyMetrics {
    pub fn render_prometheus(&self) -> String {
        format!(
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
             # HELP veriprox_upstream_errors_total Upstream connection or timeout errors.\n\
             # TYPE veriprox_upstream_errors_total counter\n\
             veriprox_upstream_errors_total {}\n\
             # HELP veriprox_config_reloads_ok_total Successful atomic config reloads.\n\
             # TYPE veriprox_config_reloads_ok_total counter\n\
             veriprox_config_reloads_ok_total {}\n\
             # HELP veriprox_config_reloads_rejected_total Rejected config reloads (rolled back).\n\
             # TYPE veriprox_config_reloads_rejected_total counter\n\
             veriprox_config_reloads_rejected_total {}\n\
             # HELP veriprox_active_connections Current active client connections.\n\
             # TYPE veriprox_active_connections gauge\n\
             veriprox_active_connections {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.requests_forwarded.load(Ordering::Relaxed),
            self.requests_blocked_gate.load(Ordering::Relaxed),
            self.requests_blocked_waf.load(Ordering::Relaxed),
            self.requests_rejected_parse.load(Ordering::Relaxed),
            self.upstream_errors.load(Ordering::Relaxed),
            self.config_reloads_ok.load(Ordering::Relaxed),
            self.config_reloads_rejected.load(Ordering::Relaxed),
            self.active_connections.load(Ordering::Relaxed),
        )
    }
}
