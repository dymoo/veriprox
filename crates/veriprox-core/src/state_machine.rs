#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::canonical::{canonicalize_target, CanonicalTarget};
use crate::config::{ProxyConfig, RouteConfig, UpstreamConfig, WafAction};
use crate::fingerprint::{profile_http_client, ClientProfile, TlsClientProfile};
use crate::http1::{parse_http1_head, ChunkedDecoder, Framing, Header, ParseError, ParsedHttp1Head};
use crate::router::{match_route, RouteMatchOutcome};
use crate::security::{
    build_redacted_log, evaluate_security_gate, is_identity_or_forwarding_header,
    scrub_identity_headers, GateDecision, RedactedLogRecord, TransportMeta,
};
use crate::waf::swarm::SwarmVerdict;
use crate::waf::{WafDecision, WafEngine};

/// Upstream pool isolation key: binds an in-flight upstream response strictly to
/// `(route_id, endpoint_origin, request_seq)` so pooled keep-alive upstreams can
/// never leak a response across connections or routes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamBinding {
    pub route_id: String,
    pub pool_key: String,
    pub request_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Raw client bytes received on an HTTP/1.1 connection.
    ClientBytes(Vec<u8>),
    /// Structured request already framed by HTTP/2, HTTP/3, or Cloudflare Tunnel.
    FramedRequest {
        method: String,
        raw_target: String,
        host: String,
        headers: Vec<Header>,
        body: Vec<u8>,
        keep_alive: bool,
        protocol: String,
    },
    /// Upstream response received for a specific in-flight binding.
    UpstreamResponse {
        binding: UpstreamBinding,
        status: u16,
        headers: Vec<Header>,
        body: Vec<u8>,
    },
    /// Client closed the connection.
    ClientClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    pub binding: UpstreamBinding,
    pub route_id: String,
    pub method: String,
    pub canonical_path: String,
    pub raw_query: Option<String>,
    pub upstream: UpstreamConfig,
    /// Provably scrubbed of all caller-supplied identity/forwarding headers.
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub waf_decision: WafDecision,
    pub client_profile: ClientProfile,
    pub swarm_defense_active: bool,
    pub tarpit_delay_ms: u64,
    pub response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Forward a validated, canonicalized, gate-authorized, swarm-admitted, WAF-inspected,
    /// identity-scrubbed request.
    ForwardUpstream(ForwardRequest),
    /// Send a synthetic or upstream HTTP response back to the client.
    SendResponse {
        status: u16,
        headers: Vec<Header>,
        body: Vec<u8>,
        close_after: bool,
    },
    /// Immediately abort/reset the transport connection (no response body).
    AbortConnection { reason: String },
    /// Emit a provably redacted structured JSON access/security log record.
    EmitLog(RedactedLogRecord),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnPhase {
    ReadingHead,
    ReadingFixedBody {
        head: ParsedHttp1Head,
        remaining: usize,
        body: Vec<u8>,
    },
    ReadingChunkedBody {
        head: ParsedHttp1Head,
        decoder: ChunkedDecoder,
        body: Vec<u8>,
    },
    AwaitingUpstream {
        binding: UpstreamBinding,
        keep_alive: bool,
        method: String,
        host: String,
        canonical_path: String,
        query_params: Vec<(String, String)>,
        safe_req_headers: Vec<Header>,
        response_headers: BTreeMap<String, String>,
        waf_enabled: bool,
        waf_alerted: bool,
        swarm_enabled: bool,
        swarm_defense_active: bool,
        mask_errors_under_pressure: bool,
        principal_key: String,
    },
    Closed,
}

/// Pure Sans-IO per-connection state machine (`step(&mut ConnState, Event, &ProxyConfig, &WafEngine) -> Vec<Action>`).
///
/// Mirrors `Veriprox.StateMachine` in `proofs/Veriprox/StateMachine.lean`.
#[derive(Debug, Clone)]
pub struct ConnState {
    pub conn_id: u64,
    pub meta: TransportMeta,
    pub tls_profile: Option<TlsClientProfile>,
    pub phase: ConnPhase,
    pub recv_buf: Vec<u8>,
    pub requests_handled: usize,
    next_seq: u64,
}

impl ConnState {
    pub fn new(conn_id: u64, meta: TransportMeta) -> Self {
        Self {
            conn_id,
            meta,
            tls_profile: None,
            phase: ConnPhase::ReadingHead,
            recv_buf: Vec::new(),
            requests_handled: 0,
            next_seq: 1,
        }
    }

    pub fn with_tls_profile(mut self, profile: Option<TlsClientProfile>) -> Self {
        if let Some(p) = &profile {
            if self.meta.client_fingerprint.is_none() {
                self.meta.client_fingerprint = Some(p.ja4.clone());
            }
        }
        self.tls_profile = profile;
        self
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.phase, ConnPhase::Closed)
    }

    /// Advance the pure Sans-IO state machine by one event (lock-free on WAF-off routes).
    pub fn step(&mut self, event: Event, cfg: &ProxyConfig, waf: &WafEngine) -> Vec<Action> {
        if matches!(self.phase, ConnPhase::Closed) {
            return Vec::new();
        }

        match event {
            Event::ClientClosed => {
                // Ensure any held swarm concurrency slot is released on premature client disconnect.
                if let ConnPhase::AwaitingUpstream {
                    binding,
                    swarm_enabled: true,
                    principal_key,
                    ..
                } = &self.phase
                {
                    waf.swarm
                        .release_and_record(&binding.route_id, principal_key, 499, 0);
                }
                self.phase = ConnPhase::Closed;
                self.recv_buf.clear();
                Vec::new()
            }
            Event::ClientBytes(chunk) => self.on_client_bytes(chunk, cfg, waf),
            Event::FramedRequest {
                method,
                raw_target,
                host,
                headers,
                body,
                keep_alive,
                protocol,
            } => {
                if !matches!(self.phase, ConnPhase::ReadingHead) {
                    self.phase = ConnPhase::Closed;
                    return vec![Action::AbortConnection {
                        reason: "unexpected_framed_request_in_busy_state".to_string(),
                    }];
                }
                if body.len() > cfg.limits.max_body_bytes {
                    self.phase = ConnPhase::Closed;
                    return vec![Action::SendResponse {
                        status: 413,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: br#"{"error":"payload_too_large"}"#.to_vec(),
                        close_after: true,
                    }];
                }
                self.evaluate_complete_request(
                    &method,
                    &raw_target,
                    &host,
                    &protocol,
                    &headers,
                    body,
                    keep_alive,
                    cfg,
                    waf,
                )
            }
            Event::UpstreamResponse {
                binding,
                status,
                mut headers,
                body,
            } => self.on_upstream_response(binding, status, &mut headers, body, cfg, waf),
        }
    }

    fn on_client_bytes(&mut self, chunk: Vec<u8>, cfg: &ProxyConfig, waf: &WafEngine) -> Vec<Action> {
        let max_buf = cfg
            .limits
            .max_request_line_bytes
            .saturating_add(cfg.limits.max_header_bytes)
            .saturating_add(cfg.limits.max_body_bytes)
            .saturating_add(4096);

        if self.recv_buf.len().saturating_add(chunk.len()) > max_buf {
            self.phase = ConnPhase::Closed;
            self.recv_buf.clear();
            return vec![Action::SendResponse {
                status: 413,
                headers: vec![Header::new("Content-Type", "application/json")],
                body: br#"{"error":"buffer_limit_exceeded"}"#.to_vec(),
                close_after: true,
            }];
        }

        self.recv_buf.extend_from_slice(&chunk);

        match &mut self.phase {
            ConnPhase::AwaitingUpstream {
                binding,
                swarm_enabled,
                principal_key,
                ..
            } => {
                if *swarm_enabled {
                    waf.swarm
                        .release_and_record(&binding.route_id, principal_key, 400, 0);
                }
                self.phase = ConnPhase::Closed;
                self.recv_buf.clear();
                vec![Action::AbortConnection {
                    reason: "pipelined_bytes_while_awaiting_upstream".to_string(),
                }]
            }
            ConnPhase::ReadingHead => match parse_http1_head(&self.recv_buf, &cfg.limits) {
                Err(ParseError::Incomplete) => Vec::new(),
                Err(err) => {
                    let status = match err {
                        ParseError::BodyTooLarge => 413,
                        ParseError::HeadersTooLarge | ParseError::RequestLineTooLong => 431,
                        ParseError::UnsupportedVersion => 505,
                        _ => 400,
                    };
                    self.phase = ConnPhase::Closed;
                    self.recv_buf.clear();
                    vec![Action::SendResponse {
                        status,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: format!("{{\"error\":\"{}\"}}", err).into_bytes(),
                        close_after: true,
                    }]
                }
                Ok(head) => {
                    self.recv_buf.drain(..head.head_len);
                    match head.framing {
                        Framing::NoBody => self.evaluate_complete_request(
                            &head.method,
                            &head.raw_target,
                            &head.host,
                            &head.version,
                            &head.headers,
                            Vec::new(),
                            head.keep_alive,
                            cfg,
                            waf,
                        ),
                        Framing::ContentLength(len) => {
                            if self.recv_buf.len() >= len {
                                let body: Vec<u8> = self.recv_buf.drain(..len).collect();
                                self.evaluate_complete_request(
                                    &head.method,
                                    &head.raw_target,
                                    &head.host,
                                    &head.version,
                                    &head.headers,
                                    body,
                                    head.keep_alive,
                                    cfg,
                                    waf,
                                )
                            } else {
                                let body = std::mem::take(&mut self.recv_buf);
                                let remaining = len - body.len();
                                self.phase = ConnPhase::ReadingFixedBody {
                                    head,
                                    remaining,
                                    body,
                                };
                                Vec::new()
                            }
                        }
                        Framing::Chunked => {
                            let decoder = ChunkedDecoder::new(
                                cfg.limits.max_body_bytes,
                                cfg.limits.max_chunk_size,
                            );
                            self.phase = ConnPhase::ReadingChunkedBody {
                                head,
                                decoder,
                                body: Vec::new(),
                            };
                            self.drain_chunked(cfg, waf)
                        }
                    }
                }
            },
            ConnPhase::ReadingFixedBody { .. } => {
                let mut completed = None;
                if let ConnPhase::ReadingFixedBody {
                    head,
                    remaining,
                    body,
                } = &mut self.phase
                {
                    let take = self.recv_buf.len().min(*remaining);
                    body.extend(self.recv_buf.drain(..take));
                    *remaining -= take;
                    if *remaining == 0 {
                        completed = Some((head.clone(), std::mem::take(body)));
                    }
                }
                if let Some((head, body)) = completed {
                    self.phase = ConnPhase::ReadingHead;
                    self.evaluate_complete_request(
                        &head.method,
                        &head.raw_target,
                        &head.host,
                        &head.version,
                        &head.headers,
                        body,
                        head.keep_alive,
                        cfg,
                        waf,
                    )
                } else {
                    Vec::new()
                }
            }
            ConnPhase::ReadingChunkedBody { .. } => self.drain_chunked(cfg, waf),
            ConnPhase::Closed => Vec::new(),
        }
    }

    fn drain_chunked(&mut self, cfg: &ProxyConfig, waf: &WafEngine) -> Vec<Action> {
        let mut finished_req = None;
        if let ConnPhase::ReadingChunkedBody {
            head,
            decoder,
            body,
        } = &mut self.phase
        {
            match decoder.decode(&self.recv_buf) {
                Ok((consumed, out)) => {
                    self.recv_buf.drain(..consumed);
                    body.extend_from_slice(&out);
                    if decoder.is_finished() {
                        finished_req = Some((head.clone(), std::mem::take(body)));
                    }
                }
                Err(err) => {
                    let status = if err == ParseError::BodyTooLarge { 413 } else { 400 };
                    self.phase = ConnPhase::Closed;
                    self.recv_buf.clear();
                    return vec![Action::SendResponse {
                        status,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: format!("{{\"error\":\"{}\"}}", err).into_bytes(),
                        close_after: true,
                    }];
                }
            }
        }
        if let Some((head, body)) = finished_req {
            self.phase = ConnPhase::ReadingHead;
            self.evaluate_complete_request(
                &head.method,
                &head.raw_target,
                &head.host,
                &head.version,
                &head.headers,
                body,
                head.keep_alive,
                cfg,
                waf,
            )
        } else {
            Vec::new()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_complete_request(
        &mut self,
        method: &str,
        raw_target: &str,
        host: &str,
        protocol: &str,
        headers: &[Header],
        body: Vec<u8>,
        keep_alive: bool,
        cfg: &ProxyConfig,
        waf: &WafEngine,
    ) -> Vec<Action> {
        self.requests_handled = self.requests_handled.saturating_add(1);
        let allow_keep_alive =
            keep_alive && self.requests_handled < cfg.limits.max_keepalive_requests;

        // Stage 1: Anti-evasion bounded canonicalization front gate.
        let target: CanonicalTarget = match canonicalize_target(raw_target) {
            Ok(t) => t,
            Err(err) => {
                let log = build_redacted_log(
                    None,
                    method,
                    host,
                    "<rejected-canonicalization>",
                    &[],
                    headers,
                    self.meta.peer_ip,
                    400,
                    "canonicalization_rejected",
                    &cfg.trust,
                );
                self.phase = ConnPhase::Closed;
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 400,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: format!(
                            "{{\"error\":\"canonicalization_rejected\",\"detail\":\"{}\"}}",
                            err
                        )
                        .into_bytes(),
                        close_after: true,
                    },
                ];
            }
        };

        // Stage 2: Deterministic route + path/method allowlist matching.
        let route: &RouteConfig = match match_route(cfg, host, &target.path, method) {
            RouteMatchOutcome::Matched(r) => r,
            RouteMatchOutcome::DeniedByPath(r) => {
                let log = build_redacted_log(
                    Some(r.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    403,
                    "path_denied",
                    &cfg.trust,
                );
                waf.record_response_status(cfg.waf.enabled, self.meta.peer_ip, &r.id, 403, false);
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 403,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: br#"{"error":"forbidden","reason":"path_denied"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            RouteMatchOutcome::MethodNotAllowed(r) => {
                let log = build_redacted_log(
                    Some(r.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    405,
                    "method_not_allowed",
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 405,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: br#"{"error":"method_not_allowed"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            RouteMatchOutcome::NotFound => {
                let log = build_redacted_log(
                    None,
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    404,
                    "route_not_found",
                    &cfg.trust,
                );
                waf.record_response_status(
                    cfg.waf.enabled,
                    self.meta.peer_ip,
                    "__unmatched__",
                    404,
                    false,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 404,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: br#"{"error":"not_found"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
        };

        // Stage 3: Non-bypassable Zero-Trust Security Gate (peer IP / tunnel / Access JWT + Host==SNI).
        match evaluate_security_gate(route, &cfg.trust, &self.meta, host) {
            GateDecision::Allow => {}
            GateDecision::DenyForbidden { reason } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    403,
                    reason,
                    &cfg.trust,
                );
                waf.record_response_status(
                    cfg.waf.enabled,
                    self.meta.peer_ip,
                    &route.id,
                    403,
                    false,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 403,
                        headers: vec![Header::new("Content-Type", "application/json")],
                        body: format!("{{\"error\":\"forbidden\",\"reason\":\"{}\"}}", reason)
                            .into_bytes(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            GateDecision::AbortConnection { reason } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    444,
                    reason,
                    &cfg.trust,
                );
                self.phase = ConnPhase::Closed;
                return vec![
                    Action::EmitLog(log),
                    Action::AbortConnection {
                        reason: reason.to_string(),
                    },
                ];
            }
        }

        // Stage 3b: Client TLS JA4 + HTTP JA4H Profiling.
        let client_profile = profile_http_client(method, protocol, headers, self.tls_profile.as_ref());
        let effective_fp = self
            .meta
            .client_fingerprint
            .as_deref()
            .or(Some(client_profile.ja4h.as_str()));
        let principal_key = self.meta.principal_key();

        // Stage 3c: Anti-Agent-Swarm Admission (trap paths, JA4/subnet cluster poisoning,
        //           hard concurrency caps, cost-weighted budget, runaway retry loop breaker).
        let swarm_enabled = route.swarm.as_ref().map(|s| s.enabled).unwrap_or(false);
        let mask_errors_under_pressure = route
            .swarm
            .as_ref()
            .map(|s| s.mask_errors_under_pressure)
            .unwrap_or(false);

        let (swarm_defense_active, tarpit_delay_ms) = match waf.admit_swarm(
            route,
            self.meta.peer_ip,
            effective_fp,
            &principal_key,
            method,
            &target.path,
            &body,
        ) {
            SwarmVerdict::Allow {
                swarm_defense_active,
                tarpit_delay_ms,
                ..
            } => (swarm_defense_active, tarpit_delay_ms),
            SwarmVerdict::AbortTrapPath { trap_path } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    444,
                    "swarm_trap_path_abort",
                    &cfg.trust,
                );
                self.phase = ConnPhase::Closed;
                return vec![
                    Action::EmitLog(log),
                    Action::AbortConnection {
                        reason: format!("trap_path_hit:{}", trap_path),
                    },
                ];
            }
            SwarmVerdict::AbortPoisonedCluster { reason } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    444,
                    reason,
                    &cfg.trust,
                );
                self.phase = ConnPhase::Closed;
                return vec![
                    Action::EmitLog(log),
                    Action::AbortConnection {
                        reason: reason.to_string(),
                    },
                ];
            }
            SwarmVerdict::DenyConcurrency { reason } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    429,
                    reason,
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 429,
                        headers: vec![
                            Header::new("Content-Type", "application/json"),
                            Header::new("Retry-After", "2"),
                            Header::new("X-Veriprox-Swarm", "concurrency_limit"),
                        ],
                        body: br#"{"error":"rate_limited","reason":"concurrency_limit"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            SwarmVerdict::DenyBudgetExhausted {
                retry_after_secs, ..
            } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    429,
                    "swarm_budget_exhausted",
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 429,
                        headers: vec![
                            Header::new("Content-Type", "application/json"),
                            Header::new("Retry-After", retry_after_secs.to_string()),
                            Header::new("X-Veriprox-Swarm", "budget_exhausted"),
                        ],
                        body: br#"{"error":"rate_limited","reason":"budget_exhausted"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            SwarmVerdict::DenyRunawayLoop {
                retry_after_secs, ..
            } => {
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    429,
                    "swarm_runaway_loop",
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 429,
                        headers: vec![
                            Header::new("Content-Type", "application/json"),
                            Header::new("Retry-After", retry_after_secs.to_string()),
                            Header::new("X-Veriprox-Swarm", "runaway_loop"),
                        ],
                        body: br#"{"error":"rate_limited","reason":"runaway_loop_detected"}"#
                            .to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
        };

        let route_waf_enabled = route
            .waf
            .as_ref()
            .map(|w| w.enabled)
            .unwrap_or(cfg.waf.enabled);

        // Stage 4: Non-bypassable Day-0 Intelligent O(n) WAF + MCP Tool Policy.
        let waf_decision = waf.evaluate(
            &cfg.waf,
            &cfg.trust,
            route,
            self.meta.peer_ip,
            &target,
            headers,
            &body,
            Some(&client_profile),
        );
        let waf_alerted = waf_decision.total_score > 0;

        match waf_decision.action {
            WafAction::Block => {
                if swarm_enabled {
                    waf.swarm.release_and_record(&route.id, &principal_key, 403, 0);
                }
                waf.record_response_status(
                    route_waf_enabled,
                    self.meta.peer_ip,
                    &route.id,
                    403,
                    true,
                );
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    403,
                    "waf_blocked",
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                let body_bytes = if swarm_defense_active && mask_errors_under_pressure {
                    br#"{"error":"denied"}"#.to_vec()
                } else {
                    format!(
                        "{{\"error\":\"waf_blocked\",\"score\":{},\"signals\":{}}}",
                        waf_decision.total_score,
                        waf_decision.signals.len()
                    )
                    .into_bytes()
                };
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 403,
                        headers: vec![
                            Header::new("Content-Type", "application/json"),
                            Header::new("X-Veriprox-Waf", "block"),
                        ],
                        body: body_bytes,
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            WafAction::Throttle => {
                if swarm_enabled {
                    waf.swarm.release_and_record(&route.id, &principal_key, 429, 0);
                }
                waf.record_response_status(
                    route_waf_enabled,
                    self.meta.peer_ip,
                    &route.id,
                    429,
                    true,
                );
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    429,
                    "waf_throttled",
                    &cfg.trust,
                );
                if !allow_keep_alive {
                    self.phase = ConnPhase::Closed;
                }
                return vec![
                    Action::EmitLog(log),
                    Action::SendResponse {
                        status: 429,
                        headers: vec![
                            Header::new("Content-Type", "application/json"),
                            Header::new("Retry-After", "5"),
                            Header::new("X-Veriprox-Waf", "throttle"),
                        ],
                        body: br#"{"error":"waf_throttled"}"#.to_vec(),
                        close_after: !allow_keep_alive,
                    },
                ];
            }
            WafAction::Abort => {
                if swarm_enabled {
                    waf.swarm.release_and_record(&route.id, &principal_key, 444, 0);
                }
                waf.record_response_status(
                    route_waf_enabled,
                    self.meta.peer_ip,
                    &route.id,
                    444,
                    true,
                );
                let log = build_redacted_log(
                    Some(route.id.clone()),
                    method,
                    host,
                    &target.path,
                    &target.query_params,
                    headers,
                    self.meta.peer_ip,
                    444,
                    "waf_aborted",
                    &cfg.trust,
                );
                self.phase = ConnPhase::Closed;
                return vec![
                    Action::EmitLog(log),
                    Action::AbortConnection {
                        reason: "waf_abort_threshold_exceeded".to_string(),
                    },
                ];
            }
            WafAction::Allow | WafAction::ShadowLog => {}
        }

        // Handle static redirect routes cleanly.
        if let Some(redir) = &route.redirect {
            if swarm_enabled {
                waf.swarm
                    .release_and_record(&route.id, &principal_key, redir.status, 0);
            }
            let mut location = redir.target.trim_end_matches('/').to_string();
            if redir.preserve_path_query {
                location.push_str(&target.path);
                if let Some(q) = &target.raw_query {
                    location.push('?');
                    location.push_str(q);
                }
            }
            let mut resp_headers = vec![Header::new("Location", location)];
            for (k, v) in &route.response_headers {
                resp_headers.push(Header::new(k.clone(), v.clone()));
            }
            let log = build_redacted_log(
                Some(route.id.clone()),
                method,
                host,
                &target.path,
                &target.query_params,
                headers,
                self.meta.peer_ip,
                redir.status,
                "redirect",
                &cfg.trust,
            );
            if !allow_keep_alive {
                self.phase = ConnPhase::Closed;
            }
            return vec![
                Action::EmitLog(log),
                Action::SendResponse {
                    status: redir.status,
                    headers: resp_headers,
                    body: Vec::new(),
                    close_after: !allow_keep_alive,
                },
            ];
        }

        // Stage 5: Mandatory Identity-Header Scrubbing before ForwardUpstream.
        let upstream = match &route.upstream {
            Some(u) => u.clone(),
            None => {
                if swarm_enabled {
                    waf.swarm.release_and_record(&route.id, &principal_key, 503, 0);
                }
                self.phase = ConnPhase::Closed;
                return vec![Action::SendResponse {
                    status: 503,
                    headers: vec![Header::new("Content-Type", "application/json")],
                    body: br#"{"error":"no_upstream_configured"}"#.to_vec(),
                    close_after: true,
                }];
            }
        };

        let mut forward_headers = scrub_identity_headers(headers);
        debug_assert!(forward_headers
            .iter()
            .all(|h| !is_identity_or_forwarding_header(&h.lower_name)));

        let effective_upstream_host = upstream
            .override_host
            .clone()
            .or_else(|| upstream.mtls.as_ref().map(|m| m.server_name.clone()));

        if let Some(new_host) = effective_upstream_host {
            forward_headers.retain(|h| h.lower_name != "host");
            forward_headers.push(Header::new("Host", new_host));
        }
        if let Some(orig_hdr) = &upstream.preserve_original_host_header {
            let lower_orig = orig_hdr.to_ascii_lowercase();
            if !is_identity_or_forwarding_header(&lower_orig) {
                forward_headers.retain(|h| h.lower_name != lower_orig);
                forward_headers.push(Header::new(orig_hdr.clone(), host.to_string()));
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let pool_key = format!(
            "{}::{}",
            route.id,
            upstream
                .endpoints
                .first()
                .map(String::as_str)
                .unwrap_or("none")
        );
        let binding = UpstreamBinding {
            route_id: route.id.clone(),
            pool_key,
            request_seq: seq,
        };

        self.phase = ConnPhase::AwaitingUpstream {
            binding: binding.clone(),
            keep_alive: allow_keep_alive,
            method: method.to_string(),
            host: host.to_string(),
            canonical_path: target.path.clone(),
            query_params: target.query_params.clone(),
            safe_req_headers: headers.to_vec(),
            response_headers: route.response_headers.clone(),
            waf_enabled: route_waf_enabled,
            waf_alerted,
            swarm_enabled,
            swarm_defense_active,
            mask_errors_under_pressure,
            principal_key,
        };

        vec![Action::ForwardUpstream(ForwardRequest {
            binding,
            route_id: route.id.clone(),
            method: method.to_string(),
            canonical_path: target.path,
            raw_query: target.raw_query,
            upstream,
            headers: forward_headers,
            body,
            waf_decision,
            client_profile,
            swarm_defense_active,
            tarpit_delay_ms,
            response_headers: route.response_headers.clone(),
        })]
    }

    fn on_upstream_response(
        &mut self,
        incoming_binding: UpstreamBinding,
        status: u16,
        headers: &mut Vec<Header>,
        mut body: Vec<u8>,
        cfg: &ProxyConfig,
        waf: &WafEngine,
    ) -> Vec<Action> {
        let state = std::mem::replace(&mut self.phase, ConnPhase::ReadingHead);
        let ConnPhase::AwaitingUpstream {
            binding,
            keep_alive,
            method,
            host,
            canonical_path,
            query_params,
            safe_req_headers,
            response_headers,
            waf_enabled,
            waf_alerted,
            swarm_enabled,
            swarm_defense_active,
            mask_errors_under_pressure,
            principal_key,
        } = state
        else {
            self.phase = ConnPhase::Closed;
            return vec![Action::AbortConnection {
                reason: "stray_upstream_response_tenant_isolation".to_string(),
            }];
        };

        if binding != incoming_binding {
            if swarm_enabled {
                waf.swarm
                    .release_and_record(&binding.route_id, &principal_key, 502, 0);
            }
            self.phase = ConnPhase::Closed;
            return vec![Action::AbortConnection {
                reason: "upstream_binding_mismatch_isolation_guard".to_string(),
            }];
        }

        // Extract optional dynamic cost feedback header `X-Veriprox-Cost` (e.g., GPU tokens) and strip it.
        let dynamic_cost = headers
            .iter()
            .find(|h| h.lower_name == "x-veriprox-cost")
            .and_then(|h| h.value.trim().parse::<u32>().ok())
            .unwrap_or(0);
        headers.retain(|h| h.lower_name != "x-veriprox-cost");

        if swarm_enabled {
            waf.swarm.release_and_record(
                &binding.route_id,
                &principal_key,
                status,
                dynamic_cost,
            );
        }

        waf.record_response_status(
            waf_enabled,
            self.meta.peer_ip,
            &binding.route_id,
            status,
            waf_alerted,
        );

        // OODA-loop starvation: mask verbose upstream 4xx/5xx error details under swarm pressure.
        if swarm_defense_active && mask_errors_under_pressure && status >= 400 {
            headers.retain(|h| h.lower_name != "content-type" && h.lower_name != "server");
            headers.push(Header::new("Content-Type", "application/json"));
            body = br#"{"error":"denied"}"#.to_vec();
        }

        for (k, v) in response_headers {
            let lower = k.to_ascii_lowercase();
            headers.retain(|h| h.lower_name != lower);
            headers.push(Header::new(k, v));
        }

        let log = build_redacted_log(
            Some(binding.route_id),
            &method,
            &host,
            &canonical_path,
            &query_params,
            &safe_req_headers,
            self.meta.peer_ip,
            status,
            "forwarded",
            &cfg.trust,
        );

        if !keep_alive {
            self.phase = ConnPhase::Closed;
        }

        vec![
            Action::EmitLog(log),
            Action::SendResponse {
                status,
                headers: std::mem::take(headers),
                body,
                close_after: !keep_alive,
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;

    fn test_config() -> ProxyConfig {
        ProxyConfig {
            version: "v1".to_string(),
            listeners: ListenersConfig {
                http: Some("127.0.0.1:8080".to_string()),
                https: None,
                admin: "127.0.0.1:2019".to_string(),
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
                    id: "owner-app".to_string(),
                    hosts: vec!["admin.internal.example.com".to_string()],
                    path_prefixes: vec!["/".to_string()],
                    exact_paths: vec![],
                    deny_paths: vec![],
                    methods: vec![],
                    gate: SecurityGate::OwnerOnly,
                    require_host_eq_sni: true,
                    scrub_identity_headers: true,
                    waf: None,
                    swarm: None,
                    mcp: None,
                    log_policy: None,
                    upstream: Some(UpstreamConfig {
                        endpoints: vec!["127.0.0.1:9001".to_string()],
                        mtls: None,
                        override_host: None,
                        preserve_original_host_header: None,
                        keepalive: true,
                        flush_immediately: false,
                        response_header_timeout_ms: 30_000,
                        health: None,
                    }),
                    redirect: None,
                    response_headers: BTreeMap::new(),
                },
                RouteConfig {
                    id: "public-api".to_string(),
                    hosts: vec!["api.example.com".to_string()],
                    path_prefixes: vec!["/v1".to_string()],
                    exact_paths: vec![],
                    deny_paths: vec![],
                    methods: vec!["GET".to_string(), "POST".to_string()],
                    gate: SecurityGate::Public,
                    require_host_eq_sni: true,
                    scrub_identity_headers: true,
                    waf: None,
                    swarm: None,
                    mcp: None,
                    log_policy: None,
                    upstream: Some(UpstreamConfig {
                        endpoints: vec!["127.0.0.1:9002".to_string()],
                        mtls: None,
                        override_host: None,
                        preserve_original_host_header: None,
                        keepalive: true,
                        flush_immediately: false,
                        response_header_timeout_ms: 30_000,
                        health: None,
                    }),
                    redirect: None,
                    response_headers: BTreeMap::new(),
                },
            ],
        }
    }

    #[test]
    fn full_sans_io_pipeline_scrubs_and_isolates_upstreams() {
        let cfg = test_config();
        let waf = WafEngine::new(&cfg.waf);
        let meta = TransportMeta {
            peer_ip: "127.0.0.1".parse().unwrap(),
            tls_sni: Some("admin.internal.example.com".to_string()),
            via_tunnel: false,
            verified_access: None,
            client_fingerprint: None,
        };
        let mut conn = ConnState::new(1, meta);

        let raw = b"GET /dashboard HTTP/1.1\r\nHost: admin.internal.example.com\r\nX-Authentik-Username: forged\r\nX-Forwarded-For: 10.0.0.1\r\nAuthorization: Bearer topsecret\r\n\r\n";
        let actions = conn.step(Event::ClientBytes(raw.to_vec()), &cfg, &waf);
        assert_eq!(actions.len(), 1);
        let fwd = match &actions[0] {
            Action::ForwardUpstream(f) => f.clone(),
            other => panic!("expected ForwardUpstream, got {:?}", other),
        };
        assert!(fwd
            .headers
            .iter()
            .all(|h| !is_identity_or_forwarding_header(&h.lower_name)));

        let bad_binding = UpstreamBinding {
            route_id: "public-api".to_string(),
            pool_key: "public-api::127.0.0.1:9002".to_string(),
            request_seq: 999,
        };
        let bad_actions = conn.step(
            Event::UpstreamResponse {
                binding: bad_binding,
                status: 200,
                headers: vec![],
                body: b"leaked".to_vec(),
            },
            &cfg,
            &waf,
        );
        assert!(matches!(bad_actions[0], Action::AbortConnection { .. }));
        assert!(conn.is_closed());
    }

    #[test]
    fn waf_blocks_sqli_before_forward_upstream() {
        let cfg = test_config();
        let waf = WafEngine::new(&cfg.waf);
        let meta = TransportMeta {
            peer_ip: "198.51.100.5".parse().unwrap(),
            tls_sni: Some("api.example.com".to_string()),
            via_tunnel: false,
            verified_access: None,
            client_fingerprint: None,
        };
        let mut conn = ConnState::new(2, meta);
        let raw = b"GET /v1/users?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let actions = conn.step(Event::ClientBytes(raw.to_vec()), &cfg, &waf);
        assert!(actions
            .iter()
            .all(|a| !matches!(a, Action::ForwardUpstream(_))));
        assert!(actions
            .iter()
            .any(|a| matches!(a, Action::SendResponse { status: 403, .. })));
    }
}
