#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::{RouteConfig, SecurityGate, TrustConfig};
use crate::http1::Header;

/// Verified identity extracted from a cryptographically validated Cloudflare Access JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAccessIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub audience: Vec<String>,
    pub issuer: String,
    pub team_name: String,
}

/// Transport-level metadata supplied strictly by the network layer (never from HTTP headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportMeta {
    /// Actual OS socket peer IP (never `X-Forwarded-For` or untrusted `PROXY`).
    pub peer_ip: IpAddr,
    /// TLS SNI hostname from the TLS handshake, if HTTPS/HTTP3.
    pub tls_sni: Option<String>,
    /// True only when arriving over a verified native Cloudflare Tunnel session.
    pub via_tunnel: bool,
    /// Cryptographically verified Cloudflare Access JWT claims, if validated fail-closed.
    pub verified_access: Option<VerifiedAccessIdentity>,
    /// Optional TLS/HTTP/QUIC client fingerprint (JA4 / JA4H) for cross-IP swarm clustering.
    pub client_fingerprint: Option<String>,
}

impl TransportMeta {
    pub fn principal_key(&self) -> String {
        if let Some(acc) = &self.verified_access {
            return format!("access:{}", acc.subject);
        }
        if let Some(fp) = &self.client_fingerprint {
            return format!("fp:{}", fp);
        }
        format!("ip:{}", self.peer_ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    DenyForbidden { reason: &'static str },
    AbortConnection { reason: &'static str },
}

/// Strip optional `:port` from an HTTP `Host` header value and lowercase it.
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((v6, _)) = rest.split_once(']') {
            return format!("[{}]", v6.to_ascii_lowercase());
        }
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            h.to_ascii_lowercase()
        }
        _ => trimmed.to_ascii_lowercase(),
    }
}

/// Enforce `Host == SNI` when TLS SNI is present and required by the route.
pub fn check_host_eq_sni(host: &str, sni: Option<&str>, required: bool) -> bool {
    if !required {
        return true;
    }
    match sni {
        Some(s) => normalize_host(host) == normalize_host(s),
        None => true,
    }
}

/// Evaluate the non-bypassable zero-trust gate for a matched route.
///
/// Mirrors `Veriprox.Security.evalGate` in `proofs/Veriprox/Security.lean`.
/// Uses ONLY `TransportMeta` (actual peer socket IP, native tunnel session flag,
/// and cryptographically verified Access JWT) — NEVER caller HTTP headers.
pub fn evaluate_security_gate(
    route: &RouteConfig,
    trust: &TrustConfig,
    meta: &TransportMeta,
    request_host: &str,
) -> GateDecision {
    if !check_host_eq_sni(request_host, meta.tls_sni.as_deref(), route.require_host_eq_sni) {
        return GateDecision::AbortConnection {
            reason: "host_sni_mismatch",
        };
    }

    match &route.gate {
        SecurityGate::Public => GateDecision::Allow,
        SecurityGate::OwnerOnly => {
            if trust.owner_cidrs.iter().any(|cidr| cidr.contains(&meta.peer_ip)) {
                GateDecision::Allow
            } else {
                GateDecision::DenyForbidden {
                    reason: "owner_peer_gate_denied",
                }
            }
        }
        SecurityGate::InternalOnly => {
            if trust
                .internal_cidrs
                .iter()
                .any(|cidr| cidr.contains(&meta.peer_ip))
            {
                GateDecision::Allow
            } else {
                GateDecision::DenyForbidden {
                    reason: "internal_peer_gate_denied",
                }
            }
        }
        SecurityGate::TunnelOnly => {
            if meta.via_tunnel
                || trust
                    .tunnel_cidrs
                    .iter()
                    .any(|cidr| cidr.contains(&meta.peer_ip))
            {
                GateDecision::Allow
            } else {
                GateDecision::AbortConnection {
                    reason: "tunnel_only_gate_denied",
                }
            }
        }
        SecurityGate::AccessGated {
            team_name,
            aud_tags,
            require_tunnel,
        } => {
            if *require_tunnel
                && !(meta.via_tunnel
                    || trust
                        .tunnel_cidrs
                        .iter()
                        .any(|cidr| cidr.contains(&meta.peer_ip)))
            {
                return GateDecision::AbortConnection {
                    reason: "access_route_requires_tunnel",
                };
            }
            match &meta.verified_access {
                Some(claims)
                    if claims.team_name.eq_ignore_ascii_case(team_name)
                        && claims
                            .audience
                            .iter()
                            .any(|a| aud_tags.iter().any(|allowed| allowed == a)) =>
                {
                    GateDecision::Allow
                }
                _ => GateDecision::DenyForbidden {
                    reason: "access_jwt_required_or_invalid",
                },
            }
        }
    }
}

/// Returns true if a header name belongs to the forbidden caller-supplied identity/forwarding set.
///
/// Mirrors `Veriprox.Security.isIdentityHeader` in `proofs/Veriprox/Security.lean`.
pub fn is_identity_or_forwarding_header(lower_name: &str) -> bool {
    lower_name.starts_with("x-authentik-")
        || lower_name.starts_with("remote-")
        || lower_name.starts_with("x-remote-")
        || lower_name.starts_with("x-webauth-")
        || lower_name == "x-pgadmin-user"
        || lower_name.starts_with("x-forwarded-")
        || lower_name == "forwarded"
        || lower_name == "x-real-ip"
}

/// Mandatory identity-header scrubbing applied prior to `ForwardUpstream`.
///
/// Post-condition: `result.iter().all(|h| !is_identity_or_forwarding_header(&h.lower_name))`.
pub fn scrub_identity_headers(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .filter(|h| !is_identity_or_forwarding_header(&h.lower_name))
        .cloned()
        .collect()
}

/// Built-in sensitive headers that must never appear in structured access/error/WAF logs.
pub const SENSITIVE_LOG_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-management-key",
    "x-clickhouse-key",
    "x-api-key",
    "cf-access-jwt-assertion",
    "cf-access-token",
    "x-auth-token",
];

/// Built-in sensitive query parameters whose values must never appear in structured logs.
pub const SENSITIVE_LOG_QUERY_PARAMS: &[&str] = &[
    "code",
    "state",
    "password",
    "passwd",
    "token",
    "access_token",
    "refresh_token",
    "redirect_url",
    "secret",
    "api_key",
    "key",
    "query",
];

pub fn is_sensitive_log_header(lower_name: &str, trust: &TrustConfig) -> bool {
    SENSITIVE_LOG_HEADERS.contains(&lower_name)
        || trust
            .extra_redacted_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(lower_name))
}

pub fn is_sensitive_log_query_param(name: &str, trust: &TrustConfig) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_LOG_QUERY_PARAMS.contains(&lower.as_str())
        || trust
            .extra_redacted_query_params
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&lower))
}

/// Redacted structured log record emitted by the Sans-IO core.
/// Sensitive headers and sensitive query parameters are provably absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedLogRecord {
    pub route_id: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub redacted_query: BTreeMap<String, String>,
    pub safe_headers: BTreeMap<String, String>,
    pub peer_ip: String,
    pub status: u16,
    pub outcome: String,
}

/// Construct a provably redacted log record (sensitive headers omitted, sensitive query params removed).
///
/// Mirrors `Veriprox.Security.redactLog` in `proofs/Veriprox/Security.lean`.
pub fn build_redacted_log(
    route_id: Option<String>,
    method: &str,
    host: &str,
    canonical_path: &str,
    query_params: &[(String, String)],
    headers: &[Header],
    peer_ip: IpAddr,
    status: u16,
    outcome: &str,
    trust: &TrustConfig,
) -> RedactedLogRecord {
    let mut safe_headers = BTreeMap::new();
    for h in headers {
        if !is_sensitive_log_header(&h.lower_name, trust) {
            safe_headers.insert(h.lower_name.clone(), h.value.clone());
        }
    }

    let mut redacted_query = BTreeMap::new();
    for (k, v) in query_params {
        if !is_sensitive_log_query_param(k, trust) {
            redacted_query.insert(k.clone(), v.clone());
        }
    }

    RedactedLogRecord {
        route_id,
        method: method.to_string(),
        host: normalize_host(host),
        path: canonical_path.to_string(),
        redacted_query,
        safe_headers,
        peer_ip: peer_ip.to_string(),
        status,
        outcome: outcome.to_string(),
    }
}

/// Redact any sensitive query/header values from WAF telemetry snippets (bounded to 128 chars).
pub fn redact_waf_evidence(field_name: &str, raw_value: &str, trust: &TrustConfig) -> String {
    let lower = field_name.to_ascii_lowercase();
    if is_sensitive_log_header(&lower, trust) || is_sensitive_log_query_param(&lower, trust) {
        return "[REDACTED]".to_string();
    }
    // Also scrub inline `Bearer ...`, `password=...`, `token=...`, `code=...` patterns linearly.
    let mut sanitized = raw_value.chars().take(128).collect::<String>();
    for marker in ["bearer ", "password=", "token=", "code=", "secret=", "state="] {
        let lower_s = sanitized.to_ascii_lowercase();
        if let Some(pos) = lower_s.find(marker) {
            sanitized.truncate(pos + marker.len());
            sanitized.push_str("[REDACTED]");
        }
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RouteConfig, UpstreamConfig};

    fn test_route(gate: SecurityGate) -> RouteConfig {
        RouteConfig {
            id: "test".to_string(),
            hosts: vec!["internal.example.com".to_string()],
            path_prefixes: vec!["/".to_string()],
            exact_paths: vec![],
            deny_paths: vec![],
            methods: vec![],
            gate,
            require_host_eq_sni: true,
            scrub_identity_headers: true,
            waf: None,
            swarm: None,
            mcp: None,
            log_policy: None,
            upstream: Some(UpstreamConfig {
                endpoints: vec!["127.0.0.1:9000".to_string()],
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
        }
    }

    #[test]
    fn owner_gate_ignores_spoofed_headers_and_checks_peer_ip() {
        let trust = TrustConfig::default();
        let route = test_route(SecurityGate::OwnerOnly);
        let untrusted = TransportMeta {
            peer_ip: "203.0.113.5".parse().unwrap(),
            tls_sni: Some("internal.example.com".to_string()),
            via_tunnel: false,
            verified_access: None,
            client_fingerprint: None,
        };
        assert!(matches!(
            evaluate_security_gate(&route, &trust, &untrusted, "internal.example.com"),
            GateDecision::DenyForbidden { .. }
        ));
    }

    #[test]
    fn host_sni_mismatch_aborts() {
        let trust = TrustConfig::default();
        let route = test_route(SecurityGate::Public);
        let meta = TransportMeta {
            peer_ip: "127.0.0.1".parse().unwrap(),
            tls_sni: Some("other.example.com".to_string()),
            via_tunnel: false,
            verified_access: None,
            client_fingerprint: None,
        };
        assert!(matches!(
            evaluate_security_gate(&route, &trust, &meta, "internal.example.com"),
            GateDecision::AbortConnection { .. }
        ));
    }

    #[test]
    fn identity_headers_are_always_scrubbed() {
        let input = vec![
            Header::new("Host", "app.example.com"),
            Header::new("X-Authentik-Username", "admin"),
            Header::new("Remote-User", "root"),
            Header::new("X-Remote-Groups", "wheel"),
            Header::new("X-WEBAUTH-USER", "owner"),
            Header::new("X-Pgadmin-User", "owner@example.com"),
            Header::new("X-Forwarded-For", "127.0.0.1"),
            Header::new("Accept", "application/json"),
        ];
        let scrubbed = scrub_identity_headers(&input);
        assert_eq!(scrubbed.len(), 2);
        assert!(scrubbed
            .iter()
            .all(|h| !is_identity_or_forwarding_header(&h.lower_name)));
    }

    #[test]
    fn log_redaction_removes_secrets() {
        let trust = TrustConfig::default();
        let headers = vec![
            Header::new("Authorization", "Bearer top-secret"),
            Header::new("Cookie", "session=xyz"),
            Header::new("X-Management-Key", "secret-key"),
            Header::new("User-Agent", "veriprox-test"),
        ];
        let query = vec![
            ("code".to_string(), "oauth-code".to_string()),
            ("state".to_string(), "csrf-state".to_string()),
            ("page".to_string(), "2".to_string()),
        ];
        let rec = build_redacted_log(
            Some("r1".to_string()),
            "GET",
            "app.example.com",
            "/callback",
            &query,
            &headers,
            "198.51.100.10".parse().unwrap(),
            200,
            "forward",
            &trust,
        );
        assert!(!rec.safe_headers.contains_key("authorization"));
        assert!(!rec.safe_headers.contains_key("cookie"));
        assert!(!rec.safe_headers.contains_key("x-management-key"));
        assert_eq!(rec.safe_headers.get("user-agent").unwrap(), "veriprox-test");
        assert!(!rec.redacted_query.contains_key("code"));
        assert!(!rec.redacted_query.contains_key("state"));
        assert_eq!(rec.redacted_query.get("page").unwrap(), "2");
    }
}
