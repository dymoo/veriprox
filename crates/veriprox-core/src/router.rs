#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::config::{ProxyConfig, RouteConfig};
use crate::security::normalize_host;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplain {
    pub matched: bool,
    pub route_id: Option<String>,
    pub normalized_host: String,
    pub canonical_path: String,
    pub method: String,
    pub reason: String,
    pub evaluated_routes: Vec<RouteEvalStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEvalStep {
    pub route_id: String,
    pub host_matched: bool,
    pub path_denied: bool,
    pub path_allowed: bool,
    pub method_allowed: bool,
    pub result: String,
}

fn host_matches(pattern: &str, normalized_host: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    if pat == "*" || pat == normalized_host {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if let Some(prefix) = normalized_host.strip_suffix(suffix) {
            // Ensure single-label or multi-label subdomain boundary with a dot.
            return prefix.ends_with('.') && prefix.len() > 1;
        }
    }
    false
}

fn prefix_matches(prefix: &str, canonical_path: &str) -> bool {
    if prefix == "/" {
        return canonical_path.starts_with('/');
    }
    let clean = prefix.trim_end_matches('/');
    if canonical_path == clean {
        return true;
    }
    canonical_path
        .strip_prefix(clean)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMatchOutcome<'a> {
    Matched(&'a RouteConfig),
    MethodNotAllowed(&'a RouteConfig),
    DeniedByPath(&'a RouteConfig),
    NotFound,
}

/// Deterministic ordered route matching with strict deny-precedence and path/method allowlists.
pub fn match_route<'a>(
    cfg: &'a ProxyConfig,
    raw_host: &str,
    canonical_path: &str,
    method: &str,
) -> RouteMatchOutcome<'a> {
    let host = normalize_host(raw_host);
    let upper_method = method.to_ascii_uppercase();
    let mut method_mismatch: Option<&'a RouteConfig> = None;
    let mut path_denied: Option<&'a RouteConfig> = None;

    for route in &cfg.routes {
        if !route.hosts.iter().any(|h| host_matches(h, &host)) {
            continue;
        }
        // Explicit deny_paths ALWAYS win over allowlists.
        if route
            .deny_paths
            .iter()
            .any(|d| prefix_matches(d, canonical_path))
        {
            path_denied = Some(route);
            continue;
        }

        let path_ok = if route.exact_paths.is_empty() && route.path_prefixes.is_empty() {
            true
        } else {
            route.exact_paths.iter().any(|e| e == canonical_path)
                || route
                    .path_prefixes
                    .iter()
                    .any(|p| prefix_matches(p, canonical_path))
        };
        if !path_ok {
            continue;
        }

        let method_ok = route.methods.is_empty()
            || route
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&upper_method));
        if !method_ok {
            method_mismatch = Some(route);
            continue;
        }

        return RouteMatchOutcome::Matched(route);
    }

    if let Some(r) = path_denied {
        return RouteMatchOutcome::DeniedByPath(r);
    }
    if let Some(r) = method_mismatch {
        return RouteMatchOutcome::MethodNotAllowed(r);
    }
    RouteMatchOutcome::NotFound
}

/// Agent-ready deterministic route explanation / dry-run debugger (`GET /explain` & `--explain`).
pub fn explain_route(
    cfg: &ProxyConfig,
    raw_host: &str,
    canonical_path: &str,
    method: &str,
) -> RouteExplain {
    let host = normalize_host(raw_host);
    let upper_method = method.to_ascii_uppercase();
    let mut evaluated = Vec::with_capacity(cfg.routes.len());

    for route in &cfg.routes {
        let host_ok = route.hosts.iter().any(|h| host_matches(h, &host));
        let denied = route
            .deny_paths
            .iter()
            .any(|d| prefix_matches(d, canonical_path));
        let path_ok = if route.exact_paths.is_empty() && route.path_prefixes.is_empty() {
            true
        } else {
            route.exact_paths.iter().any(|e| e == canonical_path)
                || route
                    .path_prefixes
                    .iter()
                    .any(|p| prefix_matches(p, canonical_path))
        };
        let method_ok = route.methods.is_empty()
            || route
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&upper_method));

        let result = if !host_ok {
            "host_mismatch"
        } else if denied {
            "denied_by_deny_paths"
        } else if !path_ok {
            "path_not_in_allowlist"
        } else if !method_ok {
            "method_not_allowed"
        } else {
            "matched"
        };

        evaluated.push(RouteEvalStep {
            route_id: route.id.clone(),
            host_matched: host_ok,
            path_denied: denied,
            path_allowed: path_ok,
            method_allowed: method_ok,
            result: result.to_string(),
        });

        if result == "matched" {
            return RouteExplain {
                matched: true,
                route_id: Some(route.id.clone()),
                normalized_host: host,
                canonical_path: canonical_path.to_string(),
                method: upper_method,
                reason: format!("Matched route '{}' (gate: {:?})", route.id, route.gate),
                evaluated_routes: evaluated,
            };
        }
    }

    RouteExplain {
        matched: false,
        route_id: None,
        normalized_host: host,
        canonical_path: canonical_path.to_string(),
        method: upper_method,
        reason: "No route matched request (default deny)".to_string(),
        evaluated_routes: evaluated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::*;
    use std::collections::BTreeMap;

    #[test]
    fn deny_paths_override_allowlists() {
        let cfg = ProxyConfig {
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
            routes: vec![RouteConfig {
                id: "hooks".to_string(),
                hosts: vec!["hooks.example.com".to_string()],
                path_prefixes: vec!["/webhooks".to_string()],
                exact_paths: vec![],
                deny_paths: vec!["/webhooks/internal".to_string()],
                methods: vec!["POST".to_string()],
                gate: SecurityGate::TunnelOnly,
                require_host_eq_sni: true,
                scrub_identity_headers: true,
                waf: None,
                swarm: None,
                mcp: None,
                log_policy: None,
                upstream: Some(UpstreamConfig {
                    endpoints: vec!["127.0.0.1:8644".to_string()],
                    mtls: None,
                    override_host: None,
                    preserve_original_host_header: None,
                    keepalive: true,
                    flush_immediately: true,
                    response_header_timeout_ms: 30_000,
                    health: None,
                }),
                redirect: None,
                response_headers: BTreeMap::new(),
            }],
        };

        assert!(matches!(
            match_route(&cfg, "hooks.example.com", "/webhooks/github", "POST"),
            RouteMatchOutcome::Matched(_)
        ));
        assert!(matches!(
            match_route(&cfg, "hooks.example.com", "/webhooks/github", "GET"),
            RouteMatchOutcome::MethodNotAllowed(_)
        ));
        assert!(matches!(
            match_route(&cfg, "hooks.example.com", "/webhooks/internal/secret", "POST"),
            RouteMatchOutcome::DeniedByPath(_)
        ));
    }
}
