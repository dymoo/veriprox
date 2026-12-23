#![forbid(unsafe_code)]

pub mod behavior;
pub mod cmdi_ssrf;
pub mod mcp;
pub mod prefilter;
pub mod schema;
pub mod sqli;
pub mod swarm;
pub mod xss;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::canonical::CanonicalTarget;
use crate::config::{GlobalWafConfig, RouteConfig, TrustConfig, WafAction};
use crate::fingerprint::ClientProfile;
use crate::http1::Header;
use crate::security::redact_waf_evidence;

use self::behavior::BehaviorEngine;
use self::cmdi_ssrf::{detect_cmdi, detect_ssrf, detect_traversal};
use self::mcp::evaluate_mcp_policy;
use self::prefilter::WafPrefilter;
use self::schema::enforce_positive_schema;
use self::sqli::detect_sqli;
use self::swarm::{SwarmDefenseEngine, SwarmVerdict};
use self::xss::detect_xss;

/// Individual signal emitted by a WAF analyzer, with provably redacted evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafSignal {
    pub category: String,
    pub rule: String,
    pub field: String,
    pub score: u32,
    pub redacted_evidence: String,
}

/// Structured JSON decision trace emitted by the Day-0 O(n) WAF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafDecision {
    pub evaluated: bool,
    pub action: WafAction,
    pub shadow_mode: bool,
    pub total_score: u32,
    pub route_id: String,
    pub peer_ip: String,
    pub path: String,
    pub signals: Vec<WafSignal>,
    pub steps_executed: usize,
    pub step_budget: usize,
    pub client_class: Option<String>,
}

const BEHAVIOR_SHARDS: usize = 64;

/// Lock-free prefilter + 64-way sharded behavioral/swarm WAF engine (`Send + Sync`, zero outer Mutex!).
///
/// On WAF-off routes, `evaluate()` acquires ZERO locks.
/// On WAF-on routes, the immutable Aho-Corasick prefilter & structural tokenizers run completely
/// lock-free, and behavioral/swarm state is sharded across 64 independent locks.
pub struct WafEngine {
    prefilter: WafPrefilter,
    behavior_shards: Vec<Mutex<BehaviorEngine>>,
    pub swarm: SwarmDefenseEngine,
    traces: Mutex<VecDeque<WafDecision>>,
    max_traces: usize,
}

impl WafEngine {
    pub fn new(cfg: &GlobalWafConfig) -> Self {
        let per_shard = (cfg.max_behavior_entries / BEHAVIOR_SHARDS).max(16);
        let behavior_shards = (0..BEHAVIOR_SHARDS)
            .map(|_| Mutex::new(BehaviorEngine::new(per_shard)))
            .collect();
        let max_traces = cfg.max_trace_entries.max(16);
        Self {
            prefilter: WafPrefilter::new(),
            behavior_shards,
            swarm: SwarmDefenseEngine::new(cfg.max_behavior_entries.max(2048)),
            traces: Mutex::new(VecDeque::with_capacity(max_traces.min(1024))),
            max_traces,
        }
    }

    fn behavior_shard(&self, peer_ip: IpAddr, route_id: &str) -> &Mutex<BehaviorEngine> {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in peer_ip.to_string().as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
        for b in route_id.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
        &self.behavior_shards[(h as usize) % BEHAVIOR_SHARDS]
    }

    pub fn recent_traces(&self) -> Vec<WafDecision> {
        self.traces.lock().unwrap().iter().cloned().collect()
    }

    pub fn record_response_status(
        &self,
        waf_enabled: bool,
        peer_ip: IpAddr,
        route_id: &str,
        status: u16,
        waf_alerted: bool,
    ) {
        if !waf_enabled && !waf_alerted {
            return;
        }
        self.behavior_shard(peer_ip, route_id)
            .lock()
            .unwrap()
            .record_outcome(peer_ip, route_id, status, waf_alerted);
    }

    /// Check per-route anti-agent-swarm defense policy (trap paths, JA4/subnet cluster poisoning,
    /// hard concurrency ceiling, cost-weighted budget, runaway retry loop breaker).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_swarm(
        &self,
        route: &RouteConfig,
        peer_ip: IpAddr,
        client_fp: Option<&str>,
        principal_key: &str,
        method: &str,
        canonical_path: &str,
        body: &[u8],
    ) -> SwarmVerdict {
        let Some(policy) = &route.swarm else {
            return SwarmVerdict::Allow {
                swarm_defense_active: false,
                pressure_pct: 0,
                tarpit_delay_ms: 0,
            };
        };
        self.swarm.admit_request(
            &route.id,
            policy,
            peer_ip,
            client_fp,
            principal_key,
            method,
            canonical_path,
            body,
        )
    }

    /// Evaluate the non-bypassable Day-0 WAF pipeline on a canonicalized request (`&self`, lock-sharded).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        global_cfg: &GlobalWafConfig,
        trust: &TrustConfig,
        route: &RouteConfig,
        peer_ip: IpAddr,
        target: &CanonicalTarget,
        headers: &[Header],
        body: &[u8],
        client_profile: Option<&ClientProfile>,
    ) -> WafDecision {
        let route_enabled = route
            .waf
            .as_ref()
            .map(|w| w.enabled)
            .unwrap_or(global_cfg.enabled);
        let mcp_enabled = route.mcp.as_ref().map(|m| m.enabled).unwrap_or(false);

        let max_inspect = global_cfg.max_inspect_bytes.max(1024);
        let step_budget = max_inspect.saturating_mul(8);

        if !route_enabled && !mcp_enabled {
            return WafDecision {
                evaluated: false,
                action: WafAction::Allow,
                shadow_mode: false,
                total_score: 0,
                route_id: route.id.clone(),
                peer_ip: peer_ip.to_string(),
                path: target.path.clone(),
                signals: Vec::new(),
                steps_executed: 0,
                step_budget,
                client_class: client_profile.map(|c| c.class.as_label().to_string()),
            };
        }

        let mut signals = Vec::new();
        let mut total_score = 0u32;
        let mut steps = 0usize;

        // Layer 0: Client TLS/HTTP profiling signal (e.g., SpoofedBrowserUa).
        if let Some(cp) = client_profile {
            if cp.suspicion_score > 0 {
                total_score = total_score.saturating_add(cp.suspicion_score);
                signals.push(WafSignal {
                    category: "client_profile".to_string(),
                    rule: format!("client_class_{}", cp.class.as_label()),
                    field: "client_profile".to_string(),
                    score: cp.suspicion_score,
                    redacted_evidence: format!(
                        "class={} ja4h={} mismatch={}",
                        cp.class.as_label(),
                        cp.ja4h,
                        cp.ua_tls_mismatch
                    ),
                });
            }
        }

        // Layer 0b: MCP / JSON-RPC & LLM prompt guardrails (non-bypassable when enabled).
        if let Some(mcp_cfg) = &route.mcp {
            let (mcp_viol, mcp_insp) = evaluate_mcp_policy(mcp_cfg, body, max_inspect);
            steps = steps.saturating_add(mcp_insp.steps);
            if let Some(v) = mcp_viol {
                total_score = total_score.saturating_add(v.score);
                signals.push(WafSignal {
                    category: "mcp".to_string(),
                    rule: v.rule.to_string(),
                    field: "mcp_jsonrpc".to_string(),
                    score: v.score,
                    redacted_evidence: redact_waf_evidence("mcp_jsonrpc", &v.detail, trust),
                });
            }
        }

        if route_enabled {
            // Layer 1: Positive-security API schema enforcement.
            if let Some(schema_cfg) = route.waf.as_ref().and_then(|w| w.schema.as_ref()) {
                let (violations, s_steps) =
                    enforce_positive_schema(schema_cfg, headers, &target.query_params, body);
                steps = steps.saturating_add(s_steps);
                for v in violations {
                    total_score = total_score.saturating_add(v.score);
                    signals.push(WafSignal {
                        category: "schema".to_string(),
                        rule: v.rule.to_string(),
                        field: v.field.clone(),
                        score: v.score,
                        redacted_evidence: redact_waf_evidence(&v.field, &v.detail, trust),
                    });
                }
            }

            // Layer 2: Lock-free Aho-Corasick O(n) prefilter + structural tokenizers.
            self.inspect_field(
                "path",
                target.path.as_bytes(),
                max_inspect,
                trust,
                &mut signals,
                &mut total_score,
                &mut steps,
            );

            for (k, v) in &target.query_params {
                self.inspect_field(
                    k,
                    v.as_bytes(),
                    max_inspect,
                    trust,
                    &mut signals,
                    &mut total_score,
                    &mut steps,
                );
            }

            for h in headers {
                if matches!(
                    h.lower_name.as_str(),
                    "user-agent" | "referer" | "origin" | "x-requested-with"
                ) {
                    self.inspect_field(
                        &h.lower_name,
                        h.value.as_bytes(),
                        max_inspect.min(2048),
                        trust,
                        &mut signals,
                        &mut total_score,
                        &mut steps,
                    );
                }
            }

            if !body.is_empty() {
                self.inspect_field(
                    "body",
                    body,
                    max_inspect,
                    trust,
                    &mut signals,
                    &mut total_score,
                    &mut steps,
                );
            }

            // Layer 3: Sharded bounded-memory behavioral risk scorer.
            let behav = self
                .behavior_shard(peer_ip, &route.id)
                .lock()
                .unwrap()
                .assess_request(peer_ip, &route.id, &target.path);
            if behav.risk_score > 0 {
                total_score = total_score.saturating_add(behav.risk_score);
                let rule = if behav.scanner_spray {
                    "behavior_404_scanner_spray"
                } else if behav.credential_stuffing {
                    "behavior_credential_stuffing_velocity"
                } else {
                    "behavior_repeat_waf_offender"
                };
                signals.push(WafSignal {
                    category: "behavior".to_string(),
                    rule: rule.to_string(),
                    field: "peer_ip".to_string(),
                    score: behav.risk_score,
                    redacted_evidence: format!("peer={} risk={}", peer_ip, behav.risk_score),
                });
            }
        }

        let effective_mode = route
            .waf
            .as_ref()
            .and_then(|w| w.mode)
            .unwrap_or(global_cfg.default_action);

        let computed_action = if total_score >= global_cfg.abort_threshold {
            WafAction::Abort
        } else if total_score >= global_cfg.block_threshold {
            WafAction::Block
        } else if total_score >= global_cfg.throttle_threshold {
            WafAction::Throttle
        } else {
            WafAction::Allow
        };

        let (final_action, shadow_mode) = if effective_mode == WafAction::ShadowLog {
            if computed_action != WafAction::Allow {
                (WafAction::ShadowLog, true)
            } else {
                (WafAction::Allow, true)
            }
        } else if effective_mode == WafAction::Allow {
            (WafAction::Allow, false)
        } else {
            (computed_action, false)
        };

        let decision = WafDecision {
            evaluated: true,
            action: final_action,
            shadow_mode,
            total_score,
            route_id: route.id.clone(),
            peer_ip: peer_ip.to_string(),
            path: target.path.clone(),
            signals,
            steps_executed: steps,
            step_budget,
            client_class: client_profile.map(|c| c.class.as_label().to_string()),
        };

        if decision.total_score > 0 {
            let mut tr = self.traces.lock().unwrap();
            if tr.len() >= self.max_traces {
                tr.pop_front();
            }
            tr.push_back(decision.clone());
        }

        decision
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_field(
        &self,
        field_name: &str,
        bytes: &[u8],
        max_inspect: usize,
        trust: &TrustConfig,
        signals: &mut Vec<WafSignal>,
        total_score: &mut u32,
        steps: &mut usize,
    ) {
        let (mask, pre_steps) = self.prefilter.scan(bytes, max_inspect);
        *steps = steps.saturating_add(pre_steps);
        if !mask.any() {
            return;
        }
        let raw_preview = String::from_utf8_lossy(&bytes[..bytes.len().min(128)]);

        if mask.sqli {
            let (finding, s) = detect_sqli(bytes, max_inspect);
            *steps = steps.saturating_add(s);
            if let Some(f) = finding {
                *total_score = total_score.saturating_add(f.score);
                signals.push(WafSignal {
                    category: "sqli".to_string(),
                    rule: format!("sqli_fp_{}", f.fingerprint),
                    field: field_name.to_string(),
                    score: f.score,
                    redacted_evidence: redact_waf_evidence(field_name, &raw_preview, trust),
                });
            }
        }

        if mask.xss {
            let (finding, s) = detect_xss(bytes, max_inspect);
            *steps = steps.saturating_add(s);
            if let Some(f) = finding {
                *total_score = total_score.saturating_add(f.score);
                signals.push(WafSignal {
                    category: "xss".to_string(),
                    rule: f.rule.to_string(),
                    field: field_name.to_string(),
                    score: f.score,
                    redacted_evidence: redact_waf_evidence(field_name, &raw_preview, trust),
                });
            }
        }

        if mask.cmdi {
            let (finding, s) = detect_cmdi(bytes, max_inspect);
            *steps = steps.saturating_add(s);
            if let Some(f) = finding {
                *total_score = total_score.saturating_add(f.score);
                signals.push(WafSignal {
                    category: f.category.to_string(),
                    rule: f.rule.to_string(),
                    field: field_name.to_string(),
                    score: f.score,
                    redacted_evidence: redact_waf_evidence(field_name, &raw_preview, trust),
                });
            }
        }

        if mask.ssrf {
            let (finding, s) = detect_ssrf(bytes, max_inspect);
            *steps = steps.saturating_add(s);
            if let Some(f) = finding {
                *total_score = total_score.saturating_add(f.score);
                signals.push(WafSignal {
                    category: f.category.to_string(),
                    rule: f.rule.to_string(),
                    field: field_name.to_string(),
                    score: f.score,
                    redacted_evidence: redact_waf_evidence(field_name, &raw_preview, trust),
                });
            }
        }

        if mask.traversal {
            let (finding, s) = detect_traversal(bytes, max_inspect);
            *steps = steps.saturating_add(s);
            if let Some(f) = finding {
                *total_score = total_score.saturating_add(f.score);
                signals.push(WafSignal {
                    category: f.category.to_string(),
                    rule: f.rule.to_string(),
                    field: field_name.to_string(),
                    score: f.score,
                    redacted_evidence: redact_waf_evidence(field_name, &raw_preview, trust),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::canonicalize_target;
    use crate::config::{SecurityGate, UpstreamConfig};
    use std::collections::BTreeMap;

    fn sample_route() -> RouteConfig {
        RouteConfig {
            id: "api".to_string(),
            hosts: vec!["api.example.com".to_string()],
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
    fn redacts_sensitive_query_evidence_in_waf_traces() {
        let cfg = GlobalWafConfig::default();
        let trust = TrustConfig::default();
        let route = sample_route();
        let engine = WafEngine::new(&cfg);
        let target = canonicalize_target("/login?password=' OR 1=1 --").unwrap();
        let decision = engine.evaluate(
            &cfg,
            &trust,
            &route,
            "198.51.100.7".parse().unwrap(),
            &target,
            &[],
            b"",
            None,
        );
        assert_eq!(decision.action, WafAction::Block);
        assert!(!decision.signals.is_empty());
        assert_eq!(decision.signals[0].redacted_evidence, "[REDACTED]");
    }
}
