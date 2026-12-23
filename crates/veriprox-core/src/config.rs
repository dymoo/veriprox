#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Hard ceiling on per-request header bytes (256 KiB).
pub const HARD_MAX_HEADER_BYTES: usize = 256 * 1024;
/// Hard ceiling on header count per request.
pub const HARD_MAX_HEADER_COUNT: usize = 256;
/// Hard ceiling on request line length.
pub const HARD_MAX_REQUEST_LINE_BYTES: usize = 16 * 1024;
/// Hard ceiling on request body bytes (64 MiB).
pub const HARD_MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling on JSON schema nesting depth.
pub const HARD_MAX_JSON_DEPTH: usize = 64;
/// Hard ceiling on JSON schema key count.
pub const HARD_MAX_JSON_KEYS: usize = 10_000;

/// Canonical JSON configuration for `veriprox`.
///
/// Uses `#[serde(deny_unknown_fields)]` across all configuration structs so
/// typos and unknown directives fail closed during `--validate` and `POST /load`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// Schema version (must be `"v1"`).
    pub version: String,
    /// Network listeners (HTTP, HTTPS/H2/H3, and localhost Admin API).
    pub listeners: ListenersConfig,
    /// Hard bounded per-connection and per-request resource limits.
    #[serde(default)]
    pub limits: ResourceLimits,
    /// Network trust zones, never-public guardrails, and log redaction policy.
    #[serde(default)]
    pub trust: TrustConfig,
    /// Optional pluggable ACME DNS-01 certificate automation.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// Native Cloudflare Tunnel connectors.
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,
    /// Global Day-0 O(n) WAF defaults and behavioral scorer settings.
    #[serde(default)]
    pub waf: GlobalWafConfig,
    /// Deep observability, Prometheus scrape policy, Loki push sink, and graceful shutdown settings.
    #[serde(default)]
    pub observability: ObservabilityConfig,
    /// Ordered list of host/path routes.
    pub routes: Vec<RouteConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    /// Transport peer CIDRs allowed to scrape the dedicated metrics listener (`listeners.metrics`).
    #[serde(default = "default_metrics_cidrs")]
    #[schemars(with = "Vec<String>")]
    pub metrics_allowed_cidrs: Vec<IpNet>,
    /// Emit structured JSON access/WAF/swarm logs to stdout (for Alloy/Loki pod tailing).
    #[serde(default = "default_true")]
    pub emit_access_logs: bool,
    /// Optional Loki HTTP push endpoint for standalone VMs (`http://.../loki/api/v1/push`).
    #[serde(default)]
    pub loki_push_url: Option<String>,
    /// Exact paths whose successful 2xx responses are omitted from access logs to reduce noise.
    #[serde(default = "default_healthcheck_paths")]
    pub drop_healthcheck_2xx_paths: Vec<String>,
    /// Graceful shutdown connection drain timeout in seconds.
    #[serde(default = "default_graceful_shutdown_secs")]
    pub graceful_shutdown_secs: u64,
}

fn default_metrics_cidrs() -> Vec<IpNet> {
    vec![
        "127.0.0.1/32".parse().expect("valid cidr"),
        "::1/128".parse().expect("valid cidr"),
        "10.0.0.0/8".parse().expect("valid cidr"),
    ]
}

fn default_healthcheck_paths() -> Vec<String> {
    vec![
        "/healthz".to_string(),
        "/readyz".to_string(),
        "/health".to_string(),
        "/api/health".to_string(),
        "/__mtls_health".to_string(),
    ]
}

fn default_graceful_shutdown_secs() -> u64 {
    15
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            metrics_allowed_cidrs: default_metrics_cidrs(),
            emit_access_logs: true,
            loki_push_url: None,
            drop_healthcheck_2xx_paths: default_healthcheck_paths(),
            graceful_shutdown_secs: default_graceful_shutdown_secs(),
        }
    }
}

/// Anti-agent-swarm defense policy (per-route concurrency caps, cost budgets, loop breaker,
/// trap paths, OODA-loop error masking, and adaptive tarpit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SwarmPolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hard per-route max concurrent in-flight upstream requests.
    #[serde(default)]
    pub max_in_flight: Option<u32>,
    /// Hard per-principal (Access sub / bearer / JA4 / IP) max concurrent in-flight requests.
    #[serde(default)]
    pub max_principal_in_flight: Option<u32>,
    /// Base cost weight per request (default 1; e.g. 50 for LLM inference).
    #[serde(default = "default_request_cost")]
    pub request_cost: u32,
    /// Rolling cost-weighted budget per principal per window.
    #[serde(default)]
    pub principal_budget_per_window: Option<u32>,
    /// Rolling budget & anomaly window duration in seconds (default 60).
    #[serde(default = "default_swarm_window_secs")]
    pub window_secs: u64,
    /// Block stuck agent retry loops sending identical `(method, path, body)` > N times in window.
    #[serde(default)]
    pub loop_detect_max_repeats: Option<u32>,
    /// Trigger automatic Swarm Defense Mode when aggregate route error ratio >= N% (e.g. 50).
    #[serde(default)]
    pub global_anomaly_error_ratio_pct: Option<u32>,
    /// Honeypot trap paths that immediately abort and poison the caller's JA4/subnet cluster.
    #[serde(default)]
    pub trap_paths: Vec<String>,
    /// Mask upstream 4xx/5xx details with uniform minimal JSON under swarm pressure.
    #[serde(default = "default_true")]
    pub mask_errors_under_pressure: bool,
    /// Bounded adaptive tarpit delay (ms, capped at 2000) applied to hot/swarm clusters.
    #[serde(default)]
    pub tarpit_delay_ms: Option<u64>,
}

fn default_request_cost() -> u32 {
    1
}

fn default_swarm_window_secs() -> u64 {
    60
}

impl Default for SwarmPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_in_flight: None,
            max_principal_in_flight: None,
            request_cost: default_request_cost(),
            principal_budget_per_window: None,
            window_secs: default_swarm_window_secs(),
            loop_detect_max_repeats: None,
            global_anomaly_error_ratio_pct: None,
            trap_paths: Vec::new(),
            mask_errors_under_pressure: true,
            tarpit_delay_ms: None,
        }
    }
}

/// Layer-7 MCP / JSON-RPC & LLM prompt guardrail policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpPolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Allowed JSON-RPC 2.0 methods (e.g. `["initialize", "tools/list", "tools/call"]`).
    #[serde(default)]
    pub allowed_jsonrpc_methods: Vec<String>,
    /// Allowed MCP tool names (`params.name`). Empty = any non-denied tool.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Explicitly denied MCP tool names (always override `allowed_tools`).
    #[serde(default)]
    pub denied_tools: Vec<String>,
    /// Maximum prompt/request body bytes allowed on LLM/MCP endpoints.
    #[serde(default)]
    pub max_prompt_bytes: Option<usize>,
}

/// Active health check & sticky session configuration for multi-endpoint upstreams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamHealthConfig {
    /// Active health check URI path (e.g., `"/healthz"`).
    #[serde(default)]
    pub health_uri: Option<String>,
    /// Active probe interval in seconds (default 15).
    #[serde(default = "default_health_interval_secs")]
    pub health_interval_secs: u64,
    /// Passive outlier ejection duration in seconds after upstream error (default 30).
    #[serde(default = "default_fail_duration_secs")]
    pub fail_duration_secs: u64,
    /// Optional sticky session cookie name for multi-node stateful upstreams.
    #[serde(default)]
    pub sticky_cookie: Option<String>,
}

fn default_health_interval_secs() -> u64 {
    15
}

fn default_fail_duration_secs() -> u64 {
    30
}

/// Per-route structured logging policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogPolicyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub drop_healthcheck_2xx: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    /// Plain HTTP/1.1 listener (e.g., `"127.0.0.1:8080"`).
    #[serde(default)]
    pub http: Option<String>,
    /// TLS listener serving HTTP/1.1 + HTTP/2 over TCP and optional HTTP/3 over QUIC UDP.
    #[serde(default)]
    pub https: Option<HttpsListenerConfig>,
    /// Localhost-only Admin API listener (defaults to `"127.0.0.1:2019"`).
    #[serde(default = "default_admin_listen")]
    pub admin: String,
    /// Optional dedicated read-only metrics/health listener (e.g., `"127.0.0.1:2020"`).
    #[serde(default)]
    pub metrics: Option<String>,
}

fn default_admin_listen() -> String {
    "127.0.0.1:2019".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpsListenerConfig {
    /// TCP bind address for HTTP/1.1 and HTTP/2 over TLS 1.2/1.3.
    pub listen: String,
    /// Enable HTTP/3 over QUIC (UDP on the same or explicit address).
    #[serde(default = "default_true")]
    pub enable_http3: bool,
    /// Optional explicit UDP bind address for QUIC/HTTP3 (defaults to `listen`).
    #[serde(default)]
    pub quic_listen: Option<String>,
    /// `Alt-Svc` header `ma=` lifetime in seconds when HTTP/3 is enabled.
    #[serde(default = "default_alt_svc_max_age")]
    pub alt_svc_max_age: u32,
    /// Path to PEM certificate chain (optional if using self-signed dev cert or ACME).
    #[serde(default)]
    pub cert_pem_path: Option<String>,
    /// Path to PEM private key.
    #[serde(default)]
    pub key_pem_path: Option<String>,
    /// Generate an ephemeral in-memory self-signed cert for hermetic local testing.
    #[serde(default)]
    pub self_signed_dev: bool,
}

fn default_true() -> bool {
    true
}

fn default_alt_svc_max_age() -> u32 {
    86400
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    #[serde(default = "default_max_header_bytes")]
    pub max_header_bytes: usize,
    #[serde(default = "default_max_header_count")]
    pub max_header_count: usize,
    #[serde(default = "default_max_request_line_bytes")]
    pub max_request_line_bytes: usize,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_max_chunk_size")]
    pub max_chunk_size: usize,
    #[serde(default = "default_max_keepalive_requests")]
    pub max_keepalive_requests: usize,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

fn default_max_header_bytes() -> usize {
    16 * 1024
}
fn default_max_header_count() -> usize {
    64
}
fn default_max_request_line_bytes() -> usize {
    8 * 1024
}
fn default_max_body_bytes() -> usize {
    2 * 1024 * 1024
}
fn default_max_chunk_size() -> usize {
    1024 * 1024
}
fn default_max_keepalive_requests() -> usize {
    1000
}
fn default_max_connections() -> usize {
    4096
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: default_max_header_bytes(),
            max_header_count: default_max_header_count(),
            max_request_line_bytes: default_max_request_line_bytes(),
            max_body_bytes: default_max_body_bytes(),
            max_chunk_size: default_max_chunk_size(),
            max_keepalive_requests: default_max_keepalive_requests(),
            max_connections: default_max_connections(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Transport peer CIDRs authorized for `OwnerOnly` routes.
    #[serde(default = "default_owner_cidrs")]
    #[schemars(with = "Vec<String>")]
    pub owner_cidrs: Vec<IpNet>,
    /// Transport peer CIDRs authorized for `InternalOnly` routes.
    #[serde(default = "default_internal_cidrs")]
    #[schemars(with = "Vec<String>")]
    pub internal_cidrs: Vec<IpNet>,
    /// Transport peer CIDRs authorized for `TunnelOnly` routes (typically loopback).
    #[serde(default = "default_tunnel_cidrs")]
    #[schemars(with = "Vec<String>")]
    pub tunnel_cidrs: Vec<IpNet>,
    /// Hostnames or prefixes that are forbidden from ever using `SecurityGate::Public`.
    #[serde(default = "default_never_public_hosts")]
    pub never_public_hosts: Vec<String>,
    /// Additional header names to redact from structured access/error/WAF logs.
    #[serde(default)]
    pub extra_redacted_headers: Vec<String>,
    /// Additional query parameter keys to redact from structured access/error/WAF logs.
    #[serde(default)]
    pub extra_redacted_query_params: Vec<String>,
}

fn default_owner_cidrs() -> Vec<IpNet> {
    vec![
        "127.0.0.1/32".parse().expect("valid cidr"),
        "::1/128".parse().expect("valid cidr"),
    ]
}

fn default_internal_cidrs() -> Vec<IpNet> {
    vec![
        "127.0.0.1/32".parse().expect("valid cidr"),
        "::1/128".parse().expect("valid cidr"),
        "10.0.0.0/8".parse().expect("valid cidr"),
        "192.0.2.0/24".parse().expect("valid cidr"),
    ]
}

fn default_tunnel_cidrs() -> Vec<IpNet> {
    vec![
        "127.0.0.1/32".parse().expect("valid cidr"),
        "::1/128".parse().expect("valid cidr"),
    ]
}

fn default_never_public_hosts() -> Vec<String> {
    vec![
        "admin.".to_string(),
        "k8s-api.".to_string(),
        "prometheus.".to_string(),
        "alertmanager.".to_string(),
        "pgadmin.".to_string(),
        "metrics.".to_string(),
    ]
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            owner_cidrs: default_owner_cidrs(),
            internal_cidrs: default_internal_cidrs(),
            tunnel_cidrs: default_tunnel_cidrs(),
            never_public_hosts: default_never_public_hosts(),
            extra_redacted_headers: Vec::new(),
            extra_redacted_query_params: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// ACME provider (`"cloudflare_dns01"` or `"pebble_test"`).
    pub provider: String,
    /// Contact email for ACME registration.
    pub email: String,
    /// ACME directory URL (e.g., Let's Encrypt staging/production).
    pub directory_url: String,
    /// Domains (including wildcards like `"*.internal.example.com"`).
    pub domains: Vec<String>,
    /// Environment variable holding the DNS provider API token (never inline secret).
    pub dns_token_env: String,
    /// Certificate storage directory.
    pub storage_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Logical connector name.
    pub name: String,
    /// Cloudflare Tunnel UUID.
    pub tunnel_id: String,
    /// Cloudflare Account tag.
    pub account_tag: String,
    /// Environment variable containing the tunnel secret (base64). Never store inline.
    pub tunnel_secret_env: String,
    /// Transport protocol (`"quic"` or `"http2"`).
    #[serde(default = "default_tunnel_transport")]
    pub transport: String,
    /// Edge endpoints (defaults to Cloudflare edge or local mock edge for testing).
    #[serde(default)]
    pub edge_addrs: Vec<String>,
    /// Number of HA edge connections to maintain (default 4).
    #[serde(default = "default_ha_connections")]
    pub ha_connections: u8,
    /// Private hostnames carried over this tunnel (e.g., private MCP/internal services).
    #[serde(default)]
    pub private_hostnames: Vec<String>,
}

fn default_tunnel_transport() -> String {
    "quic".to_string()
}

fn default_ha_connections() -> u8 {
    4
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WafAction {
    Allow,
    ShadowLog,
    Throttle,
    Block,
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GlobalWafConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_waf_action")]
    pub default_action: WafAction,
    /// Score threshold that triggers `Throttle` (default 40).
    #[serde(default = "default_throttle_threshold")]
    pub throttle_threshold: u32,
    /// Score threshold that triggers `Block` (default 70).
    #[serde(default = "default_block_threshold")]
    pub block_threshold: u32,
    /// Score threshold that triggers `Abort` (default 100).
    #[serde(default = "default_abort_threshold")]
    pub abort_threshold: u32,
    /// Maximum tracked client-behavior buckets (strict bounded memory).
    #[serde(default = "default_max_behavior_entries")]
    pub max_behavior_entries: usize,
    /// Maximum stored decision traces in the in-memory ring buffer for Admin API inspection.
    #[serde(default = "default_max_trace_entries")]
    pub max_trace_entries: usize,
    /// Max bytes inspected per request body by WAF tokenizers (strict O(n) bound).
    #[serde(default = "default_waf_max_inspect_bytes")]
    pub max_inspect_bytes: usize,
}

fn default_waf_action() -> WafAction {
    WafAction::Block
}
fn default_throttle_threshold() -> u32 {
    40
}
fn default_block_threshold() -> u32 {
    70
}
fn default_abort_threshold() -> u32 {
    100
}
fn default_max_behavior_entries() -> usize {
    8192
}
fn default_max_trace_entries() -> usize {
    512
}
fn default_waf_max_inspect_bytes() -> usize {
    64 * 1024
}

impl Default for GlobalWafConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: default_waf_action(),
            throttle_threshold: default_throttle_threshold(),
            block_threshold: default_block_threshold(),
            abort_threshold: default_abort_threshold(),
            max_behavior_entries: default_max_behavior_entries(),
            max_trace_entries: default_max_trace_entries(),
            max_inspect_bytes: default_waf_max_inspect_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteWafConfig {
    /// Override whether WAF is enabled on this route.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional per-route action mode override (e.g., `shadow_log` for canary rollout).
    #[serde(default)]
    pub mode: Option<WafAction>,
    /// Positive-security API schema constraints.
    #[serde(default)]
    pub schema: Option<PositiveSchemaConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    String,
    Int,
    Bool,
    Uuid,
    Alphanumeric,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PositiveSchemaConfig {
    /// Allowed `Content-Type` media prefixes (e.g. `["application/json"]`).
    #[serde(default)]
    pub allowed_content_types: Vec<String>,
    /// Maximum JSON nesting depth (blocks JSON bombs).
    #[serde(default)]
    pub max_json_depth: Option<usize>,
    /// Maximum total JSON object keys across the payload.
    #[serde(default)]
    pub max_json_keys: Option<usize>,
    /// Per-route body byte cap (tighter than global limit).
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
    /// Reject `__proto__`, `constructor`, and `prototype` keys in JSON payloads.
    #[serde(default = "default_true")]
    pub block_proto_pollution: bool,
    /// Reject duplicate query parameter keys (prevents HTTP Parameter Pollution).
    #[serde(default = "default_true")]
    pub reject_duplicate_query_params: bool,
    /// Strict query parameter type expectations.
    #[serde(default)]
    pub query_param_types: BTreeMap<String, ParamType>,
    /// Headers that must be present and non-empty.
    #[serde(default)]
    pub required_headers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecurityGate {
    /// Open to any caller (still subject to WAF, path/method allowlists, and identity header scrubbing).
    Public,
    /// Transport peer IP must belong to `trust.owner_cidrs`; default-deny 403.
    OwnerOnly,
    /// Transport peer IP must belong to `trust.internal_cidrs`; default-deny 403.
    InternalOnly,
    /// Connection must arrive via native Cloudflare Tunnel or `trust.tunnel_cidrs`; default-deny Abort.
    TunnelOnly,
    /// Fail-closed Cloudflare Access JWT verification (`aud_tags` + `team_name`); optional tunnel requirement.
    AccessGated {
        team_name: String,
        aud_tags: Vec<String>,
        #[serde(default = "default_true")]
        require_tunnel: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Unique deterministic route identifier (for explain/debug, logs, and metrics).
    pub id: String,
    /// Exact lowercase hostnames (or wildcard `*.example.com`) matched against HTTP `Host`.
    pub hosts: Vec<String>,
    /// Allowed path prefixes (canonicalized). Empty means `"/"` if `exact_paths` is also empty.
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Allowed exact canonicalized paths.
    #[serde(default)]
    pub exact_paths: Vec<String>,
    /// Explicitly denied canonicalized path prefixes (always takes precedence over allowlists).
    #[serde(default)]
    pub deny_paths: Vec<String>,
    /// Allowed HTTP methods (uppercase). Empty means any standard method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Zero-trust security gate evaluated before upstream forwarding.
    pub gate: SecurityGate,
    /// Require HTTP `Host` header to equal TLS SNI on HTTPS connections.
    #[serde(default = "default_true")]
    pub require_host_eq_sni: bool,
    /// Scrub caller-supplied identity/forwarding headers before forwarding upstream.
    #[serde(default = "default_true")]
    pub scrub_identity_headers: bool,
    /// Optional per-route WAF & positive-schema policy.
    #[serde(default)]
    pub waf: Option<RouteWafConfig>,
    /// Optional per-route anti-agent-swarm defense policy.
    #[serde(default)]
    pub swarm: Option<SwarmPolicyConfig>,
    /// Optional per-route MCP / JSON-RPC / LLM layer-7 policy.
    #[serde(default)]
    pub mcp: Option<McpPolicyConfig>,
    /// Optional per-route structured logging policy.
    #[serde(default)]
    pub log_policy: Option<LogPolicyConfig>,
    /// Upstream backend pool (mutually exclusive with `redirect`).
    #[serde(default)]
    pub upstream: Option<UpstreamConfig>,
    /// Static redirect response (mutually exclusive with `upstream`).
    #[serde(default)]
    pub redirect: Option<RedirectConfig>,
    /// Extra security headers injected into responses (e.g., HSTS, X-Content-Type-Options).
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Upstream target endpoints (`host:port`).
    pub endpoints: Vec<String>,
    /// Optional pinned mTLS configuration to the upstream origin.
    #[serde(default)]
    pub mtls: Option<UpstreamMtlsConfig>,
    /// Override upstream HTTP `Host` header (e.g. exact SAN for pinned mTLS receiver).
    #[serde(default)]
    pub override_host: Option<String>,
    /// Optionally copy the original client `Host` into a custom header (e.g., `X-Original-Host`).
    #[serde(default)]
    pub preserve_original_host_header: Option<String>,
    /// Disable upstream keep-alive pooling for origins requiring fresh connections.
    #[serde(default = "default_true")]
    pub keepalive: bool,
    /// Flush response chunks immediately (for SSE/streaming/webhooks).
    #[serde(default)]
    pub flush_immediately: bool,
    /// Response header timeout in milliseconds.
    #[serde(default = "default_upstream_timeout_ms")]
    pub response_header_timeout_ms: u64,
    /// Optional active health check, passive outlier ejection, and sticky cookie settings.
    #[serde(default)]
    pub health: Option<UpstreamHealthConfig>,
}

fn default_upstream_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamMtlsConfig {
    /// Exact TLS SNI and expected certificate DNS SAN.
    pub server_name: String,
    /// PEM file path for the pinned per-origin server issuing CA.
    pub server_ca_pem_path: String,
    /// PEM file path for the client leaf certificate.
    pub client_cert_pem_path: String,
    /// PEM file path for the client leaf private key.
    pub client_key_pem_path: String,
    /// Must be true: exact SAN verification is always enforced (never insecure skip verify).
    #[serde(default = "default_true")]
    pub require_exact_san: bool,
    /// Enforce upstream HTTP `Host == TLS SNI`.
    #[serde(default = "default_true")]
    pub enforce_host_eq_sni: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedirectConfig {
    /// HTTP redirect status code (301, 302, 307, or 308).
    pub status: u16,
    /// Destination URL prefix (e.g. `"https://example.com"`).
    pub target: String,
    /// Append canonical path and query string from the incoming request.
    #[serde(default = "default_true")]
    pub preserve_path_query: bool,
}

/// Structured machine-readable validation error for agents and CI pipelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValidationError {
    pub code: String,
    pub pointer: String,
    pub message: String,
    pub hint: String,
}

impl ValidationError {
    pub fn new(
        code: impl Into<String>,
        pointer: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            pointer: pointer.into(),
            message: message.into(),
            hint: hint.into(),
        }
    }
}

/// Export the canonical JSON Schema for `ProxyConfig`.
pub fn config_json_schema() -> serde_json::Value {
    let schema = schemars::schema_for!(ProxyConfig);
    serde_json::to_value(&schema).expect("ProxyConfig schema serializes")
}

/// Strictly validate a `ProxyConfig`, returning all structured machine-readable errors.
pub fn validate_config(cfg: &ProxyConfig) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if cfg.version != "v1" {
        errors.push(ValidationError::new(
            "UNSUPPORTED_VERSION",
            "/version",
            format!("Unsupported config version '{}'", cfg.version),
            "Set \"version\": \"v1\"",
        ));
    }

    // Admin listener must be loopback only.
    validate_loopback_addr(&cfg.listeners.admin, "/listeners/admin", &mut errors);

    if cfg.listeners.http.is_none() && cfg.listeners.https.is_none() && cfg.tunnels.is_empty() {
        errors.push(ValidationError::new(
            "NO_INGRESS_LISTENER",
            "/listeners",
            "At least one of listeners.http, listeners.https, or tunnels must be configured",
            "Add \"http\": \"127.0.0.1:8080\" or configure HTTPS/tunnel ingress",
        ));
    }

    // Validate limits.
    if cfg.limits.max_header_bytes == 0 || cfg.limits.max_header_bytes > HARD_MAX_HEADER_BYTES {
        errors.push(ValidationError::new(
            "INVALID_LIMIT",
            "/limits/max_header_bytes",
            format!(
                "max_header_bytes must be between 1 and {}",
                HARD_MAX_HEADER_BYTES
            ),
            "Use a bounded value such as 16384",
        ));
    }
    if cfg.limits.max_header_count == 0 || cfg.limits.max_header_count > HARD_MAX_HEADER_COUNT {
        errors.push(ValidationError::new(
            "INVALID_LIMIT",
            "/limits/max_header_count",
            format!(
                "max_header_count must be between 1 and {}",
                HARD_MAX_HEADER_COUNT
            ),
            "Use a bounded value such as 64",
        ));
    }
    if cfg.limits.max_request_line_bytes == 0
        || cfg.limits.max_request_line_bytes > HARD_MAX_REQUEST_LINE_BYTES
    {
        errors.push(ValidationError::new(
            "INVALID_LIMIT",
            "/limits/max_request_line_bytes",
            format!(
                "max_request_line_bytes must be between 1 and {}",
                HARD_MAX_REQUEST_LINE_BYTES
            ),
            "Use a bounded value such as 8192",
        ));
    }
    if cfg.limits.max_body_bytes == 0 || cfg.limits.max_body_bytes > HARD_MAX_BODY_BYTES {
        errors.push(ValidationError::new(
            "INVALID_LIMIT",
            "/limits/max_body_bytes",
            format!(
                "max_body_bytes must be between 1 and {}",
                HARD_MAX_BODY_BYTES
            ),
            "Use a bounded value such as 2097152 (2 MiB)",
        ));
    }
    if cfg.limits.max_connections == 0 {
        errors.push(ValidationError::new(
            "INVALID_LIMIT",
            "/limits/max_connections",
            "max_connections must be >= 1",
            "Set max_connections to e.g. 4096",
        ));
    }

    // Validate WAF thresholds ordering.
    if !(cfg.waf.throttle_threshold <= cfg.waf.block_threshold
        && cfg.waf.block_threshold <= cfg.waf.abort_threshold)
    {
        errors.push(ValidationError::new(
            "INVALID_WAF_THRESHOLDS",
            "/waf",
            "WAF thresholds must satisfy throttle_threshold <= block_threshold <= abort_threshold",
            "Example: throttle=40, block=70, abort=100",
        ));
    }

    // Validate tunnels.
    let mut tunnel_names = BTreeSet::new();
    for (i, t) in cfg.tunnels.iter().enumerate() {
        let base = format!("/tunnels/{}", i);
        if t.name.is_empty() || !tunnel_names.insert(t.name.clone()) {
            errors.push(ValidationError::new(
                "INVALID_TUNNEL_NAME",
                format!("{}/name", base),
                format!("Tunnel name '{}' is empty or duplicated", t.name),
                "Assign a unique non-empty connector name",
            ));
        }
        if t.transport != "quic" && t.transport != "http2" {
            errors.push(ValidationError::new(
                "INVALID_TUNNEL_TRANSPORT",
                format!("{}/transport", base),
                format!("Unsupported tunnel transport '{}'", t.transport),
                "Use \"quic\" or \"http2\"",
            ));
        }
        if t.tunnel_secret_env.is_empty() {
            errors.push(ValidationError::new(
                "MISSING_SECRET_ENV",
                format!("{}/tunnel_secret_env", base),
                "tunnel_secret_env must name an environment variable",
                "Reference an env var instead of embedding secrets in config",
            ));
        }
    }

    // Validate routes.
    let mut route_ids = BTreeSet::new();
    for (i, r) in cfg.routes.iter().enumerate() {
        let base = format!("/routes/{}", i);
        if r.id.is_empty() || !route_ids.insert(r.id.clone()) {
            errors.push(ValidationError::new(
                "DUPLICATE_OR_EMPTY_ROUTE_ID",
                format!("{}/id", base),
                format!("Route id '{}' is empty or duplicated", r.id),
                "Provide a unique non-empty string id per route",
            ));
        }
        if r.hosts.is_empty() {
            errors.push(ValidationError::new(
                "EMPTY_ROUTE_HOSTS",
                format!("{}/hosts", base),
                "Route must specify at least one host",
                "Add at least one hostname such as \"app.example.com\"",
            ));
        }
        for (hi, h) in r.hosts.iter().enumerate() {
            let lower = h.to_ascii_lowercase();
            if matches!(r.gate, SecurityGate::Public) {
                for forbidden in &cfg.trust.never_public_hosts {
                    let f = forbidden.to_ascii_lowercase();
                    if lower == f || lower.starts_with(&f) || lower.contains(&format!(".{}", f)) {
                        errors.push(ValidationError::new(
                            "NEVER_PUBLIC_HOST_VIOLATION",
                            format!("{}/hosts/{}", base, hi),
                            format!(
                                "Host '{}' matches never_public_hosts rule '{}' and cannot use Public gate",
                                h, forbidden
                            ),
                            "Change gate to owner_only, internal_only, or access_gated",
                        ));
                    }
                }
            }
        }

        // Mandatory identity-header scrubbing invariant for all non-delegated gates.
        if !r.scrub_identity_headers {
            errors.push(ValidationError::new(
                "IDENTITY_SCRUB_DISABLED",
                format!("{}/scrub_identity_headers", base),
                "scrub_identity_headers must remain enabled to preserve the zero-trust identity scrubbing invariant",
                "Remove \"scrub_identity_headers\": false or set it to true",
            ));
        }

        match &r.gate {
            SecurityGate::AccessGated {
                team_name,
                aud_tags,
                ..
            } => {
                if team_name.trim().is_empty() {
                    errors.push(ValidationError::new(
                        "EMPTY_ACCESS_TEAM",
                        format!("{}/gate/team_name", base),
                        "AccessGated route requires a non-empty team_name",
                        "Provide your Cloudflare Access team name",
                    ));
                }
                if aud_tags.is_empty() || aud_tags.iter().any(|a| a.trim().is_empty()) {
                    errors.push(ValidationError::new(
                        "EMPTY_ACCESS_AUD",
                        format!("{}/gate/aud_tags", base),
                        "AccessGated route requires at least one non-empty aud_tag",
                        "Provide the Cloudflare Access application AUD tag",
                    ));
                }
            }
            _ => {}
        }

        // Validate target: exactly one of upstream or redirect.
        match (&r.upstream, &r.redirect) {
            (Some(up), None) => {
                if up.endpoints.is_empty() {
                    errors.push(ValidationError::new(
                        "EMPTY_UPSTREAM_ENDPOINTS",
                        format!("{}/upstream/endpoints", base),
                        "Upstream must specify at least one endpoint",
                        "Add at least one host:port endpoint",
                    ));
                }
                if let Some(mtls) = &up.mtls {
                    if !mtls.require_exact_san {
                        errors.push(ValidationError::new(
                            "MTLS_EXACT_SAN_REQUIRED",
                            format!("{}/upstream/mtls/require_exact_san", base),
                            "Pinned mTLS upstreams must enforce exact SAN verification",
                            "Set require_exact_san to true",
                        ));
                    }
                    if mtls.server_name.trim().is_empty() {
                        errors.push(ValidationError::new(
                            "MTLS_MISSING_SERVER_NAME",
                            format!("{}/upstream/mtls/server_name", base),
                            "Pinned mTLS upstream requires an exact server_name (SNI/SAN)",
                            "Set server_name to the origin certificate DNS SAN",
                        ));
                    }
                    if mtls.enforce_host_eq_sni {
                        if let Some(ov) = &up.override_host {
                            if !ov.eq_ignore_ascii_case(&mtls.server_name) {
                                errors.push(ValidationError::new(
                                    "MTLS_HOST_SNI_MISMATCH",
                                    format!("{}/upstream/override_host", base),
                                    format!(
                                        "override_host '{}' does not match mtls.server_name '{}'",
                                        ov, mtls.server_name
                                    ),
                                    "Match override_host to mtls.server_name or omit override_host (defaults to server_name)",
                                ));
                            }
                        }
                    }
                }
            }
            (None, Some(redir)) => {
                if !matches!(redir.status, 301 | 302 | 307 | 308) {
                    errors.push(ValidationError::new(
                        "INVALID_REDIRECT_STATUS",
                        format!("{}/redirect/status", base),
                        format!("Invalid redirect status {}", redir.status),
                        "Use 301, 302, 307, or 308",
                    ));
                }
                if !(redir.target.starts_with("https://") || redir.target.starts_with("http://")) {
                    errors.push(ValidationError::new(
                        "INVALID_REDIRECT_TARGET",
                        format!("{}/redirect/target", base),
                        "Redirect target must start with http:// or https://",
                        "Example: \"https://example.com\"",
                    ));
                }
            }
            (Some(_), Some(_)) => {
                errors.push(ValidationError::new(
                    "AMBIGUOUS_ROUTE_TARGET",
                    base.clone(),
                    "Route cannot configure both upstream and redirect",
                    "Keep either upstream or redirect, not both",
                ));
            }
            (None, None) => {
                errors.push(ValidationError::new(
                    "MISSING_ROUTE_TARGET",
                    base.clone(),
                    "Route must configure either upstream or redirect",
                    "Add an upstream or redirect block",
                ));
            }
        }

        // Validate positive-security schema bounds if present.
        if let Some(waf) = &r.waf {
            if let Some(schema) = &waf.schema {
                if let Some(depth) = schema.max_json_depth {
                    if depth == 0 || depth > HARD_MAX_JSON_DEPTH {
                        errors.push(ValidationError::new(
                            "INVALID_SCHEMA_JSON_DEPTH",
                            format!("{}/waf/schema/max_json_depth", base),
                            format!("max_json_depth must be between 1 and {}", HARD_MAX_JSON_DEPTH),
                            "Set e.g. max_json_depth: 16",
                        ));
                    }
                }
                if let Some(keys) = schema.max_json_keys {
                    if keys == 0 || keys > HARD_MAX_JSON_KEYS {
                        errors.push(ValidationError::new(
                            "INVALID_SCHEMA_JSON_KEYS",
                            format!("{}/waf/schema/max_json_keys", base),
                            format!("max_json_keys must be between 1 and {}", HARD_MAX_JSON_KEYS),
                            "Set e.g. max_json_keys: 256",
                        ));
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_loopback_addr(addr: &str, pointer: &str, errors: &mut Vec<ValidationError>) {
    let host_part = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr)
    };
    match host_part.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => {}
        _ => {
            errors.push(ValidationError::new(
                "ADMIN_NOT_LOOPBACK",
                pointer,
                format!("Admin listener '{}' must bind strictly to loopback", addr),
                "Use \"127.0.0.1:2019\" or \"[::1]:2019\"",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_config() -> ProxyConfig {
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
            routes: vec![RouteConfig {
                id: "app".to_string(),
                hosts: vec!["app.example.com".to_string()],
                path_prefixes: vec!["/".to_string()],
                exact_paths: vec![],
                deny_paths: vec![],
                methods: vec![],
                gate: SecurityGate::Public,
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
            }],
        }
    }

    #[test]
    fn valid_config_passes() {
        assert!(validate_config(&minimal_valid_config()).is_ok());
    }

    #[test]
    fn rejects_non_loopback_admin() {
        let mut cfg = minimal_valid_config();
        cfg.listeners.admin = "0.0.0.0:2019".to_string();
        let errs = validate_config(&cfg).unwrap_err();
        assert!(errs.iter().any(|e| e.code == "ADMIN_NOT_LOOPBACK"));
    }

    #[test]
    fn rejects_never_public_host() {
        let mut cfg = minimal_valid_config();
        cfg.routes[0].hosts = vec!["prometheus.example.com".to_string()];
        let errs = validate_config(&cfg).unwrap_err();
        assert!(errs.iter().any(|e| e.code == "NEVER_PUBLIC_HOST_VIOLATION"));
    }

    #[test]
    fn rejects_unknown_json_fields() {
        let raw = r#"{"version":"v1","unknown_field":true}"#;
        assert!(serde_json::from_str::<ProxyConfig>(raw).is_err());
    }
}
