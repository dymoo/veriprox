#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use kube::{CustomResource, CustomResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use veriprox_core::config::{
    LogPolicyConfig, McpPolicyConfig, PositiveSchemaConfig, SecurityGate, SwarmPolicyConfig,
    UpstreamHealthConfig, UpstreamMtlsConfig, WafAction,
};

/// Kubernetes-structural-schema-friendly gate configuration for `EdgePolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct K8sSecurityGate {
    /// Gate mode: `"public"`, `"owner_only"`, `"internal_only"`, `"tunnel_only"`, or `"access_gated"`.
    pub mode: String,
    /// Cloudflare Access team name (required when `mode == "access_gated"`).
    #[serde(default)]
    pub team_name: Option<String>,
    /// Allowed Cloudflare Access AUD tags (required when `mode == "access_gated"`).
    #[serde(default)]
    pub aud_tags: Vec<String>,
    /// Require traffic to arrive over native tunnel when `mode == "access_gated"`.
    #[serde(default = "default_true")]
    pub require_tunnel: bool,
}

impl K8sSecurityGate {
    pub fn to_core_gate(&self) -> SecurityGate {
        match self.mode.as_str() {
            "public" => SecurityGate::Public,
            "owner_only" => SecurityGate::OwnerOnly,
            "internal_only" => SecurityGate::InternalOnly,
            "tunnel_only" => SecurityGate::TunnelOnly,
            "access_gated" => SecurityGate::AccessGated {
                team_name: self.team_name.clone().unwrap_or_default(),
                aud_tags: self.aud_tags.clone(),
                require_tunnel: self.require_tunnel,
            },
            // Fail-closed on unknown mode.
            _ => SecurityGate::OwnerOnly,
        }
    }
}

/// Strictly typed Kubernetes CRD (`veriprox.io/v1alpha1`, kind `EdgePolicy`) attaching
/// zero-trust security gates, pinned mTLS upstream policy, path/method allowlists,
/// identity-header scrubbing, and response headers to a Gateway API `HTTPRoute` or `Ingress`.
#[derive(CustomResource, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "veriprox.io",
    version = "v1alpha1",
    kind = "EdgePolicy",
    plural = "edgepolicies",
    shortname = "epol",
    namespaced
)]
#[serde(rename_all = "camelCase")]
pub struct EdgePolicySpec {
    /// Target route or Ingress name in the same namespace.
    pub target_ref: PolicyTargetRef,
    /// Zero-trust security gate (`public`, `owner_only`, `internal_only`, `tunnel_only`, `access_gated`).
    pub gate: K8sSecurityGate,
    /// Enforce HTTP `Host == TLS SNI`.
    #[serde(default = "default_true")]
    pub require_host_eq_sni: bool,
    /// Explicitly allowed HTTP methods (empty = all standard methods).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Explicitly denied path prefixes (always override allowlists).
    #[serde(default)]
    pub deny_paths: Vec<String>,
    /// Optional pinned mTLS configuration to the upstream backend.
    #[serde(default)]
    pub upstream_mtls: Option<UpstreamMtlsConfig>,
    /// Optional upstream `Host` header override.
    #[serde(default)]
    pub override_host: Option<String>,
    /// Optional header name to preserve the client's original `Host`.
    #[serde(default)]
    pub preserve_original_host_header: Option<String>,
    /// Extra security headers appended to responses.
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    /// Optional reference to a `WafPolicy` in the same namespace.
    #[serde(default)]
    pub waf_policy_ref: Option<String>,
    /// Optional per-route anti-agent-swarm protection policy.
    #[serde(default)]
    pub swarm: Option<SwarmPolicyConfig>,
    /// Optional per-route MCP / JSON-RPC / LLM layer-7 policy.
    #[serde(default)]
    pub mcp: Option<McpPolicyConfig>,
    /// Optional active upstream health checks & sticky session cookie.
    #[serde(default)]
    pub upstream_health: Option<UpstreamHealthConfig>,
    /// Optional per-route structured logging policy.
    #[serde(default)]
    pub log_policy: Option<LogPolicyConfig>,
}

/// Strictly typed Kubernetes CRD (`veriprox.io/v1alpha1`, kind `WafPolicy`) configuring
/// Day-0 O(n) WAF mode and positive-security API schema constraints.
#[derive(CustomResource, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "veriprox.io",
    version = "v1alpha1",
    kind = "WafPolicy",
    plural = "wafpolicies",
    shortname = "wpol",
    namespaced
)]
#[serde(rename_all = "camelCase")]
pub struct WafPolicySpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: Option<WafAction>,
    #[serde(default)]
    pub schema: Option<PositiveSchemaConfig>,
}

/// Strictly typed Kubernetes CRD (`veriprox.io/v1alpha1`, kind `TunnelRoute`) declaring
/// native outbound Cloudflare Tunnel connectors and private hostname routes directly in K8s.
#[derive(CustomResource, Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "veriprox.io",
    version = "v1alpha1",
    kind = "TunnelRoute",
    plural = "tunnelroutes",
    shortname = "troute",
    namespaced
)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRouteSpec {
    /// Logical tunnel connector name.
    pub tunnel_name: String,
    /// Cloudflare Tunnel UUID.
    pub tunnel_id: String,
    /// Cloudflare Account tag.
    pub account_tag: String,
    /// Environment variable name (injected from a K8s Secret) holding the tunnel secret.
    pub tunnel_secret_env: String,
    /// Transport (`"quic"` or `"http2"`).
    #[serde(default = "default_quic")]
    pub transport: String,
    /// Number of HA connections to edge.
    #[serde(default = "default_ha")]
    pub ha_connections: u8,
    /// Private hostnames (e.g., internal MCP/service routes) exposed over this tunnel.
    #[serde(default)]
    pub private_hostnames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTargetRef {
    /// Target kind (`"HTTPRoute"`, `"GRPCRoute"`, or `"Ingress"`).
    pub kind: String,
    /// Target object name in the same namespace.
    pub name: String,
}

fn default_true() -> bool {
    true
}

fn default_quic() -> String {
    "quic".to_string()
}

fn default_ha() -> u8 {
    4
}

/// Render all `veriprox.io/v1alpha1` CustomResourceDefinitions as a multi-document YAML string.
pub fn render_crds_yaml() -> String {
    let crds = [
        serde_yaml::to_string(&EdgePolicy::crd()).expect("EdgePolicy CRD serializes"),
        serde_yaml::to_string(&WafPolicy::crd()).expect("WafPolicy CRD serializes"),
        serde_yaml::to_string(&TunnelRoute::crd()).expect("TunnelRoute CRD serializes"),
    ];
    crds.join("---\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_three_crds_valid_yaml() {
        let yaml = render_crds_yaml();
        assert!(yaml.contains("kind: CustomResourceDefinition"));
        assert!(yaml.contains("edgepolicies.veriprox.io"));
        assert!(yaml.contains("wafpolicies.veriprox.io"));
        assert!(yaml.contains("tunnelroutes.veriprox.io"));
    }
}
