#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use serde::{Deserialize, Serialize};
use veriprox_core::config::{
    ProxyConfig, RouteConfig, RouteWafConfig, SecurityGate, TunnelConfig, UpstreamConfig,
};
use veriprox_core::{validate_config, ValidationError};

use crate::crds::{EdgePolicy, TunnelRoute, WafPolicy};

/// Lightweight representation of a Gateway API `HTTPRoute` / `GRPCRoute` (v1) for deterministic compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimpleHttpRoute {
    pub namespace: String,
    pub name: String,
    pub hostnames: Vec<String>,
    pub path_prefixes: Vec<String>,
    pub exact_paths: Vec<String>,
    pub methods: Vec<String>,
    pub backend_service: String,
    pub backend_port: u16,
}

/// Complete snapshot of Kubernetes cluster resources watched by the controller.
#[derive(Debug, Clone, Default)]
pub struct ClusterSnapshot {
    pub http_routes: Vec<SimpleHttpRoute>,
    pub ingresses: Vec<Ingress>,
    pub edge_policies: Vec<EdgePolicy>,
    pub waf_policies: Vec<WafPolicy>,
    pub tunnel_routes: Vec<TunnelRoute>,
    pub endpoint_slices: Vec<EndpointSlice>,
}

/// Pure, deterministic compiler from Kubernetes resources -> validated `ProxyConfig`.
///
/// Resolves `Service` backends directly to live `Ready` pod IPs from `EndpointSlice`
/// objects (eliminating MetalLB IP-per-app sprawl and stale upstream reloads).
/// Fails closed if the compiled configuration violates any `veriprox-core` invariant.
pub fn compile_cluster_snapshot(
    base: &ProxyConfig,
    snapshot: &ClusterSnapshot,
) -> Result<ProxyConfig, Vec<ValidationError>> {
    let mut compiled = base.clone();
    compiled.routes.clear();
    compiled.tunnels.clear();

    // Index EndpointSlices by `(namespace, service_name)` -> Vec<ip:port>.
    let mut service_endpoints: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for slice in &snapshot.endpoint_slices {
        let ns = slice
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let svc_name = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("kubernetes.io/service-name"))
            .cloned();
        let Some(svc_name) = svc_name else {
            continue;
        };
        let default_port = slice
            .ports
            .as_ref()
            .and_then(|ps| ps.first())
            .and_then(|p| p.port)
            .unwrap_or(80) as u16;

        let entry = service_endpoints.entry((ns, svc_name)).or_default();
        for ep in &slice.endpoints {
            let ready = ep
                .conditions
                .as_ref()
                .and_then(|c| c.ready)
                .unwrap_or(true);
            if !ready {
                continue;
            }
            for addr in &ep.addresses {
                entry.push(format!("{}:{}", addr, default_port));
            }
        }
    }

    // Index WafPolicies by `(namespace, name)`.
    let mut waf_map: BTreeMap<(String, String), &WafPolicy> = BTreeMap::new();
    for wp in &snapshot.waf_policies {
        let ns = wp
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_string());
        if let Some(name) = &wp.metadata.name {
            waf_map.insert((ns, name.clone()), wp);
        }
    }

    // Index EdgePolicies by `(namespace, kind, target_name)`.
    let mut policy_map: BTreeMap<(String, String, String), &EdgePolicy> = BTreeMap::new();
    for ep in &snapshot.edge_policies {
        let ns = ep
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_string());
        policy_map.insert(
            (
                ns,
                ep.spec.target_ref.kind.clone(),
                ep.spec.target_ref.name.clone(),
            ),
            ep,
        );
    }

    // 1. Compile TunnelRoutes into native Cloudflare Tunnel connector configs.
    for tr in &snapshot.tunnel_routes {
        compiled.tunnels.push(TunnelConfig {
            name: tr.spec.tunnel_name.clone(),
            tunnel_id: tr.spec.tunnel_id.clone(),
            account_tag: tr.spec.account_tag.clone(),
            tunnel_secret_env: tr.spec.tunnel_secret_env.clone(),
            transport: tr.spec.transport.clone(),
            edge_addrs: Vec::new(),
            ha_connections: tr.spec.ha_connections,
            private_hostnames: tr.spec.private_hostnames.clone(),
        });
    }

    // 2. Compile Gateway API HTTPRoutes.
    for hr in &snapshot.http_routes {
        let policy = policy_map
            .get(&(hr.namespace.clone(), "HTTPRoute".to_string(), hr.name.clone()))
            .copied();

        let endpoints = resolve_endpoints(
            &service_endpoints,
            &hr.namespace,
            &hr.backend_service,
            hr.backend_port,
        );

        compiled.routes.push(build_route_from_policy(
            format!("httproute/{}/{}", hr.namespace, hr.name),
            hr.hostnames.clone(),
            hr.path_prefixes.clone(),
            hr.exact_paths.clone(),
            hr.methods.clone(),
            endpoints,
            &hr.namespace,
            policy,
            &waf_map,
        ));
    }

    // 3. Compile standard Kubernetes Ingress resources.
    for ing in &snapshot.ingresses {
        let ns = ing
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let name = ing
            .metadata
            .name
            .clone()
            .unwrap_or_else(|| "unnamed".to_string());
        let policy = policy_map
            .get(&(ns.clone(), "Ingress".to_string(), name.clone()))
            .copied();

        let Some(spec) = &ing.spec else {
            continue;
        };
        let Some(rules) = &spec.rules else {
            continue;
        };
        for (rule_idx, rule) in rules.iter().enumerate() {
            let Some(host) = &rule.host else {
                continue;
            };
            let Some(http) = &rule.http else {
                continue;
            };
            for (path_idx, http_path) in http.paths.iter().enumerate() {
                let path_str = http_path.path.clone().unwrap_or_else(|| "/".to_string());
                let (svc_name, svc_port) = http_path
                    .backend
                    .service
                    .as_ref()
                    .map(|s| {
                        let port = s
                            .port
                            .as_ref()
                            .and_then(|p| p.number)
                            .unwrap_or(80) as u16;
                        (s.name.clone(), port)
                    })
                    .unwrap_or_else(|| ("unknown".to_string(), 80));

                let endpoints =
                    resolve_endpoints(&service_endpoints, &ns, &svc_name, svc_port);

                let (exact_paths, path_prefixes) = if http_path.path_type == "Exact" {
                    (vec![path_str], vec![])
                } else {
                    (vec![], vec![path_str])
                };

                compiled.routes.push(build_route_from_policy(
                    format!("ingress/{}/{}/r{}p{}", ns, name, rule_idx, path_idx),
                    vec![host.clone()],
                    path_prefixes,
                    exact_paths,
                    vec![],
                    endpoints,
                    &ns,
                    policy,
                    &waf_map,
                ));
            }
        }
    }

    validate_config(&compiled)?;
    Ok(compiled)
}

fn resolve_endpoints(
    service_endpoints: &BTreeMap<(String, String), Vec<String>>,
    namespace: &str,
    service_name: &str,
    port: u16,
) -> Vec<String> {
    if let Some(ips) = service_endpoints.get(&(namespace.to_string(), service_name.to_string())) {
        if !ips.is_empty() {
            return ips
                .iter()
                .map(|ep| {
                    let ip_only = ep.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(ep);
                    format!("{}:{}", ip_only, port)
                })
                .collect();
        }
    }
    // Fallback to ClusterIP DNS name when EndpointSlice is not yet populated.
    vec![format!(
        "{}.{}.svc.cluster.local:{}",
        service_name, namespace, port
    )]
}

#[allow(clippy::too_many_arguments)]
fn build_route_from_policy(
    id: String,
    hosts: Vec<String>,
    path_prefixes: Vec<String>,
    exact_paths: Vec<String>,
    mut methods: Vec<String>,
    endpoints: Vec<String>,
    namespace: &str,
    policy: Option<&EdgePolicy>,
    waf_map: &BTreeMap<(String, String), &WafPolicy>,
) -> RouteConfig {
    // Default fail-closed gate for K8s routes without an explicit EdgePolicy: `InternalOnly`.
    let gate = policy
        .map(|p| p.spec.gate.to_core_gate())
        .unwrap_or(SecurityGate::InternalOnly);

    let require_host_eq_sni = policy.map(|p| p.spec.require_host_eq_sni).unwrap_or(true);
    let deny_paths = policy.map(|p| p.spec.deny_paths.clone()).unwrap_or_default();
    if let Some(p) = policy {
        if !p.spec.allowed_methods.is_empty() {
            methods = p.spec.allowed_methods.clone();
        }
    }

    let waf = policy
        .and_then(|p| p.spec.waf_policy_ref.as_ref())
        .and_then(|ref_name| waf_map.get(&(namespace.to_string(), ref_name.clone())))
        .map(|wp| RouteWafConfig {
            enabled: wp.spec.enabled,
            mode: wp.spec.mode,
            schema: wp.spec.schema.clone(),
        });

    let response_headers = policy
        .map(|p| p.spec.response_headers.clone())
        .unwrap_or_default();

    RouteConfig {
        id,
        hosts,
        path_prefixes,
        exact_paths,
        deny_paths,
        methods,
        gate,
        require_host_eq_sni,
        scrub_identity_headers: true,
        waf,
        swarm: policy.and_then(|p| p.spec.swarm.clone()),
        mcp: policy.and_then(|p| p.spec.mcp.clone()),
        log_policy: policy.and_then(|p| p.spec.log_policy.clone()),
        upstream: Some(UpstreamConfig {
            endpoints,
            mtls: policy.and_then(|p| p.spec.upstream_mtls.clone()),
            override_host: policy.and_then(|p| p.spec.override_host.clone()),
            preserve_original_host_header: policy
                .and_then(|p| p.spec.preserve_original_host_header.clone()),
            keepalive: true,
            flush_immediately: false,
            response_header_timeout_ms: 30_000,
            health: policy.and_then(|p| p.spec.upstream_health.clone()),
        }),
        redirect: None,
        response_headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use veriprox_core::config::{GlobalWafConfig, ListenersConfig, ResourceLimits, TrustConfig};

    use crate::crds::{EdgePolicySpec, K8sSecurityGate, PolicyTargetRef, WafPolicySpec};

    fn base_config() -> ProxyConfig {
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
            observability: veriprox_core::ObservabilityConfig::default(),
            routes: vec![],
        }
    }

    #[test]
    fn compiles_httproute_edgepolicy_wafpolicy_and_live_endpointslices() {
        let ep_slice = EndpointSlice {
            metadata: ObjectMeta {
                name: Some("webhooks-abc".to_string()),
                namespace: Some("apps".to_string()),
                labels: Some(BTreeMap::from([(
                    "kubernetes.io/service-name".to_string(),
                    "webhooks-svc".to_string(),
                )])),
                ..Default::default()
            },
            address_type: "IPv4".to_string(),
            endpoints: vec![
                Endpoint {
                    addresses: vec!["10.42.0.11".to_string()],
                    conditions: Some(EndpointConditions {
                        ready: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Endpoint {
                    addresses: vec!["10.42.0.12".to_string()],
                    conditions: Some(EndpointConditions {
                        ready: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ports: Some(vec![EndpointPort {
                port: Some(8080),
                ..Default::default()
            }]),
        };

        let waf_policy = WafPolicy::new(
            "strict-json",
            WafPolicySpec {
                enabled: true,
                mode: Some(veriprox_core::WafAction::Block),
                schema: None,
            },
        );
        let mut waf_policy = waf_policy;
        waf_policy.metadata.namespace = Some("apps".to_string());

        let mut edge_policy = EdgePolicy::new(
            "hooks-policy",
            EdgePolicySpec {
                target_ref: PolicyTargetRef {
                    kind: "HTTPRoute".to_string(),
                    name: "hooks-route".to_string(),
                },
                gate: K8sSecurityGate {
                    mode: "tunnel_only".to_string(),
                    team_name: None,
                    aud_tags: vec![],
                    require_tunnel: true,
                },
                require_host_eq_sni: true,
                allowed_methods: vec!["POST".to_string()],
                deny_paths: vec!["/webhooks/admin".to_string()],
                upstream_mtls: None,
                override_host: None,
                preserve_original_host_header: None,
                response_headers: BTreeMap::new(),
                waf_policy_ref: Some("strict-json".to_string()),
                swarm: None,
                mcp: None,
                upstream_health: None,
                log_policy: None,
            },
        );
        edge_policy.metadata.namespace = Some("apps".to_string());

        let snap = ClusterSnapshot {
            http_routes: vec![SimpleHttpRoute {
                namespace: "apps".to_string(),
                name: "hooks-route".to_string(),
                hostnames: vec!["hooks.example.com".to_string()],
                path_prefixes: vec!["/webhooks".to_string()],
                exact_paths: vec![],
                methods: vec![],
                backend_service: "webhooks-svc".to_string(),
                backend_port: 8644,
            }],
            ingresses: vec![],
            edge_policies: vec![edge_policy],
            waf_policies: vec![waf_policy],
            tunnel_routes: vec![],
            endpoint_slices: vec![ep_slice],
        };

        let compiled = compile_cluster_snapshot(&base_config(), &snap).unwrap();
        assert_eq!(compiled.routes.len(), 1);
        let r = &compiled.routes[0];
        assert_eq!(r.gate, SecurityGate::TunnelOnly);
        assert_eq!(r.methods, vec!["POST"]);
        // Only ready Pod IP (10.42.0.11:8644) is selected; unready .12 is excluded.
        assert_eq!(r.upstream.as_ref().unwrap().endpoints, vec!["10.42.0.11:8644"]);
    }
}
