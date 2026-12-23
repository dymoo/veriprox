#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use k8s_openapi::api::networking::v1::Ingress;
use kube::api::{Api, ListParams};
use kube::Client;
use tracing::{error, info, warn};
use veriprox_core::ProxyConfig;

use crate::compiler::{compile_cluster_snapshot, ClusterSnapshot};
use crate::crds::{EdgePolicy, TunnelRoute, WafPolicy};

/// Run the Kubernetes reconciliation loop watching `Ingress`, `EndpointSlice`,
/// `EdgePolicy`, `WafPolicy`, and `TunnelRoute` and atomically swapping the live
/// `ArcSwap<ProxyConfig>` with automatic rollback (keep last known good) on invalid state.
pub async fn run_k8s_controller(
    base_config: ProxyConfig,
    live_config: Arc<ArcSwap<ProxyConfig>>,
    reconcile_interval: Duration,
) -> Result<(), String> {
    let client = Client::try_default()
        .await
        .map_err(|e| format!("failed to initialize kube client: {}", e))?;

    info!("veriprox Kubernetes controller started (Ingress + EndpointSlice + veriprox.io CRDs)");

    loop {
        match fetch_snapshot(&client).await {
            Ok(snapshot) => match compile_cluster_snapshot(&base_config, &snapshot) {
                Ok(new_cfg) => {
                    let route_count = new_cfg.routes.len();
                    let tunnel_count = new_cfg.tunnels.len();
                    live_config.store(Arc::new(new_cfg));
                    info!(
                        routes = route_count,
                        tunnels = tunnel_count,
                        "reconciled Kubernetes state atomically into veriprox-core"
                    );
                }
                Err(errs) => {
                    warn!(
                        error_count = errs.len(),
                        "reconciled K8s config failed strict validation; retaining last known good config"
                    );
                }
            },
            Err(err) => {
                error!(error = %err, "failed to list Kubernetes resources during reconciliation");
            }
        }
        tokio::time::sleep(reconcile_interval).await;
    }
}

async fn fetch_snapshot(client: &Client) -> Result<ClusterSnapshot, String> {
    let lp = ListParams::default();

    let ingresses = Api::<Ingress>::all(client.clone())
        .list(&lp)
        .await
        .map_err(|e| format!("list Ingress: {}", e))?
        .items;

    let endpoint_slices = Api::<EndpointSlice>::all(client.clone())
        .list(&lp)
        .await
        .map_err(|e| format!("list EndpointSlice: {}", e))?
        .items;

    let edge_policies = Api::<EdgePolicy>::all(client.clone())
        .list(&lp)
        .await
        .map(|l| l.items)
        .unwrap_or_default();

    let waf_policies = Api::<WafPolicy>::all(client.clone())
        .list(&lp)
        .await
        .map(|l| l.items)
        .unwrap_or_default();

    let tunnel_routes = Api::<TunnelRoute>::all(client.clone())
        .list(&lp)
        .await
        .map(|l| l.items)
        .unwrap_or_default();

    Ok(ClusterSnapshot {
        http_routes: Vec::new(),
        ingresses,
        edge_policies,
        waf_policies,
        tunnel_routes,
        endpoint_slices,
    })
}
