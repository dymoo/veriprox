#![forbid(unsafe_code)]

//! `veriprox-k8s`: Day-1 Kubernetes Ingress/Gateway/EndpointSlice & CRD controller.

pub mod compiler;
pub mod controller;
pub mod crds;

pub use compiler::{compile_cluster_snapshot, ClusterSnapshot, SimpleHttpRoute};
pub use controller::run_k8s_controller;
pub use crds::{
    render_crds_yaml, EdgePolicy, EdgePolicySpec, PolicyTargetRef, TunnelRoute, TunnelRouteSpec,
    WafPolicy, WafPolicySpec,
};
