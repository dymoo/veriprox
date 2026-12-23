#![forbid(unsafe_code)]

//! `veriprox-core`: Zero-`unsafe`, pure Sans-IO reverse proxy core.
//!
//! Designed for deterministic testing, cache-friendly linear-time (`O(n)`) execution,
//! anti-agent-swarm defense, TLS/HTTP client profiling, and direct 1:1 correspondence
//! with the Lean 4 formal verification proofs in `proofs/`.

pub mod canonical;
pub mod config;
pub mod fingerprint;
pub mod http1;
pub mod router;
pub mod security;
pub mod state_machine;
pub mod waf;

pub use canonical::{canonicalize_target, CanonicalError, CanonicalTarget};
pub use config::{
    config_json_schema, validate_config, McpPolicyConfig, ObservabilityConfig, ProxyConfig,
    SwarmPolicyConfig, ValidationError, WafAction,
};
pub use fingerprint::{
    parse_tls_client_hello_ja4, profile_http_client, ClientClass, ClientProfile, TlsClientProfile,
};
pub use http1::{parse_http1_head, ChunkedDecoder, Framing, Header, ParseError, ParsedHttp1Head};
pub use router::{explain_route, match_route, RouteExplain, RouteMatchOutcome};
pub use security::{
    build_redacted_log, check_host_eq_sni, evaluate_security_gate,
    is_identity_or_forwarding_header, normalize_host, scrub_identity_headers, GateDecision,
    RedactedLogRecord, TransportMeta, VerifiedAccessIdentity,
};
pub use state_machine::{Action, ConnPhase, ConnState, Event, ForwardRequest, UpstreamBinding};
pub use waf::swarm::SwarmVerdict;
pub use waf::{WafDecision, WafEngine, WafSignal};
