#![forbid(unsafe_code)]

//! `veriprox-tunnel`: Native Cloudflare Tunnel QUIC/tunnelrpc connector,
//! fail-closed Cloudflare Access JWT verifier, and deterministic mock edge server.

pub mod access_jwt;
pub mod client;
pub mod mock_edge;
pub mod protocol;
pub mod rpc;

pub use access_jwt::{AccessJwtError, AccessJwtVerifier, JwkEntry, JwksDocument};
pub use client::run_quic_tunnel_connector;
pub use mock_edge::{spawn_mock_cf_edge, MockEdgeHandle, MockEdgeResponse};
pub use protocol::{TunnelAction, TunnelSession, TunnelState};
pub use rpc::{decode_capnp_rpc_frame, encode_capnp_rpc_frame, RpcCodecError, TunnelRpcMessage};
