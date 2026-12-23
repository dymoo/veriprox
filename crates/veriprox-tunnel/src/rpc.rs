#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum wire frame size for a tunnelrpc message (1 MiB, hard bounded).
pub const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;
/// Wire magic prefix for Cap'n Proto-aligned tunnelrpc stream framing.
pub const CAPNP_SEGMENT_ALIGNMENT: usize = 8;

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum RpcCodecError {
    #[error("frame truncated or incomplete")]
    Incomplete,
    #[error("frame exceeds maximum allowed size ({MAX_RPC_FRAME_BYTES} bytes)")]
    FrameTooLarge,
    #[error("invalid Cap'n Proto segment framing header")]
    InvalidSegmentHeader,
    #[error("payload deserialization failed: {0}")]
    InvalidPayload(String),
}

/// Control-plane & data-plane RPC messages corresponding to Cloudflare's `tunnelrpc.capnp`
/// (`RegistrationServer.registerConnection`, `unregisterConnection`, `updateConfiguration`,
/// plus multiplexed HTTP/TCP data streams).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rpc", rename_all = "snake_case")]
pub enum TunnelRpcMessage {
    RegisterConnection {
        tunnel_id: String,
        account_tag: String,
        auth_token_sha256: String,
        conn_index: u8,
        client_id: String,
        features: Vec<String>,
        private_hostnames: Vec<String>,
    },
    RegisterConnectionResult {
        ok: bool,
        edge_location: String,
        connection_uuid: String,
        error: Option<String>,
    },
    UnregisterConnection {
        connection_uuid: String,
        reason: String,
    },
    UpdateConfiguration {
        version: u64,
        private_hostnames: Vec<String>,
    },
    HeartbeatPing {
        seq: u64,
    },
    HeartbeatPong {
        seq: u64,
    },
    HttpStreamRequest {
        stream_id: u64,
        method: String,
        raw_target: String,
        host: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    HttpStreamResponse {
        stream_id: u64,
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
}

/// Encode a `TunnelRpcMessage` using Cap'n Proto single-segment stream framing:
/// - `[0..4]`: `u32` LE segment_count - 1 (= 0 for 1 segment)
/// - `[4..8]`: `u32` LE segment_length_in_words (each word = 8 bytes)
/// - `[8..12]`: `u32` LE exact payload byte length
/// - `[12..]`: payload bytes zero-padded to an 8-byte Cap'n Proto word boundary.
pub fn encode_capnp_rpc_frame(msg: &TunnelRpcMessage) -> Result<Vec<u8>, RpcCodecError> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| RpcCodecError::InvalidPayload(e.to_string()))?;
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(RpcCodecError::FrameTooLarge);
    }

    let unpadded_segment_bytes = 4 + payload.len();
    let padded_segment_bytes =
        (unpadded_segment_bytes + (CAPNP_SEGMENT_ALIGNMENT - 1)) & !(CAPNP_SEGMENT_ALIGNMENT - 1);
    let words = (padded_segment_bytes / CAPNP_SEGMENT_ALIGNMENT) as u32;

    let mut out = Vec::with_capacity(8 + padded_segment_bytes);
    out.extend_from_slice(&0u32.to_le_bytes()); // 1 segment (count - 1 = 0)
    out.extend_from_slice(&words.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out.resize(8 + padded_segment_bytes, 0);
    Ok(out)
}

/// Decode one Cap'n Proto-framed `TunnelRpcMessage` from `buf`, returning `(consumed, msg)`.
pub fn decode_capnp_rpc_frame(buf: &[u8]) -> Result<(usize, TunnelRpcMessage), RpcCodecError> {
    if buf.len() < 12 {
        return Err(RpcCodecError::Incomplete);
    }
    let seg_count_minus_one = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if seg_count_minus_one != 0 {
        return Err(RpcCodecError::InvalidSegmentHeader);
    }
    let words = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    let segment_bytes = words
        .checked_mul(CAPNP_SEGMENT_ALIGNMENT)
        .ok_or(RpcCodecError::FrameTooLarge)?;
    if segment_bytes < 4 || segment_bytes > MAX_RPC_FRAME_BYTES + 16 {
        return Err(RpcCodecError::FrameTooLarge);
    }
    let total_len = 8 + segment_bytes;
    if buf.len() < total_len {
        return Err(RpcCodecError::Incomplete);
    }
    let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    if payload_len > MAX_RPC_FRAME_BYTES || 4 + payload_len > segment_bytes {
        return Err(RpcCodecError::InvalidSegmentHeader);
    }
    let payload = &buf[12..12 + payload_len];
    let msg: TunnelRpcMessage =
        serde_json::from_slice(payload).map_err(|e| RpcCodecError::InvalidPayload(e.to_string()))?;
    Ok((total_len, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_capnp_aligned_rpc_frame() {
        let msg = TunnelRpcMessage::RegisterConnection {
            tunnel_id: "00000000-0000-0000-0000-000000000001".to_string(),
            account_tag: "acct-example".to_string(),
            auth_token_sha256: "deadbeef".to_string(),
            conn_index: 0,
            client_id: "client-1".to_string(),
            features: vec!["ha_origin".to_string(), "private_hostnames".to_string()],
            private_hostnames: vec!["mcp.internal.example.com".to_string()],
        };
        let wire = encode_capnp_rpc_frame(&msg).unwrap();
        assert_eq!(wire.len() % 8, 0);
        let (consumed, decoded) = decode_capnp_rpc_frame(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, msg);
    }
}
