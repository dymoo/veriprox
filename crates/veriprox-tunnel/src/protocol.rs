#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::rpc::TunnelRpcMessage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelState {
    Disconnected,
    AwaitingRegistration {
        conn_index: u8,
        client_id: String,
    },
    Registered {
        conn_index: u8,
        edge_location: String,
        connection_uuid: String,
        config_version: u64,
    },
    Draining {
        connection_uuid: String,
    },
    Closed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelAction {
    SendRpc(TunnelRpcMessage),
    DispatchHttpRequest {
        stream_id: u64,
        method: String,
        raw_target: String,
        host: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    CloseTransport {
        reason: String,
    },
}

/// Pure Sans-IO state machine for an outbound Cloudflare Tunnel edge connector.
#[derive(Debug, Clone)]
pub struct TunnelSession {
    pub tunnel_id: String,
    pub account_tag: String,
    pub auth_token_sha256: String,
    pub conn_index: u8,
    pub client_id: String,
    pub state: TunnelState,
    pub private_hostnames: BTreeSet<String>,
    pub next_heartbeat_seq: u64,
}

impl TunnelSession {
    pub fn new(
        tunnel_id: String,
        account_tag: String,
        tunnel_secret: &str,
        conn_index: u8,
        client_id: String,
        private_hostnames: Vec<String>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(tunnel_id.as_bytes());
        hasher.update(b":");
        hasher.update(tunnel_secret.as_bytes());
        let auth_token_sha256 = format!("{:x}", hasher.finalize());

        Self {
            tunnel_id,
            account_tag,
            auth_token_sha256,
            conn_index,
            client_id,
            state: TunnelState::Disconnected,
            private_hostnames: private_hostnames
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            next_heartbeat_seq: 1,
        }
    }

    pub fn is_registered(&self) -> bool {
        matches!(self.state, TunnelState::Registered { .. })
    }

    /// Initiate outbound `RegisterConnection` RPC upon QUIC/H2 transport connect.
    pub fn on_transport_connected(&mut self) -> Vec<TunnelAction> {
        self.state = TunnelState::AwaitingRegistration {
            conn_index: self.conn_index,
            client_id: self.client_id.clone(),
        };
        vec![TunnelAction::SendRpc(TunnelRpcMessage::RegisterConnection {
            tunnel_id: self.tunnel_id.clone(),
            account_tag: self.account_tag.clone(),
            auth_token_sha256: self.auth_token_sha256.clone(),
            conn_index: self.conn_index,
            client_id: self.client_id.clone(),
            features: vec![
                "serialized_headers".to_string(),
                "quick_reconnects".to_string(),
                "private_hostnames".to_string(),
            ],
            private_hostnames: self.private_hostnames.iter().cloned().collect(),
        })]
    }

    /// Trigger a heartbeat ping while registered.
    pub fn on_heartbeat_tick(&mut self) -> Vec<TunnelAction> {
        if !self.is_registered() {
            return Vec::new();
        }
        let seq = self.next_heartbeat_seq;
        self.next_heartbeat_seq = self.next_heartbeat_seq.saturating_add(1);
        vec![TunnelAction::SendRpc(TunnelRpcMessage::HeartbeatPing { seq })]
    }

    /// Gracefully unregister and drain the tunnel connection.
    pub fn initiate_drain(&mut self, reason: &str) -> Vec<TunnelAction> {
        if let TunnelState::Registered {
            connection_uuid, ..
        } = &self.state
        {
            let uuid = connection_uuid.clone();
            self.state = TunnelState::Draining {
                connection_uuid: uuid.clone(),
            };
            vec![
                TunnelAction::SendRpc(TunnelRpcMessage::UnregisterConnection {
                    connection_uuid: uuid,
                    reason: reason.to_string(),
                }),
                TunnelAction::CloseTransport {
                    reason: reason.to_string(),
                },
            ]
        } else {
            self.state = TunnelState::Closed {
                reason: reason.to_string(),
            };
            vec![TunnelAction::CloseTransport {
                reason: reason.to_string(),
            }]
        }
    }

    /// Process an inbound RPC frame from the Cloudflare edge.
    pub fn on_rpc_message(&mut self, msg: TunnelRpcMessage) -> Vec<TunnelAction> {
        match msg {
            TunnelRpcMessage::RegisterConnectionResult {
                ok,
                edge_location,
                connection_uuid,
                error,
            } => {
                if ok {
                    self.state = TunnelState::Registered {
                        conn_index: self.conn_index,
                        edge_location,
                        connection_uuid,
                        config_version: 0,
                    };
                    Vec::new()
                } else {
                    let reason = error.unwrap_or_else(|| "registration_rejected".to_string());
                    self.state = TunnelState::Closed {
                        reason: reason.clone(),
                    };
                    vec![TunnelAction::CloseTransport { reason }]
                }
            }
            TunnelRpcMessage::UpdateConfiguration {
                version,
                private_hostnames,
            } => {
                self.private_hostnames = private_hostnames
                    .into_iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect();
                if let TunnelState::Registered {
                    config_version, ..
                } = &mut self.state
                {
                    *config_version = version;
                }
                Vec::new()
            }
            TunnelRpcMessage::HeartbeatPing { seq } => {
                vec![TunnelAction::SendRpc(TunnelRpcMessage::HeartbeatPong { seq })]
            }
            TunnelRpcMessage::HeartbeatPong { .. } => Vec::new(),
            TunnelRpcMessage::HttpStreamRequest {
                stream_id,
                method,
                raw_target,
                host,
                headers,
                body,
            } => {
                if !self.is_registered() {
                    return vec![TunnelAction::CloseTransport {
                        reason: "data_stream_before_registration".to_string(),
                    }];
                }
                vec![TunnelAction::DispatchHttpRequest {
                    stream_id,
                    method,
                    raw_target,
                    host,
                    headers,
                    body,
                }]
            }
            TunnelRpcMessage::UnregisterConnection { reason, .. } => {
                self.state = TunnelState::Closed {
                    reason: reason.clone(),
                };
                vec![TunnelAction::CloseTransport { reason }]
            }
            TunnelRpcMessage::RegisterConnection { .. }
            | TunnelRpcMessage::HttpStreamResponse { .. } => Vec::new(),
        }
    }
}
