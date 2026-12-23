#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::Endpoint;
use rustls::pki_types::CertificateDer;
use tokio::sync::{mpsc, oneshot};

use crate::rpc::{decode_capnp_rpc_frame, encode_capnp_rpc_frame, TunnelRpcMessage};

/// Handle to inject simulated Internet HTTP requests into the mock Cloudflare Edge
/// and await the proxied response coming back over the outbound QUIC tunnel.
#[derive(Clone)]
pub struct MockEdgeHandle {
    pub addr: SocketAddr,
    pub cert_der: Vec<u8>,
    req_tx: mpsc::Sender<MockEdgeDispatch>,
}

struct MockEdgeDispatch {
    method: String,
    raw_target: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    resp_tx: oneshot::Sender<MockEdgeResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockEdgeResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MockEdgeHandle {
    pub async fn send_http_request(
        &self,
        method: &str,
        raw_target: &str,
        host: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<MockEdgeResponse, String> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.req_tx
            .send(MockEdgeDispatch {
                method: method.to_string(),
                raw_target: raw_target.to_string(),
                host: host.to_string(),
                headers,
                body,
                resp_tx,
            })
            .await
            .map_err(|_| "mock edge shut down".to_string())?;
        resp_rx
            .await
            .map_err(|_| "mock edge response channel dropped".to_string())
    }
}

/// Spawn a deterministic local QUIC mock Cloudflare Edge server on `127.0.0.1:0`
/// for offline end-to-end testing of native Cloudflare Tunnel registration and proxying.
pub async fn spawn_mock_cf_edge(
    expected_tunnel_id: String,
) -> Result<(MockEdgeHandle, tokio::task::JoinHandle<()>), String> {
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "edge.mock.veriprox.test".to_string(),
    ])
    .map_err(|e| e.to_string())?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
    .map_err(|e| e.to_string())?;
    tls_cfg.alpn_protocols = vec![b"argotunnel".to_vec()];

    let quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).map_err(|e| e.to_string())?,
    ));

    let endpoint = Endpoint::server(quic_server_cfg, "127.0.0.1:0".parse().unwrap())
        .map_err(|e| e.to_string())?;
    let addr = endpoint.local_addr().map_err(|e| e.to_string())?;

    let (req_tx, mut req_rx) = mpsc::channel::<MockEdgeDispatch>(64);

    let handle = MockEdgeHandle {
        addr,
        cert_der,
        req_tx,
    };

    let task = tokio::spawn(async move {
        if let Some(incoming) = endpoint.accept().await {
            let Ok(conn) = incoming.await else {
                return;
            };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return;
            };

            // Read RegisterConnection RPC.
            let Some(reg_msg) = read_one_rpc(&mut recv).await else {
                return;
            };
            let ok = matches!(
                &reg_msg,
                TunnelRpcMessage::RegisterConnection { tunnel_id, .. }
                if tunnel_id == &expected_tunnel_id
            );
            let reply = TunnelRpcMessage::RegisterConnectionResult {
                ok,
                edge_location: "MOCK-LHR".to_string(),
                connection_uuid: uuid::Uuid::new_v4().to_string(),
                error: if ok {
                    None
                } else {
                    Some("invalid_tunnel_id".to_string())
                },
            };
            if let Ok(wire) = encode_capnp_rpc_frame(&reply) {
                let _ = send.write_all(&wire).await;
            }
            if !ok {
                return;
            }

            let mut next_stream_id = 1u64;
            while let Some(dispatch) = req_rx.recv().await {
                let sid = next_stream_id;
                next_stream_id += 1;
                let rpc_req = TunnelRpcMessage::HttpStreamRequest {
                    stream_id: sid,
                    method: dispatch.method,
                    raw_target: dispatch.raw_target,
                    host: dispatch.host,
                    headers: dispatch.headers,
                    body: dispatch.body,
                };
                let Ok(wire) = encode_capnp_rpc_frame(&rpc_req) else {
                    continue;
                };
                if send.write_all(&wire).await.is_err() {
                    break;
                }
                if let Some(TunnelRpcMessage::HttpStreamResponse {
                    status,
                    headers,
                    body,
                    ..
                }) = read_one_rpc(&mut recv).await
                {
                    let _ = dispatch.resp_tx.send(MockEdgeResponse {
                        status,
                        headers,
                        body,
                    });
                }
            }
        }
    });

    Ok((handle, task))
}

pub(crate) async fn read_one_rpc(recv: &mut quinn::RecvStream) -> Option<TunnelRpcMessage> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 4096];
    loop {
        match decode_capnp_rpc_frame(&buf) {
            Ok((_consumed, msg)) => return Some(msg),
            Err(crate::rpc::RpcCodecError::Incomplete) => {
                let Some(n) = recv.read(&mut tmp).await.ok()? else {
                    return None;
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(_) => return None,
        }
    }
}
