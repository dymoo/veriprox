#![forbid(unsafe_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::Endpoint;
use rustls::pki_types::CertificateDer;

use crate::protocol::{TunnelAction, TunnelSession};
use crate::rpc::{decode_capnp_rpc_frame, encode_capnp_rpc_frame, RpcCodecError, TunnelRpcMessage};

/// Outbound-only native QUIC Cloudflare Tunnel connector.
///
/// Establishes a QUIC connection with ALPN `argotunnel` to either a Cloudflare edge
/// endpoint or a local `MockCfEdge`, runs `RegisterConnection`, and bridges every
/// incoming tunneled HTTP request directly into `handler` (no loopback hop!).
pub async fn run_quic_tunnel_connector<F, Fut>(
    edge_addr: SocketAddr,
    edge_sni: &str,
    custom_root_ca_der: Option<Vec<u8>>,
    mut session: TunnelSession,
    handler: F,
) -> Result<(), String>
where
    F: Fn(u64, String, String, String, Vec<(String, String)>, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send,
{
    let mut roots = rustls::RootCertStore::empty();
    if let Some(der) = custom_root_ca_der {
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| format!("invalid custom root cert: {}", e))?;
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"argotunnel".to_vec()];

    let quic_client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).map_err(|e| e.to_string())?,
    ));

    let mut endpoint =
        Endpoint::client("0.0.0.0:0".parse().unwrap()).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(quic_client_cfg);

    let conn = endpoint
        .connect(edge_addr, edge_sni)
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| format!("QUIC tunnel connect failed: {}", e))?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("QUIC control stream open failed: {}", e))?;

    for action in session.on_transport_connected() {
        if let TunnelAction::SendRpc(msg) = action {
            let wire = encode_capnp_rpc_frame(&msg).map_err(|e| e.to_string())?;
            send.write_all(&wire)
                .await
                .map_err(|e| format!("write register RPC failed: {}", e))?;
        }
    }

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    loop {
        match decode_capnp_rpc_frame(&buf) {
            Ok((consumed, msg)) => {
                buf.drain(..consumed);
                for action in session.on_rpc_message(msg) {
                    match action {
                        TunnelAction::SendRpc(reply) => {
                            let wire = encode_capnp_rpc_frame(&reply).map_err(|e| e.to_string())?;
                            send.write_all(&wire).await.map_err(|e| e.to_string())?;
                        }
                        TunnelAction::DispatchHttpRequest {
                            stream_id,
                            method,
                            raw_target,
                            host,
                            headers,
                            body,
                        } => {
                            let (status, resp_headers, resp_body) =
                                handler(stream_id, method, raw_target, host, headers, body).await;
                            let resp = TunnelRpcMessage::HttpStreamResponse {
                                stream_id,
                                status,
                                headers: resp_headers,
                                body: resp_body,
                            };
                            let wire = encode_capnp_rpc_frame(&resp).map_err(|e| e.to_string())?;
                            send.write_all(&wire).await.map_err(|e| e.to_string())?;
                        }
                        TunnelAction::CloseTransport { reason } => {
                            conn.close(0u32.into(), reason.as_bytes());
                            return Ok(());
                        }
                    }
                }
            }
            Err(RpcCodecError::Incomplete) => {
                match recv.read(&mut tmp).await.map_err(|e| e.to_string())? {
                    None => return Ok(()),
                    Some(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            Err(err) => {
                return Err(format!("tunnel RPC decode error: {}", err));
            }
        }
    }
}
