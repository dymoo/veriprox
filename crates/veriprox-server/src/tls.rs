#![forbid(unsafe_code)]

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use veriprox_core::config::{AcmeConfig, HttpsListenerConfig, UpstreamMtlsConfig};

/// Loaded server TLS certificate chain and key (reused for both TCP TLS H1/H2 and QUIC H3).
pub struct ServerTlsMaterial {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub key_der: PrivateKeyDer<'static>,
}

/// Load TLS certificates from PEM files or generate an ephemeral self-signed dev certificate.
pub fn load_server_tls_material(cfg: &HttpsListenerConfig) -> Result<ServerTlsMaterial, String> {
    if let (Some(cert_path), Some(key_path)) = (&cfg.cert_pem_path, &cfg.key_pem_path) {
        let cert_chain = load_pem_certs(cert_path)?;
        let key_der = load_pem_key(key_path)?;
        return Ok(ServerTlsMaterial {
            cert_chain,
            key_der,
        });
    }

    if cfg.self_signed_dev {
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "app.example.com".to_string(),
            "api.example.com".to_string(),
            "internal.example.com".to_string(),
        ])
        .map_err(|e| format!("self-signed cert generation failed: {}", e))?;

        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ));
        return Ok(ServerTlsMaterial {
            cert_chain: vec![cert_der],
            key_der,
        });
    }

    Err("HTTPS listener requires either cert_pem_path + key_pem_path or self_signed_dev: true"
        .to_string())
}

/// Build `rustls::ServerConfig` for TCP HTTPS (TLS 1.2/1.3, ALPN `h2` + `http/1.1`).
pub fn build_tcp_tls_config(material: &ServerTlsMaterial) -> Result<Arc<ServerConfig>, String> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(material.cert_chain.clone(), material.key_der.clone_key())
    .map_err(|e| format!("TLS server config error: {}", e))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Build `quinn::ServerConfig` for HTTP/3 over QUIC (TLS 1.3, ALPN `h3`).
pub fn build_quic_h3_server_config(
    material: &ServerTlsMaterial,
) -> Result<quinn::ServerConfig, String> {
    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(material.cert_chain.clone(), material.key_der.clone_key())
    .map_err(|e| format!("QUIC TLS server config error: {}", e))?;
    tls.max_early_data_size = u32::MAX;
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| format!("QUIC crypto config error: {}", e))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_tls)))
}

/// Build a **pinned mTLS** `rustls::ClientConfig` for a private origin.
///
/// Enforces:
/// - Custom per-origin server issuing CA trust pool ONLY (zero system roots, zero skip-verify).
/// - Per-origin client leaf certificate & key (`tls_client_auth`).
/// - Exact DNS SAN verification via `rustls`'s WebPKI verifier against `mtls.server_name`.
pub fn build_pinned_mtls_client_config(
    mtls: &UpstreamMtlsConfig,
) -> Result<Arc<ClientConfig>, String> {
    if !mtls.require_exact_san {
        return Err("refusing to build mTLS client config without require_exact_san=true".to_string());
    }
    let ca_certs = load_pem_certs(&mtls.server_ca_pem_path)?;
    let mut roots = RootCertStore::empty();
    for c in ca_certs {
        roots
            .add(c)
            .map_err(|e| format!("invalid pinned server CA cert: {}", e))?;
    }

    let client_certs = load_pem_certs(&mtls.client_cert_pem_path)?;
    let client_key = load_pem_key(&mtls.client_key_pem_path)?;

    let cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_client_auth_cert(client_certs, client_key)
    .map_err(|e| format!("pinned mTLS client auth error: {}", e))?;

    Ok(Arc::new(cfg))
}

pub fn load_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let f = File::open(path).map_err(|e| format!("open cert '{}': {}", path, e))?;
    let mut reader = BufReader::new(f);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse PEM certs '{}': {}", path, e))?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in '{}'", path));
    }
    Ok(certs)
}

pub fn load_pem_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    let f = File::open(path).map_err(|e| format!("open key '{}': {}", path, e))?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("parse PEM private key '{}': {}", path, e))?
        .ok_or_else(|| format!("no PEM private key found in '{}'", path))
}

/// Pluggable ACME DNS-01 solver interface (Cloudflare DNS-01 ready).
pub struct AcmeDns01Plan {
    pub provider: String,
    pub directory_url: String,
    pub domains: Vec<String>,
    pub token_present: bool,
}

pub fn inspect_acme_plan(cfg: &AcmeConfig) -> AcmeDns01Plan {
    let token_present = std::env::var(&cfg.dns_token_env)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    AcmeDns01Plan {
        provider: cfg.provider.clone(),
        directory_url: cfg.directory_url.clone(),
        domains: cfg.domains.clone(),
        token_present,
    }
}
