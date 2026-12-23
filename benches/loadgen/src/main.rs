#![forbid(unsafe_code)]

use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::{Parser, ValueEnum};
use http::{Request, Version};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Proto {
    H1,
    H2,
    H3,
}

#[derive(Parser, Debug)]
#[command(name = "veriprox-loadgen")]
struct Args {
    /// Protocol to benchmark: h1 (HTTP/1.1 keep-alive), h2 (HTTPS HTTP/2), h3 (QUIC HTTP/3).
    #[arg(long, value_enum, default_value = "h1")]
    proto: Proto,

    /// Target socket address (`host:port`).
    #[arg(long)]
    addr: SocketAddr,

    /// HTTP Host / TLS SNI authority.
    #[arg(long, default_value = "app.example.com")]
    host: String,

    /// Request path + optional query.
    #[arg(long, default_value = "/ping")]
    path: String,

    /// Path to PEM CA/cert trusted for TLS (for h2/h3 self-signed tests).
    #[arg(long)]
    ca_cert: Option<String>,

    /// Concurrent worker connections.
    #[arg(long, default_value_t = 32)]
    concurrency: usize,

    /// Benchmark duration in seconds.
    #[arg(long, default_value_t = 5)]
    duration_secs: u64,

    /// Optional PID of target proxy to sample RSS memory (VmRSS in KiB from /proc/<pid>/status).
    #[arg(long)]
    pid: Option<u32>,
}

fn load_client_tls(ca_cert: Option<&str>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_cert {
        let f = File::open(path).expect("open ca_cert");
        let mut r = BufReader::new(f);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut r)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse ca_cert");
        for c in certs {
            roots.add(c).expect("add root cert");
        }
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

fn read_rss_kib(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let deadline = Instant::now() + Duration::from_secs(args.duration_secs);
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));

    let start = Instant::now();
    let mut handles = Vec::with_capacity(args.concurrency);

    match args.proto {
        Proto::H1 => {
            let req_wire = Arc::new(
                format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n",
                    args.path, args.host
                )
                .into_bytes(),
            );
            for _ in 0..args.concurrency {
                let addr = args.addr;
                let req = req_wire.clone();
                let ok = ok_count.clone();
                let err = err_count.clone();
                handles.push(tokio::spawn(async move {
                    let mut lats = Vec::with_capacity(4096);
                    let mut stream = TcpStream::connect(addr).await.ok();
                    if let Some(s) = &stream {
                        let _ = s.set_nodelay(true);
                    }
                    let mut buf = [0u8; 4096];
                    while Instant::now() < deadline {
                        if stream.is_none() {
                            stream = TcpStream::connect(addr).await.ok();
                            if let Some(s) = &stream {
                                let _ = s.set_nodelay(true);
                            }
                        }
                        let Some(s) = stream.as_mut() else {
                            err.fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        };
                        let t0 = Instant::now();
                        if s.write_all(&req).await.is_err() {
                            err.fetch_add(1, Ordering::Relaxed);
                            stream = None;
                            continue;
                        }
                        let mut total = 0usize;
                        let mut expected_total: Option<usize> = None;
                        let mut failed = false;
                        loop {
                            match s.read(&mut buf[total..]).await {
                                Ok(0) | Err(_) => {
                                    failed = true;
                                    break;
                                }
                                Ok(n) => {
                                    total += n;
                                    if expected_total.is_none() {
                                        if let Some(pos) =
                                            buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            let head_end = pos + 4;
                                            let head_str =
                                                std::str::from_utf8(&buf[..pos]).unwrap_or("");
                                            let cl = head_str
                                                .lines()
                                                .find_map(|l| {
                                                    let (k, v) = l.split_once(':')?;
                                                    if k.eq_ignore_ascii_case("content-length") {
                                                        v.trim().parse::<usize>().ok()
                                                    } else {
                                                        None
                                                    }
                                                })
                                                .unwrap_or(0);
                                            expected_total = Some(head_end + cl);
                                        }
                                    }
                                    if let Some(exp) = expected_total {
                                        if total >= exp {
                                            break;
                                        }
                                    }
                                    if total == buf.len() {
                                        break;
                                    }
                                }
                            }
                        }
                        if failed {
                            err.fetch_add(1, Ordering::Relaxed);
                            stream = None;
                        } else {
                            ok.fetch_add(1, Ordering::Relaxed);
                            lats.push(t0.elapsed().as_micros() as u64);
                        }
                    }
                    lats
                }));
            }
        }
        Proto::H2 => {
            let tls_cfg = load_client_tls(args.ca_cert.as_deref(), &[b"h2"]);
            for _ in 0..args.concurrency {
                let addr = args.addr;
                let host = args.host.clone();
                let path = args.path.clone();
                let tls = tls_cfg.clone();
                let ok = ok_count.clone();
                let err = err_count.clone();
                handles.push(tokio::spawn(async move {
                    let mut lats = Vec::with_capacity(2048);
                    let Ok(tcp) = TcpStream::connect(addr).await else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    let _ = tcp.set_nodelay(true);
                    let server_name = ServerName::try_from(host.clone()).expect("sni");
                    let Ok(tls_stream) = TlsConnector::from(tls).connect(server_name, tcp).await
                    else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    let io = TokioIo::new(tls_stream);
                    let Ok((mut sender, conn)) =
                        hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await
                    else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    while Instant::now() < deadline {
                        let t0 = Instant::now();
                        let req = Request::builder()
                            .version(Version::HTTP_2)
                            .uri(format!("https://{}{}", host, path))
                            .body(Empty::<Bytes>::new())
                            .unwrap();
                        match sender.send_request(req).await {
                            Ok(resp) => {
                                let _ = resp.into_body().collect().await;
                                ok.fetch_add(1, Ordering::Relaxed);
                                lats.push(t0.elapsed().as_micros() as u64);
                            }
                            Err(_) => {
                                err.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                    lats
                }));
            }
        }
        Proto::H3 => {
            let tls_cfg = load_client_tls(args.ca_cert.as_deref(), &[b"h3"]);
            let quic_cfg = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from((*tls_cfg).clone())
                    .expect("quic client tls"),
            ));
            for _ in 0..args.concurrency {
                let addr = args.addr;
                let host = args.host.clone();
                let path = args.path.clone();
                let qcfg = quic_cfg.clone();
                let ok = ok_count.clone();
                let err = err_count.clone();
                handles.push(tokio::spawn(async move {
                    let mut lats = Vec::with_capacity(2048);
                    let mut endpoint =
                        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                    endpoint.set_default_client_config(qcfg);
                    let Ok(connecting) = endpoint.connect(addr, &host) else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    let Ok(conn) = connecting.await else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    let Ok((mut driver, mut send_req)) =
                        h3::client::new(h3_quinn::Connection::new(conn)).await
                    else {
                        err.fetch_add(1, Ordering::Relaxed);
                        return lats;
                    };
                    tokio::spawn(async move {
                        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                    });
                    while Instant::now() < deadline {
                        let t0 = Instant::now();
                        let req = Request::builder()
                            .uri(format!("https://{}{}", host, path))
                            .body(())
                            .unwrap();
                        match send_req.send_request(req).await {
                            Ok(mut stream) => {
                                let _ = stream.finish().await;
                                if stream.recv_response().await.is_ok() {
                                    while let Ok(Some(_)) = stream.recv_data().await {}
                                    ok.fetch_add(1, Ordering::Relaxed);
                                    lats.push(t0.elapsed().as_micros() as u64);
                                } else {
                                    err.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(_) => {
                                err.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                    lats
                }));
            }
        }
    }

    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok(mut v) = h.await {
            all_lats.append(&mut v);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    let rss_kib = args.pid.and_then(read_rss_kib);

    all_lats.sort_unstable();
    let pct = |p: f64| -> u64 {
        if all_lats.is_empty() {
            0
        } else {
            let idx = (((all_lats.len() as f64) * p) as usize).min(all_lats.len() - 1);
            all_lats[idx]
        }
    };

    let ok = ok_count.load(Ordering::Relaxed);
    let errs = err_count.load(Ordering::Relaxed);
    let rps = (ok as f64) / elapsed.max(0.001);

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "proto": format!("{:?}", args.proto).to_lowercase(),
            "concurrency": args.concurrency,
            "duration_secs": (elapsed * 100.0).round() / 100.0,
            "requests_ok": ok,
            "requests_err": errs,
            "rps": (rps * 10.0).round() / 10.0,
            "p50_us": pct(0.50),
            "p95_us": pct(0.95),
            "p99_us": pct(0.99),
            "rss_kib": rss_kib,
            "rss_mib": rss_kib.map(|k| ((k as f64 / 1024.0) * 100.0).round() / 100.0),
        }))
        .unwrap()
    );
}
