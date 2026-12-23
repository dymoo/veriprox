#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();

    if args.get(1).map(String::as_str) == Some("--gen-cert") {
        let cert_path = &args[2];
        let key_path = &args[3];
        let cert = rcgen::generate_simple_self_signed(vec![
            "app.example.com".to_string(),
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("generate self-signed cert");
        std::fs::write(cert_path, cert.cert.pem()).expect("write cert");
        std::fs::write(key_path, cert.key_pair.serialize_pem()).expect("write key");
        return;
    }

    let addr: SocketAddr = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("127.0.0.1:19000")
        .parse()
        .expect("valid bind addr");

    let listener = TcpListener::bind(addr).await.expect("bind bench upstream");
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // Count complete HTTP/1.1 requests in buffer (typically 1 per read).
                        let mut count = 0usize;
                        let mut i = 0usize;
                        while i + 3 < n {
                            if &buf[i..i + 4] == b"\r\n\r\n" {
                                count += 1;
                                i += 4;
                            } else {
                                i += 1;
                            }
                        }
                        if count == 0 {
                            count = 1;
                        }
                        for _ in 0..count {
                            if sock.write_all(RESPONSE).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
    }
}
