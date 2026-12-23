#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::http1::Header;

/// High-level client classification derived from TLS JA4 + HTTP JA4H behavioral signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientClass {
    BrowserModern,
    ApiClientCurl,
    PythonAgent,
    NodeAgent,
    GoClient,
    HeadlessAutomation,
    /// Claims a modern browser User-Agent but lacks browser TLS/ALPN/Sec-Fetch traits
    /// (strong signal of a scraping or unrestricted agent swarm spoofing a browser UA).
    SpoofedBrowserUa,
    Unknown,
}

impl ClientClass {
    pub fn as_label(self) -> &'static str {
        match self {
            ClientClass::BrowserModern => "browser_modern",
            ClientClass::ApiClientCurl => "api_client_curl",
            ClientClass::PythonAgent => "python_agent",
            ClientClass::NodeAgent => "node_agent",
            ClientClass::GoClient => "go_client",
            ClientClass::HeadlessAutomation => "headless_automation",
            ClientClass::SpoofedBrowserUa => "spoofed_browser_ua",
            ClientClass::Unknown => "unknown",
        }
    }
}

/// Parsed TLS ClientHello JA4 metadata (zero-`unsafe`, single-pass bounded parser).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsClientProfile {
    /// JA4-style fingerprint string: `<proto><ver><sni><ciphers:02><exts:02><alpn>_<c_hash>_<e_hash>`.
    pub ja4: String,
    pub tls_version: String,
    pub has_sni: bool,
    pub cipher_count: usize,
    pub extension_count: usize,
    pub first_alpn: Option<String>,
    pub has_grease: bool,
}

/// Combined TLS + HTTP client profile attached to requests and exported to logs/Prometheus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProfile {
    pub ja4: Option<String>,
    pub ja4h: String,
    pub class: ClientClass,
    pub ua_tls_mismatch: bool,
    pub suspicion_score: u32,
}

fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}

fn fnv1a_48_hex(values: &[u16]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for &v in values {
        for b in v.to_be_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    format!("{:012x}", h & 0x0000_ffff_ffff_ffff)
}

fn fnv1a_str_48_hex(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for p in parts {
        for &b in p.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0x2c; // ','
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:012x}", h & 0x0000_ffff_ffff_ffff)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    if *pos + 2 > buf.len() {
        return None;
    }
    let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Some(v)
}

/// Parse a raw TLS ClientHello record (peeked from a TCP socket prior to `rustls` handshake)
/// and compute a deterministic JA4-style fingerprint in strictly linear time `O(n)`.
pub fn parse_tls_client_hello_ja4(record: &[u8]) -> Option<TlsClientProfile> {
    // TLS record header: type=0x16 (Handshake), version(2), length(2)
    if record.len() < 48 || record[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let payload_end = (5 + rec_len).min(record.len());
    let hs = &record[5..payload_end];
    // Handshake type 0x01 = ClientHello, 3-byte length
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }

    let mut pos = 4usize; // skip type(1) + len(3)
    let legacy_ver = read_u16(hs, &mut pos)?;
    pos += 32; // skip ClientHello random
    if pos >= hs.len() {
        return None;
    }
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;

    let cipher_bytes = read_u16(hs, &mut pos)? as usize;
    if pos + cipher_bytes > hs.len() || cipher_bytes % 2 != 0 {
        return None;
    }
    let mut ciphers = Vec::with_capacity(cipher_bytes / 2);
    let mut has_grease = false;
    let cipher_end = pos + cipher_bytes;
    while pos < cipher_end {
        let c = read_u16(hs, &mut pos)?;
        if is_grease(c) {
            has_grease = true;
        } else {
            ciphers.push(c);
        }
    }

    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    let mut extensions = Vec::new();
    let mut has_sni = false;
    let mut first_alpn: Option<String> = None;
    let mut negotiated_ver = legacy_ver;

    if pos + 2 <= hs.len() {
        let ext_total = read_u16(hs, &mut pos)? as usize;
        let ext_end = (pos + ext_total).min(hs.len());
        while pos + 4 <= ext_end {
            let ext_type = read_u16(hs, &mut pos)?;
            let ext_len = read_u16(hs, &mut pos)? as usize;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &hs[pos..pos + ext_len];
            pos += ext_len;

            if is_grease(ext_type) {
                has_grease = true;
                continue;
            }
            match ext_type {
                0x0000 => {
                    has_sni = true;
                }
                0x0010 => {
                    // ALPN extension: 2-byte list len, then 1-byte len + proto bytes
                    if ext_data.len() >= 3 {
                        let first_len = ext_data[2] as usize;
                        if 3 + first_len <= ext_data.len() {
                            if let Ok(s) = std::str::from_utf8(&ext_data[3..3 + first_len]) {
                                first_alpn = Some(s.to_string());
                            }
                        }
                    }
                    extensions.push(ext_type);
                }
                0x002b => {
                    // supported_versions: 1-byte list len, then u16 versions
                    if !ext_data.is_empty() {
                        let list_len = (ext_data[0] as usize).min(ext_data.len() - 1);
                        let mut vp = 1usize;
                        let mut max_v = 0u16;
                        while vp + 2 <= 1 + list_len {
                            let v = u16::from_be_bytes([ext_data[vp], ext_data[vp + 1]]);
                            vp += 2;
                            if !is_grease(v) && v > max_v {
                                max_v = v;
                            }
                        }
                        if max_v != 0 {
                            negotiated_ver = max_v;
                        }
                    }
                    extensions.push(ext_type);
                }
                _ => {
                    extensions.push(ext_type);
                }
            }
        }
    }

    let ver_str = match negotiated_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };

    let alpn_code = match first_alpn.as_deref() {
        Some(a) if a.len() >= 2 => {
            let b = a.as_bytes();
            format!("{}{}", b[0] as char, b[b.len() - 1] as char)
        }
        Some(a) if a.len() == 1 => format!("{}{}", a, a),
        _ => "00".to_string(),
    };

    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let mut sorted_exts = extensions.clone();
    sorted_exts.sort_unstable();

    let sni_char = if has_sni { 'd' } else { 'i' };
    let ja4 = format!(
        "t{}{}{:02}{:02}{}_{}_{}",
        ver_str,
        sni_char,
        ciphers.len().min(99),
        extensions.len().min(99),
        alpn_code,
        fnv1a_48_hex(&sorted_ciphers),
        fnv1a_48_hex(&sorted_exts),
    );

    Some(TlsClientProfile {
        ja4,
        tls_version: format!("TLS1.{}", &ver_str[1..]),
        has_sni,
        cipher_count: ciphers.len(),
        extension_count: extensions.len(),
        first_alpn,
        has_grease,
    })
}

/// Profile an HTTP client (JA4H header-order fingerprint + User-Agent / TLS consistency).
///
/// Identifies browsers, curl, Python/Node/Go agent frameworks, headless automation,
/// and **browser-UA spoofing** (claiming Chrome/Firefox/Safari while lacking browser
/// `Sec-Fetch-*` / `Accept-Language` / TLS GREASE traits).
pub fn profile_http_client(
    method: &str,
    proto_ver: &str,
    headers: &[Header],
    tls: Option<&TlsClientProfile>,
) -> ClientProfile {
    let m2: String = method
        .to_ascii_lowercase()
        .chars()
        .take(2)
        .collect();
    let v2 = match proto_ver {
        "HTTP/3" | "h3" => "30",
        "HTTP/2" | "HTTP/2.0" | "h2" => "20",
        "HTTP/1.1" | "h1" => "11",
        _ => "10",
    };

    let mut has_cookie = false;
    let mut has_referer = false;
    let mut has_sec_fetch = false;
    let mut has_sec_ch_ua = false;
    let mut has_accept_lang = false;
    let mut ua = "";
    let mut order_names: Vec<&str> = Vec::with_capacity(headers.len().min(32));

    for h in headers {
        let ln = h.lower_name.as_str();
        match ln {
            "cookie" => has_cookie = true,
            "referer" => has_referer = true,
            "user-agent" => ua = h.value.as_str(),
            "accept-language" => has_accept_lang = true,
            "sec-ch-ua" => has_sec_ch_ua = true,
            _ => {
                if ln.starts_with("sec-fetch-") {
                    has_sec_fetch = true;
                }
            }
        }
        if order_names.len() < 32 && ln != "cookie" && ln != "referer" {
            order_names.push(ln);
        }
    }

    let ja4h = format!(
        "{}{}{}{}{:02}_{}",
        m2,
        v2,
        if has_cookie { 'c' } else { 'n' },
        if has_referer { 'r' } else { 'n' },
        order_names.len().min(99),
        fnv1a_str_48_hex(&order_names),
    );

    let ua_lower = ua.to_ascii_lowercase();
    let claims_browser = ua_lower.contains("mozilla/5.0")
        && (ua_lower.contains("chrome/")
            || ua_lower.contains("firefox/")
            || ua_lower.contains("safari/"));

    let mut ua_tls_mismatch = false;
    let mut suspicion_score = 0u32;

    let class = if ua_lower.contains("headlesschrome")
        || ua_lower.contains("playwright")
        || ua_lower.contains("puppeteer")
        || ua_lower.contains("selenium")
    {
        suspicion_score = 20;
        ClientClass::HeadlessAutomation
    } else if ua_lower.starts_with("curl/") {
        ClientClass::ApiClientCurl
    } else if ua_lower.contains("python-httpx")
        || ua_lower.contains("python-requests")
        || ua_lower.contains("aiohttp")
        || ua_lower.contains("python-urllib")
    {
        ClientClass::PythonAgent
    } else if ua_lower.contains("undici")
        || ua_lower.contains("node-fetch")
        || ua_lower.contains("axios/")
        || ua_lower.contains("node")
    {
        ClientClass::NodeAgent
    } else if ua_lower.contains("go-http-client") {
        ClientClass::GoClient
    } else if claims_browser {
        // Check for browser UA spoofing:
        // Modern browsers sending HTTPS/H2/H3 virtually always send Sec-Fetch-* or Accept-Language,
        // and Chrome/Safari TLS ClientHello includes GREASE / h2 ALPN.
        let tls_looks_non_browser = tls
            .map(|t| !t.has_grease && t.first_alpn.as_deref() != Some("h2") && t.cipher_count < 8)
            .unwrap_or(false);
        let missing_browser_headers = !has_sec_fetch && !has_sec_ch_ua && !has_accept_lang;
        if tls_looks_non_browser || missing_browser_headers {
            ua_tls_mismatch = true;
            suspicion_score = 35;
            ClientClass::SpoofedBrowserUa
        } else {
            ClientClass::BrowserModern
        }
    } else {
        ClientClass::Unknown
    };

    ClientProfile {
        ja4: tls.map(|t| t.ja4.clone()),
        ja4h,
        class,
        ua_tls_mismatch,
        suspicion_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_tls13_client_hello_ja4() {
        // Construct a valid minimal TLS 1.3 ClientHello with GREASE, SNI, ALPN=h2, supported_versions=TLS1.3
        let mut exts = Vec::new();
        // SNI extension (0x0000)
        exts.extend_from_slice(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00]);
        // ALPN extension (0x0010): "h2"
        exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
        // supported_versions (0x002b): TLS 1.3 (0x0304)
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        // 3 ciphers: 1 GREASE (0x0a0a) + 2 real TLS 1.3 ciphers
        body.extend_from_slice(&[0x00, 0x06, 0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let prof = parse_tls_client_hello_ja4(&rec).expect("valid ClientHello");
        assert!(prof.ja4.starts_with("t13d0202h2_"));
        assert!(prof.has_grease);
        assert!(prof.has_sni);
        assert_eq!(prof.first_alpn.as_deref(), Some("h2"));
    }

    #[test]
    fn detects_spoofed_browser_ua_vs_real_browser_and_python_agent() {
        let spoofed = profile_http_client(
            "GET",
            "HTTP/1.1",
            &[
                Header::new("Host", "api.example.com"),
                Header::new("User-Agent", "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36"),
            ],
            None,
        );
        assert_eq!(spoofed.class, ClientClass::SpoofedBrowserUa);
        assert!(spoofed.ua_tls_mismatch);

        let real_browser = profile_http_client(
            "GET",
            "HTTP/2",
            &[
                Header::new("Host", "api.example.com"),
                Header::new("User-Agent", "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36"),
                Header::new("Accept-Language", "en-US,en;q=0.9"),
                Header::new("Sec-Fetch-Mode", "navigate"),
            ],
            None,
        );
        assert_eq!(real_browser.class, ClientClass::BrowserModern);

        let py = profile_http_client(
            "POST",
            "HTTP/1.1",
            &[Header::new("User-Agent", "python-httpx/0.27.2")],
            None,
        );
        assert_eq!(py.class, ClientClass::PythonAgent);
    }
}
