#![forbid(unsafe_code)]

use thiserror::Error;

use crate::config::ResourceLimits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Original header name (ASCII token).
    pub name: String,
    /// Lowercase ASCII header name for deterministic matching.
    pub lower_name: String,
    /// Trimmed header value.
    pub value: String,
}

impl Header {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        let name = name.into();
        let lower_name = name.to_ascii_lowercase();
        Self {
            name,
            lower_name,
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    NoBody,
    ContentLength(usize),
    Chunked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttp1Head {
    pub method: String,
    pub raw_target: String,
    pub version: String,
    pub host: String,
    pub headers: Vec<Header>,
    pub framing: Framing,
    pub keep_alive: bool,
    pub head_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("need more bytes")]
    Incomplete,
    #[error("request line exceeds limit")]
    RequestLineTooLong,
    #[error("header block exceeds byte limit")]
    HeadersTooLarge,
    #[error("too many headers")]
    TooManyHeaders,
    #[error("malformed request line")]
    MalformedRequestLine,
    #[error("unsupported HTTP version")]
    UnsupportedVersion,
    #[error("bare CR or LF rejected (smuggling protection)")]
    BareCrOrLf,
    #[error("malformed header syntax or whitespace before colon")]
    MalformedHeader,
    #[error("missing required Host header")]
    MissingHostHeader,
    #[error("duplicate Host header rejected")]
    DuplicateHostHeader,
    #[error("conflicting Content-Length and Transfer-Encoding rejected (request smuggling)")]
    SmugglingConflictClTe,
    #[error("duplicate Content-Length header rejected (request smuggling)")]
    DuplicateContentLength,
    #[error("invalid Content-Length value")]
    InvalidContentLength,
    #[error("unsupported or obfuscated Transfer-Encoding rejected")]
    UnsupportedTransferEncoding,
    #[error("request body exceeds configured limit")]
    BodyTooLarge,
    #[error("malformed chunked encoding")]
    MalformedChunkedEncoding,
    #[error("chunk exceeds configured max_chunk_size")]
    ChunkTooLarge,
}

fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Strictly parse an HTTP/1.1 request head with zero-`unsafe` bounded validation.
///
/// Enforces unambiguous RFC 9112 framing (no CL+TE, no duplicate CL, no duplicate Host,
/// no obs-fold, no whitespace before `:`, no bare LF/CR). Mirrors `Veriprox.Framing`
/// in `proofs/Veriprox/Framing.lean`.
pub fn parse_http1_head(
    buf: &[u8],
    limits: &ResourceLimits,
) -> Result<ParsedHttp1Head, ParseError> {
    let max_head = limits
        .max_request_line_bytes
        .saturating_add(limits.max_header_bytes);

    let head_end = match find_header_end(buf) {
        Some(end) => {
            if end > max_head {
                return Err(ParseError::HeadersTooLarge);
            }
            end
        }
        None => {
            if buf.len() > max_head {
                return Err(ParseError::HeadersTooLarge);
            }
            return Err(ParseError::Incomplete);
        }
    };

    let head_bytes = &buf[..head_end - 4];

    // Reject any bare CR or bare LF anywhere in the head block.
    let mut idx = 0usize;
    while idx < head_bytes.len() {
        if head_bytes[idx] == b'\r' {
            if idx + 1 >= head_bytes.len() || head_bytes[idx + 1] != b'\n' {
                return Err(ParseError::BareCrOrLf);
            }
            idx += 2;
        } else if head_bytes[idx] == b'\n' {
            return Err(ParseError::BareCrOrLf);
        } else {
            idx += 1;
        }
    }

    let head_str = std::str::from_utf8(head_bytes).map_err(|_| ParseError::MalformedHeader)?;
    let mut lines = head_str.split("\r\n");

    let req_line = lines.next().ok_or(ParseError::MalformedRequestLine)?;
    if req_line.len() > limits.max_request_line_bytes {
        return Err(ParseError::RequestLineTooLong);
    }

    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(ParseError::MalformedRequestLine)?;
    let raw_target = parts.next().ok_or(ParseError::MalformedRequestLine)?;
    let version = parts.next().ok_or(ParseError::MalformedRequestLine)?;
    if parts.next().is_some() {
        return Err(ParseError::MalformedRequestLine);
    }
    if method.is_empty() || !method.bytes().all(is_tchar) {
        return Err(ParseError::MalformedRequestLine);
    }
    if raw_target.is_empty() {
        return Err(ParseError::MalformedRequestLine);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParseError::UnsupportedVersion);
    }

    let mut headers = Vec::new();
    let mut host: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_chunked = false;
    let mut saw_transfer_encoding = false;
    let mut connection_close = version == "HTTP/1.0";
    let mut connection_keep_alive = false;

    for line in lines {
        if line.is_empty() {
            return Err(ParseError::MalformedHeader);
        }
        // Reject obs-fold (leading whitespace on continuation line).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::MalformedHeader);
        }
        if headers.len() >= limits.max_header_count {
            return Err(ParseError::TooManyHeaders);
        }
        let (name, raw_val) = line.split_once(':').ok_or(ParseError::MalformedHeader)?;
        // Reject empty name, invalid token chars, or whitespace before colon.
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(ParseError::MalformedHeader);
        }
        // Reject control characters in header values (except HTAB).
        if raw_val
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(ParseError::MalformedHeader);
        }
        let value = raw_val.trim_matches(|c| c == ' ' || c == '\t').to_string();
        let lower_name = name.to_ascii_lowercase();

        match lower_name.as_str() {
            "host" => {
                if host.is_some() {
                    return Err(ParseError::DuplicateHostHeader);
                }
                if value.is_empty() {
                    return Err(ParseError::MissingHostHeader);
                }
                host = Some(value.clone());
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err(ParseError::DuplicateContentLength);
                }
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ParseError::InvalidContentLength);
                }
                let len = value
                    .parse::<usize>()
                    .map_err(|_| ParseError::InvalidContentLength)?;
                if len > limits.max_body_bytes {
                    return Err(ParseError::BodyTooLarge);
                }
                content_length = Some(len);
            }
            "transfer-encoding" => {
                if saw_transfer_encoding {
                    return Err(ParseError::UnsupportedTransferEncoding);
                }
                saw_transfer_encoding = true;
                if value.eq_ignore_ascii_case("chunked") {
                    transfer_encoding_chunked = true;
                } else {
                    return Err(ParseError::UnsupportedTransferEncoding);
                }
            }
            "connection" => {
                for tok in value.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        connection_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
            }
            _ => {}
        }

        headers.push(Header {
            name: name.to_string(),
            lower_name,
            value,
        });
    }

    // Request-smuggling impossibility: NEVER allow both Content-Length and Transfer-Encoding.
    if saw_transfer_encoding && content_length.is_some() {
        return Err(ParseError::SmugglingConflictClTe);
    }

    let host = match host {
        Some(h) => h,
        None => return Err(ParseError::MissingHostHeader),
    };

    let framing = if transfer_encoding_chunked {
        Framing::Chunked
    } else if let Some(len) = content_length {
        if len == 0 {
            Framing::NoBody
        } else {
            Framing::ContentLength(len)
        }
    } else {
        Framing::NoBody
    };

    let keep_alive = if version == "HTTP/1.1" {
        !connection_close
    } else {
        connection_keep_alive && !connection_close
    };

    Ok(ParsedHttp1Head {
        method: method.to_string(),
        raw_target: raw_target.to_string(),
        version: version.to_string(),
        host,
        headers,
        framing,
        keep_alive,
        head_len: head_end,
    })
}

/// Bounded incremental HTTP/1.1 chunked body decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedDecoder {
    max_body_bytes: usize,
    max_chunk_size: usize,
    total_decoded: usize,
    finished: bool,
}

impl ChunkedDecoder {
    pub fn new(max_body_bytes: usize, max_chunk_size: usize) -> Self {
        Self {
            max_body_bytes,
            max_chunk_size,
            total_decoded: 0,
            finished: false,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Decode as many complete chunks as available in `input`, returning `(consumed_bytes, decoded_payload)`.
    pub fn decode(&mut self, input: &[u8]) -> Result<(usize, Vec<u8>), ParseError> {
        let mut cursor = 0usize;
        let mut out = Vec::new();

        while !self.finished && cursor < input.len() {
            let rem = &input[cursor..];
            let Some(crlf_pos) = rem.windows(2).position(|w| w == b"\r\n") else {
                if rem.len() > 64 {
                    return Err(ParseError::MalformedChunkedEncoding);
                }
                break;
            };
            let size_line = std::str::from_utf8(&rem[..crlf_pos])
                .map_err(|_| ParseError::MalformedChunkedEncoding)?;
            // Reject chunk extensions with control chars; strip optional `;ext` cleanly.
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ParseError::MalformedChunkedEncoding);
            }
            let chunk_size = usize::from_str_radix(hex_part, 16)
                .map_err(|_| ParseError::MalformedChunkedEncoding)?;

            if chunk_size > self.max_chunk_size {
                return Err(ParseError::ChunkTooLarge);
            }

            if chunk_size == 0 {
                // Expect terminating CRLF (no trailers) or trailer block ending in CRLFCRLF.
                let after_zero = &rem[crlf_pos + 2..];
                if after_zero.len() < 2 {
                    break;
                }
                if after_zero.starts_with(b"\r\n") {
                    cursor += crlf_pos + 4;
                    self.finished = true;
                    break;
                }
                // Bounded trailer skip (reject if malformed).
                if let Some(trailer_end) = after_zero.windows(4).position(|w| w == b"\r\n\r\n") {
                    cursor += crlf_pos + 2 + trailer_end + 4;
                    self.finished = true;
                    break;
                }
                if after_zero.len() > 4096 {
                    return Err(ParseError::MalformedChunkedEncoding);
                }
                break;
            }

            if self.total_decoded.saturating_add(chunk_size) > self.max_body_bytes {
                return Err(ParseError::BodyTooLarge);
            }

            let needed = crlf_pos + 2 + chunk_size + 2;
            if rem.len() < needed {
                break;
            }
            if &rem[crlf_pos + 2 + chunk_size..needed] != b"\r\n" {
                return Err(ParseError::MalformedChunkedEncoding);
            }

            out.extend_from_slice(&rem[crlf_pos + 2..crlf_pos + 2 + chunk_size]);
            self.total_decoded += chunk_size;
            cursor += needed;
        }

        Ok((cursor, out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_cl_te_smuggling() {
        let req = b"POST /webhook/test HTTP/1.1\r\nHost: hooks.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        let err = parse_http1_head(req, &ResourceLimits::default()).unwrap_err();
        assert_eq!(err, ParseError::SmugglingConflictClTe);
    }

    #[test]
    fn rejects_duplicate_cl() {
        let req = b"POST /api HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n";
        let err = parse_http1_head(req, &ResourceLimits::default()).unwrap_err();
        assert_eq!(err, ParseError::DuplicateContentLength);
    }

    #[test]
    fn rejects_whitespace_before_colon() {
        let req = b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n";
        let err = parse_http1_head(req, &ResourceLimits::default()).unwrap_err();
        assert_eq!(err, ParseError::MalformedHeader);
    }

    #[test]
    fn decodes_chunked_body_bounded() {
        let mut dec = ChunkedDecoder::new(1024, 512);
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (consumed, out) = dec.decode(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(out, b"hello world");
        assert!(dec.is_finished());
    }
}
