#![forbid(unsafe_code)]

use thiserror::Error;

/// Hard bound on request target length processed by the canonicalizer (strict O(n) cap).
pub const MAX_CANONICAL_TARGET_BYTES: usize = 8192;
/// Hard bound on decoded path segments.
pub const MAX_PATH_SEGMENTS: usize = 128;
/// Hard bound on query parameters parsed.
pub const MAX_QUERY_PARAMS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CanonicalError {
    #[error("request target exceeds maximum length of {MAX_CANONICAL_TARGET_BYTES} bytes")]
    TargetTooLong,
    #[error("request path must start with '/'")]
    MissingLeadingSlash,
    #[error("control character or NUL byte rejected in request target")]
    ControlOrNullByte,
    #[error("backslash character rejected in request path (anti-evasion)")]
    BackslashInPath,
    #[error("malformed percent-encoding in request target")]
    MalformedPercentEncoding,
    #[error("double percent-encoding anomaly rejected (anti-evasion)")]
    DoubleEncodingDetected,
    #[error("encoded slash or dot-segment evasion rejected")]
    EncodedPathSeparatorOrDot,
    #[error("path traversal ('..') rejected")]
    PathTraversalDetected,
    #[error("invalid UTF-8 sequence after decoding")]
    InvalidUtf8,
    #[error("too many path segments (limit {MAX_PATH_SEGMENTS})")]
    TooManySegments,
    #[error("too many query parameters (limit {MAX_QUERY_PARAMS})")]
    TooManyQueryParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTarget {
    /// Clean canonicalized path starting with `'/'`, free of `..`, `.`, `//`, `\`, NUL, and double encoding.
    pub path: String,
    /// Raw query string (without leading `'?'`), if present.
    pub raw_query: Option<String>,
    /// Decoded query key-value pairs (preserving order and duplicates for HPP checks).
    pub query_params: Vec<(String, String)>,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Single-pass bounded anti-evasion canonicalizer.
///
/// Mirrors `Veriprox.Canonical.canonicalizeTarget` in `proofs/Veriprox/Canonical.lean`.
/// Executes in strictly linear time `O(n)` where `n <= MAX_CANONICAL_TARGET_BYTES`,
/// rejecting double-encoding, encoded slashes/dots, backslashes, NUL/control chars,
/// and `..` traversal before any routing or WAF stage runs.
pub fn canonicalize_target(raw_target: &str) -> Result<CanonicalTarget, CanonicalError> {
    if raw_target.len() > MAX_CANONICAL_TARGET_BYTES {
        return Err(CanonicalError::TargetTooLong);
    }

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    if !raw_path.starts_with('/') {
        return Err(CanonicalError::MissingLeadingSlash);
    }

    // Step 1: Single-pass bounded percent-decode + anti-evasion inspection on path.
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7F {
            return Err(CanonicalError::ControlOrNullByte);
        }
        if b == b'\\' {
            return Err(CanonicalError::BackslashInPath);
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CanonicalError::MalformedPercentEncoding);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(CanonicalError::MalformedPercentEncoding)?;
            let lo = hex_val(bytes[i + 2]).ok_or(CanonicalError::MalformedPercentEncoding)?;
            let val = (hi << 4) | lo;

            // Reject NUL/control bytes encoded via %00..%1F or %7F.
            if val < 0x20 || val == 0x7F {
                return Err(CanonicalError::ControlOrNullByte);
            }
            // Reject double-encoding (%25 followed by hex or any %25 in path).
            if val == b'%' {
                return Err(CanonicalError::DoubleEncodingDetected);
            }
            // Reject encoded slashes, backslashes, and encoded dots (%2f, %5c, %2e).
            if val == b'/' || val == b'\\' || val == b'.' {
                return Err(CanonicalError::EncodedPathSeparatorOrDot);
            }
            decoded.push(val);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    let decoded_str = String::from_utf8(decoded).map_err(|_| CanonicalError::InvalidUtf8)?;

    // Step 2: Single-pass segment normalization (collapse '//', drop '.', reject '..').
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded_str.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CanonicalError::PathTraversalDetected);
        }
        if segments.len() >= MAX_PATH_SEGMENTS {
            return Err(CanonicalError::TooManySegments);
        }
        segments.push(seg);
    }

    let mut canonical_path = String::with_capacity(decoded_str.len().max(1));
    if segments.is_empty() {
        canonical_path.push('/');
    } else {
        for seg in &segments {
            canonical_path.push('/');
            canonical_path.push_str(seg);
        }
        if raw_path.ends_with('/') && !canonical_path.ends_with('/') {
            canonical_path.push('/');
        }
    }

    // Step 3: Single-pass bounded query decoding with anti-evasion checks.
    let mut query_params = Vec::new();
    if let Some(q) = raw_query {
        if !q.is_empty() {
            for pair in q.split('&') {
                if query_params.len() >= MAX_QUERY_PARAMS {
                    return Err(CanonicalError::TooManyQueryParams);
                }
                let (k_raw, v_raw) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                let k = decode_query_component(k_raw)?;
                let v = decode_query_component(v_raw)?;
                query_params.push((k, v));
            }
        }
    }

    Ok(CanonicalTarget {
        path: canonical_path,
        raw_query: raw_query.map(ToString::to_string),
        query_params,
    })
}

fn decode_query_component(raw: &str) -> Result<String, CanonicalError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7F {
            return Err(CanonicalError::ControlOrNullByte);
        }
        if b == b'+' {
            out.push(b' ');
            i += 1;
        } else if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CanonicalError::MalformedPercentEncoding);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(CanonicalError::MalformedPercentEncoding)?;
            let lo = hex_val(bytes[i + 2]).ok_or(CanonicalError::MalformedPercentEncoding)?;
            let val = (hi << 4) | lo;
            if val == 0x00 || (val < 0x20 && val != b'\t' && val != b'\n' && val != b'\r') || val == 0x7F {
                return Err(CanonicalError::ControlOrNullByte);
            }
            // Detect double encoding when %25 is followed by two hex digits.
            if val == b'%'
                && i + 4 < bytes.len()
                && hex_val(bytes[i + 3]).is_some()
                && hex_val(bytes[i + 4]).is_some()
            {
                return Err(CanonicalError::DoubleEncodingDetected);
            }
            out.push(val);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| CanonicalError::InvalidUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_clean_paths() {
        let t = canonicalize_target("/api//v1/./items?limit=10&tag=hello+world").unwrap();
        assert_eq!(t.path, "/api/v1/items");
        assert_eq!(
            t.query_params,
            vec![
                ("limit".to_string(), "10".to_string()),
                ("tag".to_string(), "hello world".to_string()),
            ]
        );
    }

    #[test]
    fn rejects_traversal_and_evasion() {
        assert_eq!(
            canonicalize_target("/webhook/../admin"),
            Err(CanonicalError::PathTraversalDetected)
        );
        assert_eq!(
            canonicalize_target("/webhook/%2e%2e/admin"),
            Err(CanonicalError::EncodedPathSeparatorOrDot)
        );
        assert_eq!(
            canonicalize_target("/webhook/%252e%252e/admin"),
            Err(CanonicalError::DoubleEncodingDetected)
        );
        assert_eq!(
            canonicalize_target("/webhook\\..\\admin"),
            Err(CanonicalError::BackslashInPath)
        );
        assert_eq!(
            canonicalize_target("/webhook/%00admin"),
            Err(CanonicalError::ControlOrNullByte)
        );
        assert_eq!(
            canonicalize_target("/api?q=%2527%2520OR%25201=1"),
            Err(CanonicalError::DoubleEncodingDetected)
        );
    }
}
