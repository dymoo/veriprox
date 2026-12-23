#![forbid(unsafe_code)]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XssFinding {
    pub rule: &'static str,
    pub score: u32,
    pub steps: usize,
}

const DANGEROUS_TAGS: &[&str] = &[
    "script", "iframe", "object", "embed", "svg", "math", "applet", "base", "meta", "link",
    "style", "form",
];

const DANGEROUS_SCHEMES: &[&str] = &["javascript:", "vbscript:", "data:text/html"];

/// Deterministic `O(n)` single-pass HTML/JS lexical state-machine XSS detector.
///
/// Zero regexes, zero backtracking. Distinguishes real HTML tag/attribute/URI
/// injection from benign math comparisons like `"2 < 5 and 10 > 3"`.
pub fn detect_xss(input: &[u8], max_bytes: usize) -> (Option<XssFinding>, usize) {
    let slice = &input[..input.len().min(max_bytes)];
    let lower_bytes: Vec<u8> = slice.iter().map(|b| b.to_ascii_lowercase()).collect();
    let lower = String::from_utf8_lossy(&lower_bytes);

    // 1. Dangerous URI schemes anywhere (fast linear search).
    for scheme in DANGEROUS_SCHEMES {
        if lower.contains(scheme) {
            return (
                Some(XssFinding {
                    rule: "xss_dangerous_uri_scheme",
                    score: 80,
                    steps: slice.len(),
                }),
                slice.len(),
            );
        }
    }

    // 2. Single-pass HTML tag/attribute state machine.
    let bytes = lower_bytes.as_slice();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' && i + 1 < bytes.len() {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                let tag_start = j;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
                    j += 1;
                }
                let tag_name = std::str::from_utf8(&bytes[tag_start..j]).unwrap_or("");
                if DANGEROUS_TAGS.contains(&tag_name)
                    && (j == bytes.len()
                        || bytes[j].is_ascii_whitespace()
                        || bytes[j] == b'>'
                        || bytes[j] == b'/')
                {
                    return (
                        Some(XssFinding {
                            rule: "xss_dangerous_html_tag",
                            score: 85,
                            steps: slice.len(),
                        }),
                        slice.len(),
                    );
                }

                // Inside an HTML tag: scan attributes until `>` for `on*=` event handlers.
                while j < bytes.len() && bytes[j] != b'>' {
                    while j < bytes.len()
                        && (bytes[j].is_ascii_whitespace() || bytes[j] == b'/')
                    {
                        j += 1;
                    }
                    let attr_start = j;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-' || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    let attr_name = std::str::from_utf8(&bytes[attr_start..j]).unwrap_or("");
                    let mut eq_pos = j;
                    while eq_pos < bytes.len() && bytes[eq_pos].is_ascii_whitespace() {
                        eq_pos += 1;
                    }
                    if eq_pos < bytes.len()
                        && bytes[eq_pos] == b'='
                        && attr_name.len() >= 4
                        && attr_name.starts_with("on")
                    {
                        return (
                            Some(XssFinding {
                                rule: "xss_event_handler_attr",
                                score: 85,
                                steps: slice.len(),
                            }),
                            slice.len(),
                        );
                    }
                    // Advance past attribute value if present.
                    if eq_pos < bytes.len() && bytes[eq_pos] == b'=' {
                        j = eq_pos + 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                            let q = bytes[j];
                            j += 1;
                            while j < bytes.len() && bytes[j] != q {
                                j += 1;
                            }
                            if j < bytes.len() {
                                j += 1;
                            }
                        } else {
                            while j < bytes.len()
                                && !bytes[j].is_ascii_whitespace()
                                && bytes[j] != b'>'
                            {
                                j += 1;
                            }
                        }
                    } else if j == attr_start {
                        j += 1;
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    (None, slice.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_xss_vectors() {
        for payload in [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<svg/onload=fetch('https://evil.example')>",
            "javascript:alert(document.cookie)",
        ] {
            let (f, _) = detect_xss(payload.as_bytes(), 4096);
            assert!(f.is_some(), "expected XSS hit for: {}", payload);
        }
    }

    #[test]
    fn allows_benign_comparisons_and_text() {
        for text in [
            "if x < 5 and y > 2 then ok",
            "price is < $50 on sale",
            "welcome to veriprox documentation",
        ] {
            let (f, _) = detect_xss(text.as_bytes(), 4096);
            assert!(f.is_none(), "false positive on: {}", text);
        }
    }
}
