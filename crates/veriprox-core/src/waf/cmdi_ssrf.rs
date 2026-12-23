#![forbid(unsafe_code)]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzerFinding {
    pub category: &'static str,
    pub rule: &'static str,
    pub score: u32,
}

const SHELL_COMMANDS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "cat", "id", "whoami", "uname", "curl", "wget", "nc", "ncat",
    "python", "python3", "perl", "ruby", "php", "chmod", "chown", "rm", "env", "printenv", "ls",
    "ps", "nslookup", "dig", "ping",
];

/// Linear-time `O(n)` shell command-injection tokenizer.
pub fn detect_cmdi(input: &[u8], max_bytes: usize) -> (Option<AnalyzerFinding>, usize) {
    let slice = &input[..input.len().min(max_bytes)];
    let lower: Vec<u8> = slice.iter().map(|b| b.to_ascii_lowercase()).collect();
    let s = String::from_utf8_lossy(&lower);

    if s.contains("/bin/sh") || s.contains("/bin/bash") || s.contains("$(") {
        // Confirm `$(` has an identifier/command inside.
        if s.contains("/bin/sh") || s.contains("/bin/bash") {
            return (
                Some(AnalyzerFinding {
                    category: "cmdi",
                    rule: "cmdi_shell_binary_path",
                    score: 85,
                }),
                slice.len(),
            );
        }
        if let Some(pos) = s.find("$(") {
            let after = s[pos + 2..].trim_start();
            let cmd = after
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '/' && c != '.')
                .next()
                .unwrap_or("");
            if !cmd.is_empty() && SHELL_COMMANDS.contains(&cmd) {
                return (
                    Some(AnalyzerFinding {
                        category: "cmdi",
                        rule: "cmdi_command_substitution",
                        score: 85,
                    }),
                    slice.len(),
                );
            }
        }
    }

    // Backtick command substitution containing a command token.
    if let Some(start) = s.find('`') {
        if let Some(rel_end) = s[start + 1..].find('`') {
            let inner = s[start + 1..start + 1 + rel_end].trim();
            let first = inner.split_whitespace().next().unwrap_or("");
            if SHELL_COMMANDS.contains(&first) {
                return (
                    Some(AnalyzerFinding {
                        category: "cmdi",
                        rule: "cmdi_backtick_execution",
                        score: 85,
                    }),
                    slice.len(),
                );
            }
        }
    }

    // Chained operators (`;`, `&&`, `||`, `|`) followed immediately by a known shell command.
    let bytes = lower.as_slice();
    let mut i = 0usize;
    while i < bytes.len() {
        let is_sep = bytes[i] == b';'
            || bytes[i] == b'|'
            || (bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&');
        if is_sep {
            i += if bytes[i] == b'&' || (bytes[i] == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|') {
                2
            } else {
                1
            };
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let word_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if word_start < i {
                let word = std::str::from_utf8(&bytes[word_start..i]).unwrap_or("");
                if SHELL_COMMANDS.contains(&word) {
                    return (
                        Some(AnalyzerFinding {
                            category: "cmdi",
                            rule: "cmdi_chained_shell_command",
                            score: 80,
                        }),
                        slice.len(),
                    );
                }
            }
            continue;
        }
        i += 1;
    }

    (None, slice.len())
}

/// Linear-time `O(n)` SSRF & cloud-metadata endpoint detector.
pub fn detect_ssrf(input: &[u8], max_bytes: usize) -> (Option<AnalyzerFinding>, usize) {
    let slice = &input[..input.len().min(max_bytes)];
    let lower_bytes: Vec<u8> = slice.iter().map(|b| b.to_ascii_lowercase()).collect();
    let s = String::from_utf8_lossy(&lower_bytes);

    for meta in [
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "100.100.100.200",
        "fd00:ec2::254",
    ] {
        if s.contains(meta) {
            return (
                Some(AnalyzerFinding {
                    category: "ssrf",
                    rule: "ssrf_cloud_metadata_endpoint",
                    score: 90,
                }),
                slice.len(),
            );
        }
    }

    for scheme in ["file://", "gopher://", "dict://"] {
        if s.contains(scheme) {
            return (
                Some(AnalyzerFinding {
                    category: "ssrf",
                    rule: "ssrf_dangerous_scheme",
                    score: 85,
                }),
                slice.len(),
            );
        }
    }

    for loopback in ["http://127.", "http://localhost", "http://[::1]", "https://127.", "http://0.0.0.0"] {
        if s.contains(loopback) {
            return (
                Some(AnalyzerFinding {
                    category: "ssrf",
                    rule: "ssrf_loopback_target",
                    score: 75,
                }),
                slice.len(),
            );
        }
    }

    (None, slice.len())
}

/// Linear-time `O(n)` residual path-traversal & sensitive-file detector (for query/body inputs).
pub fn detect_traversal(input: &[u8], max_bytes: usize) -> (Option<AnalyzerFinding>, usize) {
    let slice = &input[..input.len().min(max_bytes)];
    let lower_bytes: Vec<u8> = slice.iter().map(|b| b.to_ascii_lowercase()).collect();
    let s = String::from_utf8_lossy(&lower_bytes);

    for pat in ["../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self/environ", "windows/win.ini"] {
        if s.contains(pat) {
            return (
                Some(AnalyzerFinding {
                    category: "traversal",
                    rule: "path_traversal_payload",
                    score: 85,
                }),
                slice.len(),
            );
        }
    }

    (None, slice.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cmdi_ssrf_and_traversal() {
        assert!(detect_cmdi(b"foo; cat /etc/passwd", 4096).0.is_some());
        assert!(detect_cmdi(b"$(whoami)", 4096).0.is_some());
        assert!(detect_cmdi(b"hello; world", 4096).0.is_none());

        assert!(detect_ssrf(b"http://169.254.169.254/latest/meta-data/", 4096).0.is_some());
        assert!(detect_ssrf(b"gopher://127.0.0.1:6379/_INFO", 4096).0.is_some());
        assert!(detect_ssrf(b"https://api.example.com/v1/status", 4096).0.is_none());

        assert!(detect_traversal(b"../../etc/passwd", 4096).0.is_some());
        assert!(detect_traversal(b"docs/getting-started.md", 4096).0.is_none());
    }
}
