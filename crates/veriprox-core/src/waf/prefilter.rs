#![forbid(unsafe_code)]

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

/// Bitmask of structural analyzer families triggered by the O(n) Aho-Corasick prefilter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrefilterMask {
    pub sqli: bool,
    pub xss: bool,
    pub cmdi: bool,
    pub ssrf: bool,
    pub traversal: bool,
}

impl PrefilterMask {
    pub fn any(&self) -> bool {
        self.sqli || self.xss || self.cmdi || self.ssrf || self.traversal
    }
}

#[derive(Debug, Clone, Copy)]
enum Family {
    Sqli,
    Xss,
    Cmdi,
    Ssrf,
    Traversal,
}

/// Deterministic linear-time `O(n)` multi-pattern prefilter (Aho-Corasick automaton).
///
/// Zero backtracking (ReDoS-impossible). Benign traffic without suspicious lexical
/// markers exits immediately without invoking deeper structural tokenizers.
pub struct WafPrefilter {
    automaton: AhoCorasick,
    families: Vec<Family>,
}

impl WafPrefilter {
    pub fn new() -> Self {
        let patterns: &[(&str, Family)] = &[
            // SQLi lexical triggers
            ("'", Family::Sqli),
            ("--", Family::Sqli),
            ("/*", Family::Sqli),
            ("union", Family::Sqli),
            ("select", Family::Sqli),
            ("sleep(", Family::Sqli),
            ("waitfor", Family::Sqli),
            ("benchmark(", Family::Sqli),
            ("drop table", Family::Sqli),
            ("information_schema", Family::Sqli),
            (" or ", Family::Sqli),
            (" and ", Family::Sqli),
            ("1=1", Family::Sqli),
            // XSS lexical triggers
            ("<script", Family::Xss),
            ("<svg", Family::Xss),
            ("<iframe", Family::Xss),
            ("<img", Family::Xss),
            ("<body", Family::Xss),
            ("<object", Family::Xss),
            ("<embed", Family::Xss),
            ("javascript:", Family::Xss),
            ("vbscript:", Family::Xss),
            ("data:text/html", Family::Xss),
            ("onerror", Family::Xss),
            ("onload", Family::Xss),
            ("onclick", Family::Xss),
            ("onmouseover", Family::Xss),
            ("onfocus", Family::Xss),
            // CMDi triggers
            ("$(", Family::Cmdi),
            ("`", Family::Cmdi),
            (";", Family::Cmdi),
            ("&&", Family::Cmdi),
            ("||", Family::Cmdi),
            ("|", Family::Cmdi),
            ("/bin/sh", Family::Cmdi),
            ("/bin/bash", Family::Cmdi),
            // SSRF / metadata triggers
            ("169.254.169.254", Family::Ssrf),
            ("169.254.170.2", Family::Ssrf),
            ("metadata.google", Family::Ssrf),
            ("100.100.100.200", Family::Ssrf),
            ("fd00:ec2::254", Family::Ssrf),
            ("file://", Family::Ssrf),
            ("gopher://", Family::Ssrf),
            ("dict://", Family::Ssrf),
            ("http://127.", Family::Ssrf),
            ("http://localhost", Family::Ssrf),
            ("http://[::1]", Family::Ssrf),
            // Residual traversal triggers in query/body
            ("../", Family::Traversal),
            ("..\\", Family::Traversal),
            ("/etc/passwd", Family::Traversal),
            ("/proc/self/", Family::Traversal),
            ("win.ini", Family::Traversal),
        ];

        let raw_pats: Vec<&str> = patterns.iter().map(|(p, _)| *p).collect();
        let families: Vec<Family> = patterns.iter().map(|(_, f)| *f).collect();

        let automaton = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(raw_pats)
            .expect("static WAF prefilter automaton builds");

        Self {
            automaton,
            families,
        }
    }

    /// Scan `input` in a single `O(n)` pass (bounded by `max_bytes`).
    pub fn scan(&self, input: &[u8], max_bytes: usize) -> (PrefilterMask, usize) {
        let slice = &input[..input.len().min(max_bytes)];
        let mut mask = PrefilterMask::default();
        for mat in self.automaton.find_iter(slice) {
            match self.families[mat.pattern().as_usize()] {
                Family::Sqli => mask.sqli = true,
                Family::Xss => mask.xss = true,
                Family::Cmdi => mask.cmdi = true,
                Family::Ssrf => mask.ssrf = true,
                Family::Traversal => mask.traversal = true,
            }
        }
        (mask, slice.len())
    }
}

impl Default for WafPrefilter {
    fn default() -> Self {
        Self::new()
    }
}
