#![forbid(unsafe_code)]

/// Structural SQLi finding produced by the O(n) lexical fingerprinter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliFinding {
    pub fingerprint: String,
    pub score: u32,
    pub steps: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Str,     // 's'
    Num,     // '1'
    Op,      // 'o' (=, !=, <>, <, >, +, ||)
    Logic,   // '&' (AND, OR, XOR)
    Union,   // 'U' (UNION)
    Kw,      // 'E' (SELECT, DROP, INSERT, UPDATE, DELETE, EXEC, SLEEP, WAITFOR, BENCHMARK, FROM, WHERE, HAVING)
    Ident,   // 'n'
    LParen,  // '('
    RParen,  // ')'
    Comma,   // ','
    Semi,    // ';'
    Comment, // 'c' (--, /*, #)
}

impl Tok {
    fn code(self) -> char {
        match self {
            Tok::Str => 's',
            Tok::Num => '1',
            Tok::Op => 'o',
            Tok::Logic => '&',
            Tok::Union => 'U',
            Tok::Kw => 'E',
            Tok::Ident => 'n',
            Tok::LParen => '(',
            Tok::RParen => ')',
            Tok::Comma => ',',
            Tok::Semi => ';',
            Tok::Comment => 'c',
        }
    }
}

fn classify_word(word: &str) -> Tok {
    match word.to_ascii_uppercase().as_str() {
        "AND" | "OR" | "XOR" => Tok::Logic,
        "UNION" => Tok::Union,
        "SELECT" | "DROP" | "INSERT" | "UPDATE" | "DELETE" | "EXEC" | "EXECUTE" | "SLEEP"
        | "WAITFOR" | "BENCHMARK" | "PG_SLEEP" | "HAVING" | "INTO" | "OUTFILE"
        | "INFORMATION_SCHEMA" | "LOAD_FILE" | "XP_CMDSHELL" | "CAST" | "CONVERT" => Tok::Kw,
        _ => Tok::Ident,
    }
}

/// Tokenize input in strictly linear time `O(n)` (single pass, bounded by `max_bytes`).
fn tokenize(input: &[u8], max_bytes: usize, start_in_quote: bool) -> (Vec<Tok>, usize) {
    let slice = &input[..input.len().min(max_bytes)];
    let mut tokens = Vec::with_capacity(16);
    let mut i = 0usize;

    if start_in_quote {
        // Simulate quote-injection context (e.g. parameter inserted inside `WHERE id = '<input>'`).
        tokens.push(Tok::Str);
        while i < slice.len() {
            if slice[i] == b'\'' {
                i += 1;
                break;
            }
            i += 1;
        }
    }

    while i < slice.len() && tokens.len() < 32 {
        let b = slice[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Single-quoted or double-quoted SQL string literal.
        if b == b'\'' || b == b'"' {
            let quote = b;
            i += 1;
            while i < slice.len() {
                if slice[i] == b'\\' && i + 1 < slice.len() {
                    i += 2;
                    continue;
                }
                if slice[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(Tok::Str);
            continue;
        }
        // Comments: `--`, `/*`, `#`
        if b == b'-' && i + 1 < slice.len() && slice[i + 1] == b'-' {
            tokens.push(Tok::Comment);
            break;
        }
        if b == b'/' && i + 1 < slice.len() && slice[i + 1] == b'*' {
            tokens.push(Tok::Comment);
            i += 2;
            while i + 1 < slice.len() && !(slice[i] == b'*' && slice[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(slice.len());
            continue;
        }
        if b == b'#' {
            tokens.push(Tok::Comment);
            break;
        }
        // Operators
        if matches!(b, b'=' | b'<' | b'>' | b'!' | b'|') {
            if i + 1 < slice.len() && matches!(slice[i + 1], b'=' | b'>' | b'|') {
                i += 2;
            } else {
                i += 1;
            }
            tokens.push(Tok::Op);
            continue;
        }
        if b == b'(' {
            tokens.push(Tok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            tokens.push(Tok::RParen);
            i += 1;
            continue;
        }
        if b == b',' {
            tokens.push(Tok::Comma);
            i += 1;
            continue;
        }
        if b == b';' {
            tokens.push(Tok::Semi);
            i += 1;
            continue;
        }
        if b.is_ascii_digit() {
            while i < slice.len() && (slice[i].is_ascii_digit() || slice[i] == b'.') {
                i += 1;
            }
            tokens.push(Tok::Num);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < slice.len() && (slice[i].is_ascii_alphanumeric() || slice[i] == b'_') {
                i += 1;
            }
            if let Ok(word) = std::str::from_utf8(&slice[start..i]) {
                tokens.push(classify_word(word));
            }
            continue;
        }
        i += 1;
    }

    (tokens, slice.len())
}

/// High-confidence SQLi structural fingerprints (modeled after `libinjection`).
const SQLI_FINGERPRINTS: &[&str] = &[
    "s&1o1",
    "s&1o1c",
    "s&sos",
    "s&sosc",
    "1&1o1",
    "1&1o1c",
    "n&1o1",
    "s&1c",
    "1&1c",
    "s&E(",
    "1&E(",
    "s)&1o1",
    "1)&1o1",
    "s)UE",
    "1)UE",
    "sUE",
    "1UE",
    "nUE",
    "UE",
    "s;E",
    "1;E",
    "n;E",
    "s);E",
    "1);E",
    "s&E",
    "1&E",
    "s&n=n",
    "s&non",
    "1&non",
    "s;Ec",
    "1;Ec",
    "E(1)",
    "sEc",
    "1Ec",
    "s)c",
    "so1c",
    "s&1",
    "1o1&1o1",
    "so1&1o1",
];

fn fingerprint_matches(tokens: &[Tok]) -> Option<String> {
    if tokens.len() < 2 {
        return None;
    }
    let full: String = tokens.iter().take(12).map(|t| t.code()).collect();
    for pat in SQLI_FINGERPRINTS {
        if full.contains(pat) {
            return Some((*pat).to_string());
        }
    }
    None
}

/// Analyze a parameter/body value for SQL injection using `O(n)` lexical fingerprinting.
/// Evaluates both unquoted numeric/expression context and single-quoted string breakout context.
pub fn detect_sqli(input: &[u8], max_bytes: usize) -> (Option<SqliFinding>, usize) {
    let (toks_plain, steps1) = tokenize(input, max_bytes, false);
    if let Some(fp) = fingerprint_matches(&toks_plain) {
        // Avoid false positive on bare `E(1)` without surrounding SQL syntax unless function is dangerous
        let high_conf = fp != "s&1" || toks_plain.contains(&Tok::Comment) || toks_plain.contains(&Tok::Op);
        if high_conf {
            return (
                Some(SqliFinding {
                    fingerprint: fp,
                    score: 80,
                    steps: steps1,
                }),
                steps1,
            );
        }
    }

    // Only run quote-breakout context if input actually contains a single quote.
    let slice = &input[..input.len().min(max_bytes)];
    if slice.contains(&b'\'') {
        let (toks_quoted, steps2) = tokenize(input, max_bytes, true);
        if let Some(fp) = fingerprint_matches(&toks_quoted) {
            // Ensure real breakout syntax beyond an apostrophe in a normal name like "O'Reilly".
            let has_sql_structure = toks_quoted
                .iter()
                .any(|t| matches!(t, Tok::Op | Tok::Union | Tok::Kw | Tok::Semi | Tok::Comment));
            if has_sql_structure {
                return (
                    Some(SqliFinding {
                        fingerprint: format!("q:{}", fp),
                        score: 85,
                        steps: steps1 + steps2,
                    }),
                    steps1 + steps2,
                );
            }
        }
        return (None, steps1 + steps2);
    }

    (None, steps1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_classic_sqli_payloads() {
        for payload in [
            "' OR 1=1 --",
            "1 UNION SELECT username, password FROM users",
            "admin'; DROP TABLE sessions;--",
            "1' AND SLEEP(5)--",
            "1 OR 1=1",
        ] {
            let (finding, _) = detect_sqli(payload.as_bytes(), 4096);
            assert!(finding.is_some(), "expected SQLi detection for: {}", payload);
        }
    }

    #[test]
    fn benign_strings_with_apostrophes_do_not_false_positive() {
        for benign in [
            "O'Reilly Media",
            "it's a wonderful day for coffee and tea",
            "order_id=42",
            "hello world",
        ] {
            let (finding, _) = detect_sqli(benign.as_bytes(), 4096);
            assert!(
                finding.is_none(),
                "unexpected false positive for '{}': {:?}",
                benign,
                finding
            );
        }
    }
}
