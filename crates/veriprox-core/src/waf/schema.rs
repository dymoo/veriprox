#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::config::{ParamType, PositiveSchemaConfig};
use crate::http1::Header;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    pub rule: &'static str,
    pub field: String,
    pub detail: String,
    pub score: u32,
}

/// Positive-security API schema enforcement (`O(n)`, non-recursive, bounded).
///
/// Enforces:
/// - Allowed `Content-Type` media types
/// - Required headers
/// - Per-route body size cap
/// - Duplicate query parameter rejection (HTTP Parameter Pollution)
/// - Strict query parameter typing (`Int`, `Bool`, `Uuid`, `Alphanumeric`)
/// - Iterative (zero-recursion) JSON structural limits: max nesting depth, max key count,
///   and prototype pollution (`__proto__`, `constructor`, `prototype`) rejection.
pub fn enforce_positive_schema(
    schema: &PositiveSchemaConfig,
    headers: &[Header],
    query_params: &[(String, String)],
    body: &[u8],
) -> (Vec<SchemaViolation>, usize) {
    let mut violations = Vec::new();
    let mut steps = 0usize;

    // 1. Body size limit.
    if let Some(max_body) = schema.max_body_bytes {
        if body.len() > max_body {
            violations.push(SchemaViolation {
                rule: "schema_body_too_large",
                field: "body".to_string(),
                detail: format!("body {} bytes exceeds limit {}", body.len(), max_body),
                score: 85,
            });
        }
    }

    // 2. Required headers.
    for req_hdr in &schema.required_headers {
        let lower = req_hdr.to_ascii_lowercase();
        let present = headers
            .iter()
            .any(|h| h.lower_name == lower && !h.value.trim().is_empty());
        if !present {
            violations.push(SchemaViolation {
                rule: "schema_missing_required_header",
                field: lower,
                detail: "required header missing or empty".to_string(),
                score: 75,
            });
        }
        steps += 1;
    }

    // 3. Content-Type allowlist (when body is non-empty or Content-Type header is supplied).
    let content_type = headers
        .iter()
        .find(|h| h.lower_name == "content-type")
        .map(|h| h.value.split(';').next().unwrap_or("").trim().to_ascii_lowercase());

    if !schema.allowed_content_types.is_empty() && (!body.is_empty() || content_type.is_some()) {
        let allowed = match &content_type {
            Some(ct) => schema
                .allowed_content_types
                .iter()
                .any(|a| a.eq_ignore_ascii_case(ct)),
            None => false,
        };
        if !allowed {
            violations.push(SchemaViolation {
                rule: "schema_disallowed_content_type",
                field: "content-type".to_string(),
                detail: format!(
                    "content-type '{}' not in allowlist",
                    content_type.as_deref().unwrap_or("<missing>")
                ),
                score: 80,
            });
        }
    }

    // 4. Query parameter duplicate detection (HPP) & strict typing.
    let mut seen_keys = BTreeSet::new();
    for (k, v) in query_params {
        steps += k.len() + v.len();
        if schema.reject_duplicate_query_params && !seen_keys.insert(k.clone()) {
            violations.push(SchemaViolation {
                rule: "schema_duplicate_query_param",
                field: k.clone(),
                detail: "duplicate query parameter rejected (HTTP parameter pollution)".to_string(),
                score: 75,
            });
        }
        if let Some(expected_type) = schema.query_param_types.get(k) {
            if !matches_param_type(v, *expected_type) {
                violations.push(SchemaViolation {
                    rule: "schema_invalid_query_param_type",
                    field: k.clone(),
                    detail: format!("parameter failed {:?} type constraint", expected_type),
                    score: 75,
                });
            }
        }
    }

    // 5. Iterative single-pass JSON structural validation (depth, key count, prototype pollution).
    let is_json = content_type
        .as_deref()
        .map(|ct| ct == "application/json" || ct.ends_with("+json"))
        .unwrap_or(false)
        || (!body.is_empty() && matches!(body.iter().find(|b| !b.is_ascii_whitespace()), Some(b'{' | b'[')));

    if is_json && !body.is_empty() {
        let max_depth = schema.max_json_depth.unwrap_or(32);
        let max_keys = schema.max_json_keys.unwrap_or(2048);
        let (json_viols, json_steps) =
            validate_json_linear(body, max_depth, max_keys, schema.block_proto_pollution);
        violations.extend(json_viols);
        steps += json_steps;
    }

    (violations, steps)
}

fn matches_param_type(val: &str, ty: ParamType) -> bool {
    match ty {
        ParamType::String => true,
        ParamType::Int => val.parse::<i64>().is_ok(),
        ParamType::Bool => matches!(val, "true" | "false" | "0" | "1"),
        ParamType::Uuid => {
            let bytes = val.as_bytes();
            bytes.len() == 36
                && bytes[8] == b'-'
                && bytes[13] == b'-'
                && bytes[18] == b'-'
                && bytes[23] == b'-'
                && bytes
                    .iter()
                    .enumerate()
                    .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        }
        ParamType::Alphanumeric => {
            !val.is_empty()
                && val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Object { expecting_key: bool },
    Array,
}

/// Strictly linear-time `O(n)` iterative JSON structural scanner (zero recursion).
/// Detects JSON nesting bombs, excessive key counts, and prototype-pollution keys.
fn validate_json_linear(
    body: &[u8],
    max_depth: usize,
    max_keys: usize,
    block_proto_pollution: bool,
) -> (Vec<SchemaViolation>, usize) {
    let mut violations = Vec::new();
    let mut stack: Vec<Container> = Vec::with_capacity(max_depth.min(64));
    let mut key_count = 0usize;
    let mut i = 0usize;

    while i < body.len() {
        let b = body[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                if stack.len() + 1 > max_depth {
                    violations.push(SchemaViolation {
                        rule: "schema_json_depth_exceeded",
                        field: "body".to_string(),
                        detail: format!("JSON nesting depth exceeded {}", max_depth),
                        score: 90,
                    });
                    return (violations, i + 1);
                }
                stack.push(Container::Object {
                    expecting_key: true,
                });
                i += 1;
            }
            b'[' => {
                if stack.len() + 1 > max_depth {
                    violations.push(SchemaViolation {
                        rule: "schema_json_depth_exceeded",
                        field: "body".to_string(),
                        detail: format!("JSON nesting depth exceeded {}", max_depth),
                        score: 90,
                    });
                    return (violations, i + 1);
                }
                stack.push(Container::Array);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                if let Some(Container::Object { expecting_key }) = stack.last_mut() {
                    *expecting_key = false;
                }
                i += 1;
            }
            b',' => {
                if let Some(Container::Object { expecting_key }) = stack.last_mut() {
                    *expecting_key = true;
                }
                i += 1;
            }
            b':' => {
                if let Some(Container::Object { expecting_key }) = stack.last_mut() {
                    *expecting_key = false;
                }
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < body.len() {
                    if body[i] == b'\\' && i + 1 < body.len() {
                        i += 2;
                        continue;
                    }
                    if body[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let raw_str = std::str::from_utf8(&body[start..i.min(body.len())]).unwrap_or("");
                if i < body.len() {
                    i += 1;
                }
                if let Some(Container::Object { expecting_key }) = stack.last_mut() {
                    if *expecting_key {
                        key_count += 1;
                        if key_count > max_keys {
                            violations.push(SchemaViolation {
                                rule: "schema_json_keys_exceeded",
                                field: "body".to_string(),
                                detail: format!("JSON object key count exceeded {}", max_keys),
                                score: 90,
                            });
                            return (violations, i);
                        }
                        if block_proto_pollution
                            && matches!(raw_str, "__proto__" | "constructor" | "prototype")
                        {
                            violations.push(SchemaViolation {
                                rule: "schema_json_prototype_pollution",
                                field: raw_str.to_string(),
                                detail: "prototype pollution key rejected".to_string(),
                                score: 95,
                            });
                            return (violations, i);
                        }
                        *expecting_key = false;
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    (violations, body.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn blocks_json_bomb_and_prototype_pollution() {
        let schema = PositiveSchemaConfig {
            allowed_content_types: vec!["application/json".to_string()],
            max_json_depth: Some(4),
            max_json_keys: Some(10),
            max_body_bytes: Some(4096),
            block_proto_pollution: true,
            reject_duplicate_query_params: true,
            query_param_types: BTreeMap::from([("id".to_string(), ParamType::Int)]),
            required_headers: vec![],
        };
        let hdrs = vec![Header::new("Content-Type", "application/json")];

        let (v_bomb, _) = enforce_positive_schema(&schema, &hdrs, &[], b"[[[[[1]]]]]");
        assert!(v_bomb.iter().any(|v| v.rule == "schema_json_depth_exceeded"));

        let (v_proto, _) = enforce_positive_schema(
            &schema,
            &hdrs,
            &[],
            br#"{"user":{"__proto__":{"isAdmin":true}}}"#,
        );
        assert!(v_proto
            .iter()
            .any(|v| v.rule == "schema_json_prototype_pollution"));

        let (v_hpp, _) = enforce_positive_schema(
            &schema,
            &hdrs,
            &[
                ("id".to_string(), "1".to_string()),
                ("id".to_string(), "2".to_string()),
            ],
            br#"{"ok":true}"#,
        );
        assert!(v_hpp.iter().any(|v| v.rule == "schema_duplicate_query_param"));

        let (v_clean, _) = enforce_positive_schema(
            &schema,
            &hdrs,
            &[("id".to_string(), "42".to_string())],
            br#"{"ok":true,"nested":{"a":1}}"#,
        );
        assert!(v_clean.is_empty());
    }
}
