#![forbid(unsafe_code)]

use crate::config::McpPolicyConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpInspection {
    pub jsonrpc_method: Option<String>,
    pub tool_name: Option<String>,
    pub steps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpViolation {
    pub rule: &'static str,
    pub detail: String,
    pub tool_name: Option<String>,
    pub score: u32,
}

/// Strictly linear-time `O(n)` zero-recursion JSON-RPC 2.0 / MCP payload inspector.
///
/// Extracts top-level `"method"` and `"params"."name"` in a single bounded pass
/// so `veriprox` can enforce per-route MCP tool allowlists/denylists and prompt-size
/// ceilings before `ForwardUpstream` — with zero recursion and zero ReDoS risk.
pub fn inspect_mcp_jsonrpc(body: &[u8], max_bytes: usize) -> McpInspection {
    let slice = &body[..body.len().min(max_bytes)];
    let mut method: Option<String> = None;
    let mut tool_name: Option<String> = None;

    // Track object nesting depth and whether we are currently inside top-level `"params"`.
    let mut depth = 0usize;
    let mut in_params_obj = false;
    let mut params_depth = 0usize;
    let mut expecting_key = false;
    let mut last_key_at_depth1: Option<String> = None;
    let mut last_key_in_params: Option<String> = None;

    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                if depth == 2 && last_key_at_depth1.as_deref() == Some("params") {
                    in_params_obj = true;
                    params_depth = depth;
                }
                expecting_key = true;
                i += 1;
            }
            b'}' => {
                if in_params_obj && depth == params_depth {
                    in_params_obj = false;
                }
                depth = depth.saturating_sub(1);
                expecting_key = false;
                i += 1;
            }
            b'[' => {
                depth += 1;
                expecting_key = false;
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                expecting_key = false;
                i += 1;
            }
            b',' => {
                expecting_key = true;
                i += 1;
            }
            b':' => {
                expecting_key = false;
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                while i < slice.len() {
                    if slice[i] == b'\\' && i + 1 < slice.len() {
                        i += 2;
                        continue;
                    }
                    if slice[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let val = std::str::from_utf8(&slice[start..i.min(slice.len())])
                    .unwrap_or("")
                    .to_string();
                if i < slice.len() {
                    i += 1;
                }

                if expecting_key {
                    if depth == 1 {
                        last_key_at_depth1 = Some(val);
                    } else if in_params_obj && depth == params_depth {
                        last_key_in_params = Some(val);
                    }
                    expecting_key = false;
                } else if depth == 1 && last_key_at_depth1.as_deref() == Some("method") {
                    method = Some(val);
                    last_key_at_depth1 = None;
                } else if in_params_obj
                    && depth == params_depth
                    && last_key_in_params.as_deref() == Some("name")
                {
                    tool_name = Some(val);
                    last_key_in_params = None;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    McpInspection {
        jsonrpc_method: method,
        tool_name,
        steps: slice.len(),
    }
}

/// Enforce MCP / JSON-RPC & LLM prompt-size policy deterministically.
/// Mirrors `Veriprox.Swarm.evalMcpPolicy` in `proofs/Veriprox/Swarm.lean`.
pub fn evaluate_mcp_policy(
    policy: &McpPolicyConfig,
    body: &[u8],
    max_inspect_bytes: usize,
) -> (Option<McpViolation>, McpInspection) {
    if !policy.enabled {
        return (
            None,
            McpInspection {
                jsonrpc_method: None,
                tool_name: None,
                steps: 0,
            },
        );
    }

    if let Some(max_prompt) = policy.max_prompt_bytes {
        if body.len() > max_prompt {
            return (
                Some(McpViolation {
                    rule: "mcp_prompt_size_exceeded",
                    detail: format!("payload {} bytes exceeds max_prompt_bytes {}", body.len(), max_prompt),
                    tool_name: None,
                    score: 85,
                }),
                McpInspection {
                    jsonrpc_method: None,
                    tool_name: None,
                    steps: 1,
                },
            );
        }
    }

    if body.is_empty() {
        return (
            None,
            McpInspection {
                jsonrpc_method: None,
                tool_name: None,
                steps: 0,
            },
        );
    }

    let insp = inspect_mcp_jsonrpc(body, max_inspect_bytes);

    if !policy.allowed_jsonrpc_methods.is_empty() {
        if let Some(m) = &insp.jsonrpc_method {
            if !policy.allowed_jsonrpc_methods.iter().any(|a| a == m) {
                return (
                    Some(McpViolation {
                        rule: "mcp_jsonrpc_method_denied",
                        detail: format!("JSON-RPC method '{}' not in allowlist", m),
                        tool_name: insp.tool_name.clone(),
                        score: 90,
                    }),
                    insp,
                );
            }
        }
    }

    if let Some(tool) = &insp.tool_name {
        // Explicit denylist ALWAYS wins over allowlist.
        if policy.denied_tools.iter().any(|d| d == tool) {
            return (
                Some(McpViolation {
                    rule: "mcp_tool_explicitly_denied",
                    detail: format!("MCP tool '{}' is explicitly denied", tool),
                    tool_name: Some(tool.clone()),
                    score: 95,
                }),
                insp,
            );
        }
        if !policy.allowed_tools.is_empty() && !policy.allowed_tools.iter().any(|a| a == tool) {
            return (
                Some(McpViolation {
                    rule: "mcp_tool_not_in_allowlist",
                    detail: format!("MCP tool '{}' is not in allowed_tools", tool),
                    tool_name: Some(tool.clone()),
                    score: 90,
                }),
                insp,
            );
        }
    }

    (None, insp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_mcp_tool_allowlist_and_denylist_linearly() {
        let policy = McpPolicyConfig {
            enabled: true,
            allowed_jsonrpc_methods: vec!["tools/call".to_string(), "tools/list".to_string()],
            allowed_tools: vec!["search_docs".to_string(), "get_status".to_string()],
            denied_tools: vec!["shell_exec".to_string()],
            max_prompt_bytes: Some(4096),
        };

        let ok_payload = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_docs","arguments":{"q":"rust"}}}"#;
        let (v, insp) = evaluate_mcp_policy(&policy, ok_payload, 4096);
        assert!(v.is_none());
        assert_eq!(insp.tool_name.as_deref(), Some("search_docs"));

        let evil_payload = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"cmd":"id"}}}"#;
        let (v, _) = evaluate_mcp_policy(&policy, evil_payload, 4096);
        assert_eq!(v.unwrap().rule, "mcp_tool_explicitly_denied");

        let unauth_tool = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_db","arguments":{}}}"#;
        let (v, _) = evaluate_mcp_policy(&policy, unauth_tool, 4096);
        assert_eq!(v.unwrap().rule, "mcp_tool_not_in_allowlist");
    }
}
