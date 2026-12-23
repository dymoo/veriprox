# veriprox

An **agent-ready, Lean 4-verified, zero-`unsafe` async Rust reverse proxy, Day-0 intelligent WAF, anti-agent-swarm shield, deep Prometheus/Loki telemetry engine, native Cloudflare Tunnel client, and Day-1 Kubernetes ingress controller**.

- **Zero `unsafe` across the entire workspace**: `#![forbid(unsafe_code)]` enforced at the Cargo workspace level across all 5 crates.
- **Lean 4 formal verification (26 theorems, 0 `sorry`s)**: Proves request-smuggling impossibility (`CL+TE` / duplicate `CL`), bounded anti-evasion canonicalization, non-bypassable zero-trust gates (`OwnerOnly`, `InternalOnly`, `TunnelOnly`, `AccessGated`, `Host == SNI`), mandatory identity-header scrubbing, log/WAF redaction, ReDoS-free `O(n)` WAF termination, Sybil-proof `O(1)` Count-Min Sketch memory, hard concurrency & cost-weighted budget ceilings, trap-path non-bypassability, MCP tool allowlist/denylist enforcement, OODA-loop error masking, and keep-alive upstream tenant isolation.
- **Beats Caddy v2.11.9 across HTTP/1.1, HTTP/2, and HTTP/3 — even with full WAF + JA4 profiling + Prometheus telemetry enabled**: **81.7k req/s** H1, **57.8k req/s** H2 (**3.36× Caddy**), **49.3k req/s** H3 (**3.08× Caddy**) at **10–35 MiB RSS** (2–6× less memory than Caddy).
- **Modern Protocols**: Native HTTP/3 (QUIC `quinn` + `h3`), HTTP/2, HTTP/1.1, RFC 6455 WebSocket (`101 Switching Protocols`), SSE, TLS 1.2/1.3, `Alt-Svc`, ALPN, pinned per-origin mTLS upstreams (exact DNS SAN + `Host == SNI`), multi-endpoint round-robin + sticky-cookie LB, active health probes + passive outlier ejection, and graceful SIGTERM draining.
- **Anti-Agent-Swarm Shield + TLS/HTTP Client Profiling**:
  - Live **TLS ClientHello JA4** socket-peek fingerprinter + **HTTP JA4H** client profiler (`BrowserModern`, `PythonAgent`, `NodeAgent`, `GoClient`, `HeadlessAutomation`, `SpoofedBrowserUa`).
  - Lock-free prefilter + 64-way sharded behavioral/swarm engine with Sybil-proof Count-Min Sketches (`/24`/`/48` + JA4), per-route Swarm Defense Mode, hard `max_in_flight` concurrency caps, cost-weighted rolling budgets (+ dynamic `X-Veriprox-Cost` feedback), runaway retry-loop circuit breaker, honeypot `trap_paths` with cluster poisoning, uniform error masking, bounded adaptive tarpit, and `O(n)` **MCP / JSON-RPC tool allowlists & denylists**.
- **Deep Prometheus & Loki/Alloy Observability**:
  - Dedicated peer-CIDR-gated `:2020/metrics` listener with bounded-cardinality RED metrics, latency histograms, client profiles, WAF/swarm telemetry, native pure-Rust X.509 server & pinned-mTLS cert expiry + active probes (`x509-parser`, zero `openssl` subprocesses), tunnel HA metrics, and process RSS/FD gauges.
  - Loki/Alloy-native structured JSON access/security logs (built strictly from Lean-redacted records, native `2xx` healthcheck noise suppression, optional async Loki push sink for standalone VMs).
  - Ships `k8s/servicemonitor.yaml`, `k8s/prometheus-rules.yaml`, and `k8s/grafana-dashboard.yaml`.
- **Day-1 Kubernetes & Native Cloudflare Tunnel**: Watches `Ingress`/`HTTPRoute`/`EndpointSlice` + `veriprox.io/v1alpha1` CRDs (`EdgePolicy`, `WafPolicy`, `TunnelRoute`); outbound QUIC `veriprox-tunnel` client + fail-closed `Cf-Access-Jwt-Assertion` verifier (`RS256`/`ES256`, JWKS caching/rotation).

---

## Quick Start (Hermetic Local Sandbox)

```bash
# 1. Build the single zero-unsafe binary
cargo build --release --workspace

# 2. Validate canonical JSON config (structured machine-readable output)
./target/release/veriprox --config examples/standalone.json --validate

# 3. Explain route matching & security gate selection before applying
./target/release/veriprox --config examples/standalone.json --explain POST hooks.example.com /webhooks/github

# 4. Export canonical JSON Schema or Kubernetes CRDs
./target/release/veriprox --schema > veriprox.schema.json
./target/release/veriprox --k8s-crds > k8s/crds.yaml

# 5. Run standalone (unprivileged, starts in milliseconds)
./target/release/veriprox --config examples/standalone.json
```

### Atomic Localhost Admin API (`127.0.0.1:2019`) & Metrics (`127.0.0.1:2020`)

```bash
curl -s http://127.0.0.1:2019/health
curl -s http://127.0.0.1:2019/config | jq .
curl -s "http://127.0.0.1:2019/explain?host=hooks.example.com&path=/webhooks/github&method=POST" | jq .
curl -s http://127.0.0.1:2019/waf/traces | jq .
curl -s http://127.0.0.1:2020/metrics

# Zero-downtime atomic reload (invalid configs return HTTP 422 and auto-rollback)
curl -s -X POST http://127.0.0.1:2019/load --data-binary @examples/standalone.json

# RFC 7396 JSON Merge Patch (e.g., toggle WAF to shadow_log atomically)
curl -s -X PATCH http://127.0.0.1:2019/config -d '{"waf":{"default_action":"shadow_log"}}'
```

---

## Lean 4 Formal Verification (`proofs/`)

All **26 security, framing, WAF, anti-swarm, and state-machine theorems** compile cleanly under **Lean 4.14.0** with **zero `sorry`s** (verified via `lake build` and `#print axioms`):

```bash
cd proofs && lake build
```

| Module | Proved Theorems (26 Total) | Rust Correspondence |
|---|---|---|
| [`Veriprox/Framing.lean`](proofs/Veriprox/Framing.lean) | `smuggling_cl_te_impossible`, `duplicate_cl_impossible`, `framing_implies_bounded_body`, `host_sni_mismatch_rejected` | `crates/veriprox-core/src/http1.rs`, `security.rs` |
| [`Veriprox/Canonical.lean`](proofs/Veriprox/Canonical.lean) | `canonicalize_bounded_steps`, `canonicalize_rejects_evasion`, `canonicalize_output_free_of_traversal` | `crates/veriprox-core/src/canonical.rs` |
| [`Veriprox/Security.lean`](proofs/Veriprox/Security.lean) | `owner_gate_non_bypassable`, `internal_gate_non_bypassable`, `tunnel_gate_non_bypassable`, `access_gate_non_bypassable`, `scrub_removes_all_identity_headers`, `log_redaction_headers_absent`, `log_redaction_query_absent` | `crates/veriprox-core/src/security.rs` |
| [`Veriprox/Waf.lean`](proofs/Veriprox/Waf.lean) | `waf_bounded_steps_redos_free`, `waf_preserves_log_redaction` | `crates/veriprox-core/src/waf/` |
| [`Veriprox/Swarm.lean`](proofs/Veriprox/Swarm.lean) | `cms_memory_strictly_bounded`, `trap_path_always_aborts`, `concurrency_ceiling_enforced`, `cost_budget_enforced`, `mcp_denied_tool_always_rejected`, `mcp_allowlist_enforced`, `error_masking_hides_upstream_details` | `crates/veriprox-core/src/waf/{swarm,mcp}.rs` |
| [`Veriprox/StateMachine.lean`](proofs/Veriprox/StateMachine.lean) | `forward_upstream_implies_all_invariants`, `upstream_response_tenant_isolation`, `bounded_buffer_invariant` | `crates/veriprox-core/src/state_machine.rs` |

---

## Benchmarks Summary (`veriprox` vs. `caddy v2.11.9`)

Measured on Linux amd64 (32 vCPU, 32 concurrent persistent connections, 5s per run, 0 errors; see [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)):

| Proxy | Protocol | Throughput (req/s) | p50 (µs) | p99 (µs) | RSS Memory |
|---|---|---:|---:|---:|---:|
| **`veriprox` (WAF-off)** | HTTP/1.1 | **81,741** | 383 | **624** | **10.2 MiB** |
| **`veriprox` (WAF-on)** | HTTP/1.1 | **78,701** | 395 | **693** | **11.5 MiB** |
| `caddy v2.11.9` | HTTP/1.1 | 74,489 | **298** | 2,158 | 65.8 MiB |
| **`veriprox` (WAF-off)** | HTTP/2 (TLS + JA4) | **57,831** | **524** | **1,055** | **19.9 MiB** |
| **`veriprox` (WAF-on)** | HTTP/2 (TLS + JA4) | **53,127** | **557** | **1,353** | **19.6 MiB** |
| `caddy v2.11.9` | HTTP/2 (TLS) | 17,195 | 1,542 | 5,225 | 71.8 MiB |
| **`veriprox` (WAF-off)** | HTTP/3 (QUIC) | **49,281** | **601** | **1,198** | **32.4 MiB** |
| **`veriprox` (WAF-on)** | HTTP/3 (QUIC) | **44,566** | **647** | **1,724** | **34.6 MiB** |
| `caddy v2.11.9` | HTTP/3 (QUIC) | 16,004 | 1,643 | 5,371 | 73.3 MiB |

---

## Verification & Documentation

```bash
cargo test --workspace   # 39 deterministic offline unit + E2E replay tests
cd proofs && lake build  # 26 Lean 4 theorems, 0 sorrys
```

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Architecture, observability model, anti-swarm defense, and TCB boundary
- [`docs/MIGRATION.md`](docs/MIGRATION.md) — Sanitized migration guide from a multi-layer homelab/k3s ingress stack
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — Reproducible benchmark methodology and results

## License

Dual-licensed under MIT OR Apache-2.0.
