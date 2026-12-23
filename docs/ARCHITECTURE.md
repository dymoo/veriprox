# Veriprox Architecture, Observability & Trusted Computing Base (TCB)

`veriprox` is an agent-ready, Lean 4-verified, zero-`unsafe` (`#![forbid(unsafe_code)]`) reverse proxy, Day-0 intelligent WAF, anti-agent-swarm shield, native Cloudflare Tunnel client, deep Prometheus/Loki telemetry exporter, and Day-1 Kubernetes ingress controller.

## 1. Layered Workspace Architecture

```
                         ┌───────────────────────────────────────────────┐
                         │            veriprox-server (CLI)              │
                         │  HTTP/1.1 + WS 101 | HTTP/2 | HTTP/3 (QUIC)   │
                         │  TLS ClientHello JA4 Peek | Pinned mTLS       │
                         │  Dedicated :2020 Prometheus | Pure-Rust X.509 │
                         │  Loki/Alloy JSON Logs | Atomic Admin API      │
                         └───────────┬──────────────────────┬────────────┘
                                     │                      │
                  ┌──────────────────▼────┐          ┌──────▼─────────────────┐
                  │    veriprox-tunnel    │          │     veriprox-k8s       │
                  │ Outbound QUIC/H2 edge │          │ Ingress / HTTPRoute    │
                  │ Cap'n Proto tunnelrpc │          │ EndpointSlice watcher  │
                  │ Fail-closed AccessJWT │          │ EdgePolicy/WafPolicy   │
                  └──────────┬────────────┘          └──────┬─────────────────┘
                             │                              │ compiles to ProxyConfig
                             ▼                              ▼
                  ┌──────────────────────────────────────────────────────────┐
                  │       veriprox-core  (#![forbid(unsafe_code)])           │
                  │   Pure Sans-IO: ConnState::step(Event) -> Vec<Action>    │
                  │                                                          │
                  │  1. Strict HTTP/1.1 Framing Validator (no CL+TE)         │
                  │  2. O(n) Anti-Evasion Canonicalizer (no .., %25, \)      │
                  │  3. Deterministic Router (deny_paths > allowlists)       │
                  │  4. Zero-Trust Gates (Peer IP / Tunnel / Access JWT)     │
                  │  5. TLS JA4 + HTTP JA4H Client Profiler (UA mismatch)    │
                  │  6. Anti-Agent-Swarm Shield (CMS sketches, budgets,      │
                  │     concurrency caps, loop breaker, trap_paths, masking) │
                  │  7. Day-0 O(n) WAF + MCP JSON-RPC Tool Policy (64-shard) │
                  │  8. Mandatory Identity-Header Scrubbing & Log Redaction  │
                  └────────────────────────────┬─────────────────────────────┘
                                               │ 1:1 correspondence
                                               ▼
                  ┌──────────────────────────────────────────────────────────┐
                  │             proofs/  (Lean 4, 26 theorems, 0 sorry)      │
                  │  Framing | Canonical | Security | Waf | Swarm | State    │
                  └──────────────────────────────────────────────────────────┘
```

## 2. Deep Monitoring & Logging at the Core

- **Dedicated `:2020/metrics` + `/healthz` + `/readyz` Listener** guarded by `observability.metrics_allowed_cidrs` on transport peer IP.
- **Strictly Bounded-Cardinality Prometheus Metrics** (never raw URL paths, never raw client IPs):
  - **RED + Histograms**: `veriprox_http_requests_total{route,protocol,method,status_class}`, `veriprox_http_request_duration_seconds_{bucket,sum,count}`, `veriprox_active_connections`, `veriprox_websocket_upgrades_total`.
  - **Client Profiling**: `veriprox_client_profiles_total{class}` (`browser_modern`, `python_agent`, `node_agent`, `go_client`, `api_client_curl`, `headless_automation`, `spoofed_browser_ua`, `unknown`).
  - **WAF, MCP & Anti-Swarm**: `veriprox_waf_decisions_total`, `veriprox_waf_signals_total`, `veriprox_swarm_events_total`, `veriprox_swarm_pressure_percent`, `veriprox_swarm_in_flight_requests`, `veriprox_tarpit_active`, `veriprox_gate_decisions_total`, `veriprox_access_jwt_verifications_total`.
  - **Native Pure-Rust X.509 Cert Expiry & Active Prober** (zero `openssl` subprocesses): `veriprox_tls_server_cert_not_after_seconds`, `veriprox_upstream_mtls_cert_not_after_seconds{route,kind}`, `veriprox_upstream_mtls_probe_success{route}`, `veriprox_upstream_healthy{route,endpoint}`.
  - **Tunnel, Control Plane & Process**: `veriprox_tunnel_ha_connections`, `veriprox_config_generation`, `veriprox_config_last_reload_timestamp_seconds`, `veriprox_process_resident_memory_bytes`, `veriprox_process_open_fds`, `veriprox_build_info`.
- **Loki/Alloy-Native Structured JSON Logging**:
  - Emits low-cardinality JSON access & security logs built strictly from the Lean-verified `RedactedLogRecord`, suppresses configured `2xx` healthcheck paths natively (`drop_healthcheck_2xx_paths`), and supports an optional non-blocking batching Loki HTTP push sink (`observability.loki_push_url`) for standalone VMs.
- **Ready-to-Apply K8s Observability Pack**: [`k8s/servicemonitor.yaml`](../k8s/servicemonitor.yaml), [`k8s/prometheus-rules.yaml`](../k8s/prometheus-rules.yaml), and [`k8s/grafana-dashboard.yaml`](../k8s/grafana-dashboard.yaml).

## 3. Anti-Agent-Swarm Protection & Client Profiling

1. **TLS ClientHello JA4 + HTTP JA4H Profiling**: Non-consuming `tcp.peek()` parses TLS ClientHello (version, GREASE-filtered ciphers, extensions, ALPN, SNI) before `rustls` handshake, cross-checked against HTTP headers (`Sec-Fetch-*`, `Accept-Language`, `User-Agent`) to classify clients and flag `SpoofedBrowserUa`.
2. **Sybil-Proof Distributed Swarm Clustering**: Fixed 4×256 Count-Min Sketches (`O(1)` memory, proved bounded in Lean 4) track `/24` (`/48`) subnets and JA4 clusters across IP rotation, plus per-route aggregate 4xx anomaly detection triggering **Swarm Defense Mode**.
3. **Cost-Weighted Budgets & Concurrency Caps**: Hard `max_in_flight` and `max_principal_in_flight`, base `request_cost` + dynamic upstream `X-Veriprox-Cost` debit (e.g., GPU tokens), and runaway identical-request retry-loop circuit breaking.
4. **OODA-Loop Starvation**: Honeypot `trap_paths` that immediately abort and poison the caller's JA4/subnet cluster, uniform error masking (`{"error":"denied"}`) under swarm pressure, and semaphore-bounded adaptive tarpitting.
5. **MCP / JSON-RPC Layer-7 Guardrails**: Single-pass `O(n)` zero-recursion JSON-RPC inspection enforcing `allowed_jsonrpc_methods`, `allowed_tools`, `denied_tools`, and `max_prompt_bytes` before `ForwardUpstream`.

## 4. Trusted Computing Base (TCB) Boundary

| Layer | Status | Notes |
|---|---|---|
| `veriprox-core` framing, canonicalization, gates, scrubbing, log redaction, WAF bounds/redaction, anti-swarm CMS/concurrency/budget/trap/MCP/masking, keep-alive isolation | **Formally verified in Lean 4** (26 theorems, 0 `sorry`s) + `#![forbid(unsafe_code)]` | 1:1 structural formalization; automated Charon/Aeneas extraction is a follow-up milestone. |
| `veriprox-server`, `veriprox-tunnel`, `veriprox-k8s` | **`#![forbid(unsafe_code)]`** + 39 deterministic offline tests | Zero `unsafe` blocks anywhere in the workspace. |
| `rustls` + `ring`, `quinn` + `h3`, `hyper`, `tokio`, `kube-rs`, `x509-parser`, `jsonwebtoken` | **TCB (third-party crates)** | Memory-safe Rust protocol/TLS/async crates (`ring` contains audited C/ASM crypto). |
| `rustc` / LLVM / libc / Linux kernel | **TCB (toolchain & OS)** | Standard compiler and kernel substrate. |
