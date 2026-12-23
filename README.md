# veriprox

An **agent-ready, Lean 4-verified, zero-`unsafe` async Rust reverse proxy, Day-0 intelligent WAF, native Cloudflare Tunnel client, and Day-1 Kubernetes ingress controller**.

- **Zero `unsafe` across the entire workspace**: `#![forbid(unsafe_code)]` enforced at the Cargo workspace level across `veriprox-core`, `veriprox-server`, `veriprox-tunnel`, `veriprox-k8s`, and `veriprox-loadgen`.
- **Lean 4 formal verification (19 theorems, 0 `sorry`s)**: Proves request-smuggling impossibility (`CL+TE` / duplicate `CL`), bounded anti-evasion canonicalization, non-bypassable zero-trust gates (`OwnerOnly`, `InternalOnly`, `TunnelOnly`, `AccessGated`, `Host == SNI`), mandatory identity-header scrubbing, log/WAF telemetry redaction, ReDoS-free `O(n)` WAF termination, and keep-alive upstream tenant isolation.
- **First-class HTTP/3 (QUIC) + HTTP/2 + HTTP/1.1**: Native `quinn` + `h3` + `rustls` with `Alt-Svc` advertisement, ALPN negotiation, TLS 1.2/1.3, pluggable ACME DNS-01, and **pinned per-origin mTLS upstreams** (custom server CA pool, client leaf auth, exact DNS SAN + `Host == SNI`).
- **Day-0 Intelligent `O(n)` WAF**: Aho-Corasick fast prefilter + `libinjection`-style SQLi fingerprinter + HTML/JS state-machine XSS detector + shell CMDi / SSRF / cloud-metadata analyzers + iterative positive-security JSON schema enforcement (blocking JSON bombs & prototype pollution) + bounded-memory behavioral risk scorer (`Allow` / `ShadowLog` / `Throttle` / `Block` / `Abort`).
- **Agent-Ready DevOps UX**: Strictly typed canonical JSON config (`#[serde(deny_unknown_fields)]`), machine-readable `--validate` errors with JSON Pointers, `--schema`, `--explain`, and atomic localhost Admin API (`GET /config`, `POST /load`, `PATCH /config` with automatic rollback on invalid config, `GET /waf/traces`, `GET /metrics`).
- **Day-1 Kubernetes Support (`kube-rs`)**: Watches `Ingress` / Gateway API `HTTPRoute` + `veriprox.io/v1alpha1` CRDs (`EdgePolicy`, `WafPolicy`, `TunnelRoute`) + live `EndpointSlice` pods (eliminating MetalLB IP-per-app sprawl and stale reloads), with a hardened Pod Security `restricted` Kustomize pack in [`k8s/`](k8s/).
- **Native Cloudflare Tunnel + Fail-Closed Access JWT**: Outbound QUIC `veriprox-tunnel` client with Cap'n Proto-aligned `tunnelrpc` framing, fail-closed `Cf-Access-Jwt-Assertion` verification (`RS256`/`ES256`, JWKS caching/rotation, `iss` + `aud` enforcement), and a deterministic in-process mock edge server for offline E2E replay tests.

---

## Quick Start (Hermetic Local Sandbox)

```bash
# 1. Build the single 13 MiB zero-unsafe binary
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

### Atomic Localhost Admin API (`127.0.0.1:2019`)

```bash
curl -s http://127.0.0.1:2019/health
curl -s http://127.0.0.1:2019/config | jq .
curl -s "http://127.0.0.1:2019/explain?host=hooks.example.com&path=/webhooks/github&method=POST" | jq .
curl -s http://127.0.0.1:2019/waf/traces | jq .
curl -s http://127.0.0.1:2019/metrics

# Zero-downtime atomic reload (invalid configs return HTTP 422 and auto-rollback)
curl -s -X POST http://127.0.0.1:2019/load --data-binary @examples/standalone.json

# RFC 7396 JSON Merge Patch (e.g., toggle WAF to shadow_log atomically)
curl -s -X PATCH http://127.0.0.1:2019/config -d '{"waf":{"default_action":"shadow_log"}}'
```

---

## Workspace Layout

| Path | Description |
|---|---|
| [`crates/veriprox-core`](crates/veriprox-core) | Pure Sans-IO state machine (`ConnState::step`), HTTP/1.1 parser, anti-evasion canonicalizer, zero-trust gates, header scrubber, log redactor, router, and Day-0 `O(n)` WAF |
| [`crates/veriprox-server`](crates/veriprox-server) | Thin async shell (`veriprox` CLI), HTTP/1.1 + HTTP/2 + HTTP/3 QUIC listeners, TLS/mTLS/ACME, upstream pool, Admin API, Prometheus metrics, and offline E2E replay suite |
| [`crates/veriprox-tunnel`](crates/veriprox-tunnel) | Native outbound QUIC Cloudflare Tunnel state machine, Cap'n Proto-aligned `tunnelrpc` codec, fail-closed Cloudflare Access JWT verifier, and `MockCfEdge` |
| [`crates/veriprox-k8s`](crates/veriprox-k8s) | Kubernetes controller (`kube-rs`), `EdgePolicy`/`WafPolicy`/`TunnelRoute` CRDs, and deterministic `Ingress`/`HTTPRoute`/`EndpointSlice` compiler |
| [`proofs/`](proofs) | Lean 4.14.0 formal verification project (19 proved theorems, zero `sorry`s) |
| [`k8s/`](k8s) | Hardened Kustomize manifests (`PodSecurity: restricted`, non-root, read-only rootfs, drop `ALL`, `NetworkPolicy`, CRDs) |
| [`benches/`](benches) | Zero-`unsafe` HTTP/1.1 + HTTP/2 + HTTP/3 load generator (`veriprox-loadgen`) and reproducible benchmark runner |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Layered architecture, config language design, and explicit TCB boundary |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Sanitized migration guide mapping a multi-layer homelab/k3s ingress stack onto `veriprox` |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Full benchmark methodology, numbers, and bottleneck analysis |

---

## Lean 4 Formal Verification (`proofs/`)

All 19 security and correctness theorems compile cleanly under **Lean 4.14.0** with **zero `sorry`s** (verified via `lake build` and `#print axioms` — only standard core axioms `propext`/`Quot.sound` or zero axioms):

```bash
cd proofs && lake build
```

| Module | Proved Theorems | Rust Correspondence |
|---|---|---|
| [`Veriprox/Framing.lean`](proofs/Veriprox/Framing.lean) | `smuggling_cl_te_impossible`, `duplicate_cl_impossible`, `framing_implies_bounded_body`, `host_sni_mismatch_rejected` | `crates/veriprox-core/src/http1.rs`, `security.rs` |
| [`Veriprox/Canonical.lean`](proofs/Veriprox/Canonical.lean) | `canonicalize_bounded_steps`, `canonicalize_rejects_evasion`, `canonicalize_output_free_of_traversal` | `crates/veriprox-core/src/canonical.rs` |
| [`Veriprox/Security.lean`](proofs/Veriprox/Security.lean) | `owner_gate_non_bypassable`, `internal_gate_non_bypassable`, `tunnel_gate_non_bypassable`, `access_gate_non_bypassable`, `scrub_removes_all_identity_headers`, `log_redaction_headers_absent`, `log_redaction_query_absent` | `crates/veriprox-core/src/security.rs` |
| [`Veriprox/Waf.lean`](proofs/Veriprox/Waf.lean) | `waf_bounded_steps_redos_free`, `waf_preserves_log_redaction` | `crates/veriprox-core/src/waf/` |
| [`Veriprox/StateMachine.lean`](proofs/Veriprox/StateMachine.lean) | `forward_upstream_implies_all_invariants`, `upstream_response_tenant_isolation`, `bounded_buffer_invariant` | `crates/veriprox-core/src/state_machine.rs` |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the exact Trusted Computing Base (TCB) boundary (`rustls`/`ring`, `quinn`/`h3`, `tokio`, `kube`, `rustc`/LLVM, Linux kernel) and notes on manual 1:1 Lean correspondence vs. future Charon/Aeneas extraction.

---

## Verification & Offline Replay Test Suite

Run all 33 deterministic offline unit + E2E replay tests (HTTP/1.1 keep-alive/chunked/smuggling, canonicalization evasion, Day-0 WAF + behavioral escalation + trace redaction, HTTP/2 + HTTP/3 QUIC + `Alt-Svc`, pinned mTLS upstream with exact SAN, native QUIC Cloudflare Tunnel + fail-closed Access JWT, K8s CRD rendering & `EndpointSlice` reconciliation, and atomic `POST /load` reload/rollback):

```bash
cargo test --workspace
```

---

## Benchmarks Summary (`veriprox` vs. `caddy v2.11.9`)

Measured on Linux amd64 (32 vCPU, 32 concurrent connections, 5s per run, 0 errors; see [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for full details):

| Proxy | Protocol | Throughput (req/s) | p50 (µs) | p99 (µs) | RSS Memory |
|---|---|---:|---:|---:|---:|
| **`veriprox` (WAF-off)** | HTTP/1.1 | 14,984 | 1,620 | 9,628 | **11.1 MiB** |
| **`veriprox` (WAF-on)** | HTTP/1.1 | 15,047 | 1,710 | 7,875 | **6.9 MiB** |
| `caddy v2.11.9` | HTTP/1.1 | **39,071** | **551** | **4,685** | 69.5 MiB |
| **`veriprox` (WAF-off)** | HTTP/2 (TLS) | **20,436** | **1,407** | **4,096** | **17.9 MiB** |
| **`veriprox` (WAF-on)** | HTTP/2 (TLS) | **20,072** | **1,413** | **4,472** | **16.3 MiB** |
| `caddy v2.11.9` | HTTP/2 (TLS) | 10,353 | 2,428 | 10,973 | 70.2 MiB |
| **`veriprox` (WAF-off)** | HTTP/3 (QUIC) | **19,273** | **1,419** | **5,049** | **28.7 MiB** |
| **`veriprox` (WAF-on)** | HTTP/3 (QUIC) | **14,266** | **1,859** | **7,492** | **28.4 MiB** |
| `caddy v2.11.9` | HTTP/3 (QUIC) | 9,752 | 2,659 | 11,033 | 74.4 MiB |

---

## Honest Spike Findings & Remaining Gaps

1. **What worked extraordinarily well**:
   - Structuring the core as a pure, `#![forbid(unsafe_code)]` Sans-IO state machine made both deterministic offline E2E testing and 1:1 Lean 4 formal verification straightforward and fast.
   - `veriprox` achieves **~2× higher HTTP/2 and HTTP/3 throughput** than Caddy with **2.6–10× lower RSS memory**, and enabling the Aho-Corasick + lexical tokenizer WAF adds **< 1.8% overhead** on benign HTTP/2 traffic.
2. **Where gaps remain before production cutover**:
   - **Live Cloudflare Edge wire interop**: `veriprox-tunnel` implements the outbound QUIC transport (`argotunnel`), Cap'n Proto segment framing, control-plane state machine, and fail-closed Access JWT verifier tested against `MockCfEdge`, but live Cloudflare edge cutover requires compiling the exact official `tunnelrpc.capnp` schema via `capnp-rust` and testing against a live Cloudflare sandbox tunnel.
   - **HTTP/1.1 mutex contention**: Hoisting the immutable `WafPrefilter` out of `StdMutex<WafEngine>` and sharding `BehaviorEngine` will close the plain HTTP/1.1 throughput gap vs. Caddy/Nginx.
   - **Automated Rust-to-Lean extraction**: Proofs are currently a 1:1 structural formalization in Lean 4; wiring Charon/Aeneas extraction from `veriprox-core` would close the manual correspondence gap.
   - **ACME DNS-01 live issuance**: Config/validation and provider planning are wired; live Let's Encrypt order/TXT-polling automation and hot cert reload remain a follow-up milestone.

## License

Dual-licensed under MIT OR Apache-2.0.
