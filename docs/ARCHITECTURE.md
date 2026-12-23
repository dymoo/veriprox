# Veriprox Architecture & Trusted Computing Base (TCB)

`veriprox` is an agent-ready, Lean-verified, zero-`unsafe` (`#![forbid(unsafe_code)]`) reverse proxy, Day-0 intelligent WAF, native Cloudflare Tunnel client, and Day-1 Kubernetes ingress controller.

## 1. Layered Workspace Architecture

```
                         ┌─────────────────────────────────────────┐
                         │         veriprox-server (CLI)           │
                         │  HTTP/1.1 | HTTP/2 | HTTP/3 (QUIC)      │
                         │  TLS 1.2/1.3 | Pinned mTLS | ACME DNS01 │
                         │  Localhost Admin API | Prometheus       │
                         └───────┬──────────────────┬──────────────┘
                                 │                  │
              ┌──────────────────▼────┐        ┌────▼──────────────────┐
              │    veriprox-tunnel    │        │     veriprox-k8s      │
              │ Outbound QUIC/H2 edge │        │ Ingress / HTTPRoute   │
              │ Cap'n Proto tunnelrpc │        │ EndpointSlice watcher │
              │ Fail-closed AccessJWT │        │ EdgePolicy/WafPolicy  │
              └──────────┬────────────┘        └────┬──────────────────┘
                         │                          │ compiles to ProxyConfig
                         ▼                          ▼
              ┌────────────────────────────────────────────────────────┐
              │       veriprox-core  (#![forbid(unsafe_code)])         │
              │   Pure Sans-IO: ConnState::step(Event) -> Vec<Action>  │
              │                                                        │
              │  1. Strict HTTP/1.1 Framing Validator (no CL+TE)       │
              │  2. O(n) Anti-Evasion Canonicalizer (no .., %25, \)    │
              │  3. Deterministic Router (deny_paths > allowlists)     │
              │  4. Zero-Trust Gates (Peer IP / Tunnel / Access JWT)   │
              │  5. Day-0 O(n) WAF (Prefilter -> Tokenizers -> Schema  │
              │     -> Bounded Behavioral Scorer)                      │
              │  6. Mandatory Identity-Header Scrubbing                │
              │  7. Redacted Structured Access & WAF Telemetry         │
              └───────────────────────────┬────────────────────────────┘
                                          │ 1:1 correspondence
                                          ▼
              ┌────────────────────────────────────────────────────────┐
              │             proofs/  (Lean 4, zero `sorry`s)           │
              │  Framing | Canonical | Security | Waf | StateMachine   │
              └────────────────────────────────────────────────────────┘
```

## 2. Canonical Configuration Language

- **Standalone & Admin API**: Strictly typed canonical JSON (`#[serde(deny_unknown_fields)]`) with a published JSON Schema (`veriprox --schema`).
  - Eliminates bespoke DSL parsing ambiguities (`nginx.conf`, `Caddyfile`) and Jinja template footguns.
  - `--validate` produces machine-readable JSON diagnostics with error codes, RFC 6901 JSON Pointers, and remediation hints.
  - Atomic localhost Admin API (`127.0.0.1:2019` strictly enforced): `GET /config`, `POST /load`, `PATCH /config` (RFC 7396 merge patch) validate before swapping the `ArcSwap<ProxyConfig>` pointer and automatically roll back on any error.
- **Kubernetes Mode**: Standard `Ingress` / Gateway API `HTTPRoute` + strictly typed `veriprox.io/v1alpha1` CRDs (`EdgePolicy`, `WafPolicy`, `TunnelRoute`) + live `EndpointSlice` watching compile deterministically into the exact same validated `ProxyConfig`.

## 3. Day-0 Intelligent, Performant WAF (`O(n)`, Zero-ReDoS)

Instead of a slow backtracking regex ruleset (ModSecurity/PCRE), `veriprox-core::waf` implements a 4-layer linear-time pipeline:

1. **Canonicalization & Anti-Evasion Front Gate**: Rejects `..`, encoded dots/slashes (`%2e`, `%2f`, `%5c`), double-encoding (`%25xx`), backslashes, and control/NUL bytes in a single `O(n)` pass before routing or WAF inspection.
2. **Aho-Corasick Fast Prefilter + Structural Tokenizers**:
   - Benign traffic without suspicious markers exits the prefilter in a single linear scan without invoking deeper analyzers.
   - Lexical/structural tokenizers (`libinjection`-style SQLi fingerprinter, HTML/JS state-machine XSS detector, shell CMDi tokenizer, SSRF/cloud-metadata IP analyzer, residual path traversal detector) run in bounded `O(n)` with zero backtracking and low false positives (e.g., `"O'Reilly"` and `"x < 5"` pass cleanly).
3. **Positive-Security API Schema Enforcement**: Per-route `Content-Type` allowlists, required headers, per-route body caps, HTTP Parameter Pollution (duplicate query key) rejection, query param type checking (`int`/`bool`/`uuid`/`alphanumeric`), and an **iterative (zero-recursion) JSON structural validator** blocking deeply nested JSON bombs, excessive key counts, and prototype pollution (`__proto__`, `constructor`, `prototype`).
4. **Bounded-Memory Behavioral Risk Scorer**: Fixed-capacity FIFO eviction table (`max_behavior_entries`) tracking per-`(peer_ip, route_id)` 404 scanner sprays, 401/403 credential stuffing velocity, and repeat WAF offenders with configurable `Allow`, `ShadowLog` (dry-run), `Throttle` (429), `Block` (403), and `Abort` (connection reset) actions.

## 4. Trusted Computing Base (TCB) Boundary

We explicitly distinguish what is **formally verified in Lean 4** vs. what belongs to the **Trusted Computing Base**:

| Layer | Status | Notes |
|-------|--------|-------|
| `veriprox-core` framing, canonicalization, security gates, identity scrubbing, log redaction, WAF bounds/redaction, keep-alive tenant isolation | **Formally verified in Lean 4** (`proofs/`, 0 `sorry`s) + `#![forbid(unsafe_code)]` + E2E replay tests | 1:1 manual formalization kept structurally aligned with `crates/veriprox-core/src/`. Full automated Rust-to-Lean extraction (Charon/Aeneas) is a planned next step beyond this spike. |
| `veriprox-server`, `veriprox-tunnel`, `veriprox-k8s` | **`#![forbid(unsafe_code)]`** + deterministic offline E2E tests | Zero `unsafe` blocks anywhere in the workspace. |
| `rustls` + `ring`, `quinn` + `h3`, `hyper`, `tokio`, `kube-rs`, `jsonwebtoken` | **TCB (third-party Rust crates)** | Memory-safe Rust protocol/TLS/async libraries; `ring` contains audited C/ASM crypto primitives. |
| `rustc` / LLVM / libc / Linux kernel TCP/UDP/TLS stack | **TCB (toolchain & OS)** | Standard compiler and kernel execution substrate. |
| Cloudflare Edge (DNS / Access IdP / Tunnel Edge) | **External trust boundary** | `veriprox` enforces fail-closed Access JWT signature/`aud`/`iss` verification locally so misconfigured or deleted Access apps fail closed inside `veriprox`. |
