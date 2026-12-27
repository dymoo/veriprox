# Veriprox Architecture, Blood Design Choices & Trusted Computing Base (TCB)

`veriprox` is an agent-ready, formally verified reverse proxy, Day-0 `O(n)` WAF, anti-agent-swarm shield, native Cloudflare Tunnel control-plane & Access JWT verifier, Prometheus/OpenMetrics/Loki observability engine, and Day-1 Kubernetes ingress controller — designed idiomatically in **Blood (`v0.0.25`)** with **executable `pkg/verify` verification** and **Lean 4.14.0 proofs (`proofs/`)**.

---

## 1. Idiomatic Blood Architecture (Not a Direct Rust Port)

In the earlier Rust spike (commit `da97573`), keeping the proxy core Sans-IO, non-bypassable, and testable required manual event/action boilerplate and discipline. In Blood, those invariants move into **compiler-checked types, capability ceilings, and built-in model checking**:

```text
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                 veriprox_server (veriprox.server.main)                  │
  │  Bounded Channel<Fd> Worker Pool | Linear StickyUpstreamConn            │
  │  @derive(http.Api) Admin API (:2019) | pkg/metrics :2020/metrics        │
  │  AuditSink (consumes linear RedactedAuditLog) | @derive(cli.Command)    │
  └───────────────┬─────────────────────────────────────────┬───────────────┘
                  │                                         │
    ┌─────────────▼──────────────────┐        ┌─────────────▼────────────────┐
    │      veriprox_tunnel           │        │         veriprox_k8s         │
    │  caps: [.Clock]                │        │  EdgePolicy/WafPolicy/       │
    │  TunnelTransport service       │        │  TunnelRoute CRDs (pkg/yaml) │
    │  MockEdge deterministic layer  │        │  EndpointSlice compiler      │
    │  pkg/jwt Access JWT verifier   │        │  http.Client watcher (Stub)  │
    └─────────────┬──────────────────┘        └─────────────┬────────────────┘
                  │                                         │
                  └────────────────────┬────────────────────┘
                                       ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                 veriprox_core  (caps: [] — ZERO I/O, ZERO FFI!)         │
  │                                                                         │
  │  1. Strict HTTP/1.1 Framing Validator (rejects CL+TE, dup CL, bare LF)  │
  │  2. Single-Pass O(n) Anti-Evasion Canonicalizer (no .., %25, %2f, \)    │
  │  3. trie.IpTable (CIDR) + trie.RadixMap (path prefixes & deny_paths)    │
  │  4. Zero-Trust Gates (Peer IP / Tunnel / Access JWT / Host == SNI)      │
  │  5. Raw TLS ClientHello JA4 + HTTP JA4H Client Profiler                 │
  │  6. Day-0 O(n) WAF (@budget(max_heap_allocs: 0) prefilter, 3-context    │
  │     SQLi tokenizer, XSS, CMDi/SSRF, iterative JSON schema, SecureMap)   │
  │  7. Anti-Agent-Swarm Shield (sketch.{CountMin,HyperLogLog,Bloom},       │
  │     ratelimit.KeyedLimiter GCRA, jsonrpc MCP tool guard)                │
  │  8. Sealed `linear struct ForwardPermit` + `linear struct RedactedAuditLog` │
  └──────────────────────────┬──────────────────────────┬───────────────────┘
                             │                          │
                             ▼                          ▼
  ┌─────────────────────────────────────┐  ┌────────────────────────────────┐
  │       Blood `pkg/verify`            │  │     Lean 4 (`proofs/`)         │
  │  Spec.explore (BFS safety)          │  │  26 theorems, 0 sorrys         │
  │  Spec.refine_out (real step_conn)   │  │  Framing | Canonical | Gates   │
  │  Spec.liveness (Tarjan SCC)         │  │  WAF | Swarm | StateMachine    │
  │  verify.assert_all_break (4 mutants)│  └────────────────────────────────┘
  │  verify.property (shrinking Tape)   │
  └─────────────────────────────────────┘
```

### Key Blood Primitives Exploited

1. **Compiler-Enforced `caps: []` Core**:
   - `packages/veriprox_core/package.blood` sets `caps: []` and depends exclusively on `caps: []` pure Blood packages (`trie`, `sketch`, `ratelimit`, `jsonrpc`, `jwt`).
   - Any attempt to call `std.sys.Fs`, `std.sys.Net`, `std.sys.Clock`, `std.sys.Env`, `std.sys.Process`, or FFI inside `veriprox_core` fails compilation.
2. **Sealed Linear Capability Tokens**:
   - Blood seals construction and destructuring of `linear struct`s to their home namespace (`veriprox.core`).
   - `ForwardPermit` can ONLY be minted by `evaluate_request_pipeline(...)` after all 7 security/WAF/swarm/scrubbing stages succeed, and MUST be consumed via `permit.complete(...)` or `permit.abort(...)` — making both **security-gate bypasses** and **swarm concurrency-slot leaks** compile-time errors.
   - `RedactedAuditLog` can ONLY be minted by `RedactedAuditLog.build(...)`, which unconditionally replaces sensitive headers and query parameters with `[REDACTED]` before `AuditSink` can ever see the log.
   - `StickyUpstreamConn` wraps linear `std.os.Fd` so persistent upstream keep-alive connections can never leak file descriptors across worker exits or endpoint failovers.
3. **First-Class Effect Services (`service` / `layer` / `provide`)**:
   - `Upstream` (`Upstream.Tcp` vs `Upstream.Mock`)
   - `AuditSink` (`AuditSink.Stderr` vs `AuditSink.Memory` vs `AuditSink.Null`)
   - `AdminApi` (`@derive(http.Api)` -> `AdminApi.Http.App` + `AdminApi.Http.Client` + `http.Call.Loopback`)
   - `AccessJwks` (`AccessJwks.Static` for deterministic offline JWT testing)
   - `TunnelTransport` (`TunnelTransport.MockEdge` exercising the real wire codec)
   - `http.Client` in `veriprox_k8s` (`http.Client.Stub` for zero-socket K8s API reconciliation tests)
4. **Executable Formal Verification (`pkg/verify`)**:
   - `Spec.explore` exhaustively checks every reachable state of `ConnState`.
   - `Spec.refine_out` proves the **actual compiled `step_conn` implementation** matches the model's states and outputs on every reachable edge.
   - `Spec.liveness` proves `SlotHeld ~> SlotFree` under weak fairness.
   - `verify.assert_all_break` plants 4 real security bugs (`skip_gate`, `skip_waf`, `skip_scrub`, `leak_tenant`) and fails the test suite if ANY mutant survives — guaranteeing our safety invariants are non-vacuous.
   - `verify.property` runs ShortLex-shrinking `std.Tape` fuzzing against CL+TE smuggling, canonicalization, log redaction, and `CountMin` non-underestimation.
5. **High-Performance Pure-Blood Data Structures**:
   - `trie.IpTable<bool>` (8-bit-stride IPv4/IPv6 CIDR matching for peer gates & `:2020/metrics` ACLs)
   - `trie.RadixMap<T>` (compressed Patricia trie for host path prefixes & `deny_paths`)
   - `sketch.CountMin` (`add_conservative_hash` with BLAKE3 pre-hashing), `sketch.HyperLogLog` (distinct cluster cardinality), `sketch.Bloom` (O(1) poisoned-cluster filter), `sketch.Kll` (streaming latency quantiles)
   - `ratelimit.KeyedLimiter` (128-bit rational GCRA budgets)
   - `metrics.Registry` (lock-free 32-stripe cache-line-padded Prometheus `0.0.4` & OpenMetrics `1.0.0` exporter)
   - `jsonrpc.parse_request_view` (zero-alloc RFC 8259 / JSON-RPC 2.0 pull parser for Layer-7 MCP tool inspection)

---

## 2. Deep Observability & Logging

- **Dedicated Peer-CIDR-Gated `:2020/metrics`**: Checked via `CompiledRouter.is_metrics_peer_allowed` (`trie.IpTable` O(1) lookup). Serves Prometheus `0.0.4` or OpenMetrics `1.0.0` (`Accept: application/openmetrics-text`) with strictly bounded-cardinality labels:
  - `veriprox_requests_total{route,method,status_class}`
  - `veriprox_request_duration_seconds{route}` (12 latency buckets)
  - `veriprox_waf_decisions_total{route,action}`
  - `veriprox_swarm_decisions_total{route,action}`
  - `veriprox_client_profiles_total{client_class}`
  - `veriprox_gate_denials_total{route,gate}`
  - `veriprox_config_reloads_total{outcome}`
  - `veriprox_active_connections`, `veriprox_tunnel_active_connections`, `veriprox_tls_cert_expiry_seconds`
- **Loki/Alloy-Native Structured JSON Logging**:
  - `AuditSink` only accepts linear `RedactedAuditLog` records.
  - Native 2xx healthcheck suppression (`observability.drop_healthcheck_2xx_paths`) calls `RedactedAuditLog.suppress(...)` before JSON serialization.
- **Hot-Path Lock-Free Worker Snapshots**:
  - In `serve_proxy_connection`, each keep-alive worker snapshots `CompiledRouter` and local `WafState` once at connection accept, eliminating global mutex contention across concurrent workers (lifting HTTP/1.1 throughput 6.8× from 23.0k to 157.8k req/s); newly accepted connections immediately observe atomic `POST /load` / `PATCH /config` reloads, and any WAF alert traces flush to the shared `RuntimeState` for `GET /waf/traces`.
- **Kubernetes Observability Pack**: [`k8s/servicemonitor.yaml`](../k8s/servicemonitor.yaml), [`k8s/prometheus-rules.yaml`](../k8s/prometheus-rules.yaml), and [`k8s/grafana-dashboard.yaml`](../k8s/grafana-dashboard.yaml).

---

## 3. Trusted Computing Base (TCB) & Honest Gaps

| Layer | Trust / Verification Status | Honest Notes & Gaps |
|---|---|---|
| `veriprox_core` (`caps: []`) | **Verified 3 ways**: Blood `caps: []` + sealed `linear` types + `pkg/verify` (`explore`, `refine_out`, `liveness`, `breaks`, `property`) + Lean 4 (26 theorems, 0 `sorry`s) | Zero host capabilities, zero FFI, zero `unsafe`. |
| `veriprox_tunnel`, `veriprox_k8s`, `veriprox_server`, `veriprox_bench` | Pure Blood (zero C FFI, zero `unsafe`), tested via deterministic zero-socket effect layers + live TCP smoke/benchmarks | Subject to Blood `v0.0.25` pre-alpha ownership-checker limitations (`.github/SECURITY.md`). |
| Blood `std.crypto`, `pkg/tls`, `pkg/jwt`, `pkg/http` | **TCB — UNAUDITED PRE-ALPHA** | Blood explicitly warns not to use its built-in crypto/TLS for production internet traffic; front with an audited TLS terminator (Caddy/nginx/HAProxy/Cloudflare) or audited native crypto library. |
| HTTP/3 (QUIC) & Pinned Upstream mTLS | **Gap in pure-Blood zero-FFI profile** | Blood's `pkg/http/h3` + `pkg/quic` requires native `libngtcp2` + OpenSSL 3.5+ (`allow_ffi: true`) and is omitted from the default zero-FFI workspace; Blood's `pkg/tls` does not yet support client-certificate mTLS. `Alt-Svc` advertisement and CRD/config schema are preserved. |
| Live TCP Peer IP Extraction | **Upstream `std.sys.Net` gap** | `std.sys.Net` does not yet expose `peer_addr(fd)` (only `std.os.peer_addr` under `std.os.Libc`); wiring non-loopback peer IP extraction requires adding `peer_addr` to `std.sys.Net` or a dedicated `PeerResolver` layer. |
| Blood compiler (`v0.0.25`) / LLVM (`clang 21`) / Linux kernel | **TCB (toolchain & OS)** | Standard compiler and kernel substrate. |
