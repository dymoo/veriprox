# Veriprox

Veriprox is a reverse proxy written in [Blood](https://github.com/anomalyco/blood) v0.0.25. It separates request policy from network I/O, exposes a JSON admin API and checks finite models with Blood's `pkg/verify`.

The Rust spike is archived at `da97573`. The former Lean model is available at `df35ed1`. Active checks run in Blood. They cover bounded models and selected histories and inputs. They do not prove the whole proxy correct.

---

## Why Blood (Not a Direct Rust Port): Useful Parts of Blood Leveraged Here

Rewriting `veriprox` from scratch in Blood unlocked architectural guarantees that were either manual discipline or impossible in our earlier Rust spike:

| Blood Feature | How `veriprox` Exploits It | Concrete Engineering Win |
|---|---|---|
| **Compile-time Capability Boundaries (`caps: []`, `needs { ... }`, `provide { ... }`, `Grant`)** | `packages/veriprox_core/package.blood` declares `caps: []` | The compiler **statically proves** the parser, canonicalizer, router, gates, WAF, swarm shield, profiler, and redactor cannot perform disk I/O, network I/O, clock reads, env lookups, stdio, or FFI. |
| **Sealed `linear struct` Capability Tokens** | `ForwardPermit`, `PipelineRejection`, `RedactedAuditLog`, `StickyUpstreamConn` | Blood seals construction & destructuring of `linear struct`s to their home namespace (`veriprox.core`). Upstream forwarders **cannot** bypass security gates/WAF/scrubbing, **cannot** leak swarm concurrency slots or keep-alive `Fd`s, and `AuditSink` **cannot** log unredacted headers/queries. |
| **Native Formal Verification (`pkg/verify`)** | `packages/veriprox_core/verify_tests.blood` | Checks include exhaustive BFS safety (`Spec.explore`), **executable refinement against real `step_conn` (`Spec.refine_out`)**, Tarjan SCC temporal liveness (`Spec.liveness`), **fail-first mutation gate (`verify.assert_all_break` catching 4/4 planted security bugs)**, shrinking `std.Tape` property tests (`verify.property`), and `@derive(verify.Statechart)` Mermaid output. |
| **Effect-Driven Zero-Socket Testing** | `Upstream`, `AuditSink`, `AccessJwks`, `TunnelTransport`, `http.Client`, `std.sys.MemFs`, `std.sys.Clock.Fixed`, `std.sys.Stdio.Capture`, `http.Call.Loopback` | Entire Admin API, K8s API reconciler, CF Tunnel HA connector, WAF, Swarm Shield, CLI, and proxy contract suite execute deterministically in milliseconds with **zero sockets and zero disk I/O**. |
| **Compile-Time `@derive` Codegen** | `@derive(http.Api)`, `@derive(std.Json)`, `@derive(cli.Command)` | One `service AdminApi` declaration generates the HTTP router, JSON codecs, `http.Status` error mapping, typed `AdminApi.Http.Client`, and loopback test harness. |
| **First-Party Pure (`caps: []`) Infrastructure Packages** | `pkg/trie`, `pkg/sketch`, `pkg/ratelimit`, `pkg/metrics`, `pkg/jsonrpc`, `pkg/jwt`, `pkg/yaml` | Replaced linear CIDR scans with `trie.IpTable` + `trie.RadixMap`, hand-rolled sketches with `sketch.{CountMin,HyperLogLog,Bloom,Kll}`, custom rate limiters with 128-bit rational `ratelimit.KeyedLimiter`, custom Prom text builders with lock-free 32-stripe `metrics.Registry`, and custom JSON-RPC scanners with zero-alloc `jsonrpc.parse_request_view`. |
| **Type-Level Secret & HashDoS Safety** | `std.Redacted<str>`, `std.SecureMap<K, V>`, `std.hash.blake3` | Tunnel secrets, ACME tokens, and K8s SA tokens cannot accidentally format into errors/logs; untrusted HTTP/swarm keys use keyed SipHash-1-3 or BLAKE3 pre-hashing. |
| **Always-On Checked Arithmetic & `@budget(max_heap_allocs: 0)`** | Checked math in release builds + zero-alloc WAF prefilter test | Zero silent `Content-Length` / budget integer wraparounds; `@budget(max_heap_allocs: 0)` statically/dynamically enforces zero heap allocations on benign WAF prefilter & header-classifier hot paths. |
| **Structured Concurrency (`scope`, `fork`, `Channel<std.os.Fd>`)** | Bounded worker pool + Admin API + Metrics exporter in one `scope` | Transfers linear sockets safely across worker tasks, caps concurrent workers strictly, and guarantees clean `Fd` drainage on shutdown. |

---

## Workspace Layout

```text
veriprox/
├── workspace.blood                  # Blood v0.0.25 workspace & capability grants
├── package.lock                     # Pinned checksums for 14 pure first-party .Blood deps
├── AGENTS.md                        # Repo agent guide (routes to .agents/skills/blood/SKILL.md)
├── .agents/skills/blood/            # Installed Blood v0.0.25 agent skill (+ .claude symlink)
├── packages/
│   ├── veriprox_core/               # caps: [] — zero-I/O, zero-FFI verified core
│   │   ├── config.blood             # @derive(std.Json) config, std.Redacted secrets, validator, JSON Schema
│   │   ├── framing.blood            # Strict HTTP/1.1 parser (CL+TE smuggling rejection, chunked decoder)
│   │   ├── canonical.blood          # Single-pass O(n) anti-evasion canonicalizer (no .., %25, %2f, \, %00)
│   │   ├── router.blood             # trie.IpTable (CIDR) + trie.RadixMap (prefixes/deny_paths) + explain
│   │   ├── security.blood           # Peer/tunnel/JWT gates, Host==SNI, header scrubber, linear RedactedAuditLog
│   │   ├── fingerprint.blood        # Raw TLS ClientHello JA4 parser + HTTP JA4H + spoofed-UA classifier
│   │   ├── waf.blood                # Day-0 O(n) WAF: zero-alloc prefilter, 3-context SQLi, XSS, CMDi/SSRF, JSON schema
│   │   ├── swarm.blood              # sketch.{CountMin,HyperLogLog,Bloom} + ratelimit GCRA + jsonrpc MCP guard
│   │   ├── pipeline.blood           # Sealed linear ForwardPermit & PipelineRejection + Sans-IO ConnState
│   │   ├── core_tests.blood         # Unit, security contract, & @budget(max_heap_allocs: 0) tests
│   │   └── verify_tests.blood       # pkg/verify BFS model check, refine_out, liveness, 4-mutant breaks, PBT
│   ├── veriprox_tunnel/             # Native CF Tunnel tunnelrpc frames, HA pool, MockEdge, pkg/jwt Access verifier
│   ├── veriprox_k8s/                # EdgePolicy/WafPolicy/TunnelRoute CRDs, pkg/yaml emitter, http.Client watcher
│   ├── veriprox_server/             # Binary (veriprox.server.main): proxy, @derive(http.Api) Admin, :2020/metrics
│   └── veriprox_bench/              # Pure-Blood keep-alive origin & concurrent KLL-quantile load generator
├── k8s/                             # Hardened Kustomize pack, CRDs, ServiceMonitor, PrometheusRule, Grafana
├── examples/standalone.json         # Sanitized canonical JSON config (RFC 2606 / RFC 5737)
├── benches/run_benchmarks.sh        # Reproducible local benchmark vs Caddy v2.11.9
└── docs/                            # ARCHITECTURE.md, BENCHMARKS.md, MIGRATION.md
```

---

## Verification

| Verification Layer | Command | Result |
|---|---|---|
| **Blood Unit, `@budget(max_heap_allocs: 0)`, Zero-Socket E2E & `pkg/verify` Formal Suite** | `blood test` | See [verification scope](docs/VERIFICATION.md). (0 failed, 0 refused): includes `Spec.explore` (`Proof.Proved`), `Spec.refine_out` against real `step_conn`, `Spec.liveness`, `verify.assert_all_break` (4/4 planted security bugs caught), shrinking `std.Tape` property tests, `@derive(http.Api)` Admin loopback, `http.Client.Stub` K8s reconciler, and `TunnelTransport.MockEdge` + Ed25519 JWT tests. |
| **Blood Type, Ownership, Capability (`caps: []`) & Lint Checks** | `blood check && blood lint` | **`ok: check`**, **0 lint errors**. |

---

## Benchmarks (HTTP/1.1, 32 Concurrent Connections, 5s, Loopback)

Measured on Linux 6.1 (Debian amd64, 32 vCPUs) using pure-Blood `veriprox-bench` (persistent keep-alive origin + 32 concurrent workers + streaming `sketch.Kll` quantiles):

| Proxy | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | RSS Memory | Errors |
|---|---:|---:|---:|---:|---:|---:|
| **Blood `veriprox` (WAF-on, lock-free workers)** | **157,760.2** | **169** | 354 | 683 | **12.36 MiB** | 0 |
| **Blood `veriprox` (WAF-off, lock-free workers)** | **155,000.5** | **169** | **348** | **664** | **10.41 MiB** | 0 |
| Blood `veriprox` (WAF-off, *before* removing global mutex) | 25,239.4 | 1,104 | 3,011 | 4,379 | 10.35 MiB | 0 |
| `caddy v2.11.9` (same Blood origin & loadgen) | 25,763.4 | 759 | 3,409 | 5,310 | 69.40 MiB | 0 |

- **6.1× faster than `caddy v2.11.9`** on this benchmark, with **7.8× lower p99 latency** (`0.68 ms` vs `5.31 ms`) and **5.6–6.7× lower RSS memory** (`10.4–12.4 MiB` vs `69.4 MiB`).
- **~0% benign WAF overhead** thanks to the `@budget(max_heap_allocs: 0)` zero-allocation fast prefilter.
- See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full methodology, caveats, and comparison with the prior Rust `da97573` spike.

---

## Quick Start

```sh
# 1. Install Blood v0.0.25 (requires Clang 16+; set BLOOD_CC if outside /usr/bin)
export PATH="$HOME/.blood/bin:$PATH"

# 2. Run all tests (unit, @budget, pkg/verify model check/refinement/mutation, zero-socket E2E)
blood test

# 3. Check, lint, and build release binaries
blood check && blood lint
blood build veriprox.server.main -o ./veriprox
blood build veriprox.bench.main -o ./veriprox-bench

# 4. Agent-ready CLI workflows
./veriprox --config examples/standalone.json --validate
./veriprox --config examples/standalone.json --explain-host console.internal.example.com --explain-path /dash --explain-peer 192.0.2.5
./veriprox --schema
./veriprox --k8s-crds

# 5. Run live proxy + :2019 Admin API + :2020/metrics Prometheus exporter
./veriprox --config examples/standalone.json --serve

```

---

## Trusted Computing Base & Honest Gaps

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MIGRATION.md](docs/MIGRATION.md) for the complete breakdown:
1. **Blood pre-alpha maturity & unaudited crypto/TLS**: Do not rely on `pkg/tls` / `pkg/jwt` / `std.crypto` for production internet TLS termination until independently audited; front with an audited TLS terminator or audited native crypto library.
2. **HTTP/3 (QUIC) & mTLS**: Blood provides `pkg/http/h3` + `pkg/quic` (pure Blood RFC 9114/QPACK over `libngtcp2` + OpenSSL 3.5+ FFI). To keep `veriprox` 100% pure Blood with **zero C FFI** and portable out-of-the-box builds, the default workspace implements HTTP/1.1 + `Alt-Svc` advertisement; upstream client-cert mTLS is also not yet supported in Blood's `pkg/tls` (`pkg/tls/README.md`).
3. **Socket peer IP in `std.sys.Net`**: `std.sys.Net` does not yet expose `peer_addr(fd)` directly (it currently lives under `std.os.peer_addr` requiring `std.os.Libc`); production non-loopback peer-IP gating needs that stdlib addition or a narrow `PeerResolver` layer over `std.os.peer_addr`.
4. **Cloudflare edge wire interop**: `veriprox_tunnel` implements deterministic binary framing, HA 4-conn pooling, `MockEdge`, and real `pkg/jwt` Ed25519/HMAC Access JWT verification; production Cloudflare edge cutover still requires compiled `tunnelrpc.capnp` RPC tables + QUIC datagrams.
