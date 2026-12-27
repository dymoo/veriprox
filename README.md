# Veriprox

[![Verify](https://github.com/dymoo/veriprox/actions/workflows/verify.yml/badge.svg)](https://github.com/dymoo/veriprox/actions/workflows/verify.yml)

Veriprox is a Linux reverse proxy written in [Blood 0.0.25](https://github.com/anomalyco/blood). It accepts HTTP/1.1, HTTP/2 over TLS and HTTP/3 over QUIC. A single request policy handles routing, peer and Access gates, header scrubbing, WAF decisions, MCP tool rules and shared request budgets.

**Release candidate.** Start on loopback. Keep the existing ingress available until you have exercised real routes, certificate renewal, failure recovery and rollback. Blood is pre-alpha. The finite models and replay tests have [specific limits](docs/VERIFICATION.md).

## Run locally

The [Linux x86-64 release](https://github.com/dymoo/veriprox/releases) includes a generic executable for glibc 2.36 or newer. Install the system CA bundle. The executable links OpenSSL, ngtcp2 and libcurl into the binary. Rebuild or upgrade when these libraries need patches.

For a source build, install Blood 0.0.25 and Nix. The wrapper pins Clang and the native dependencies. Use a Linux x86-64-v3 build host.

```sh
export PATH="$HOME/.blood/bin:$PATH"
blood pkg fetch
tools/native blood build veriprox.server.main -o ./veriprox
./veriprox --version
./veriprox --config examples/local.json --validate
./veriprox --config examples/local.json --explain GET localhost /health
```

Run a disposable local origin and start Veriprox. The origin serves only the example directory.

```sh
python3 -m http.server 29001 --directory examples --bind 127.0.0.1 &
origin=$!
trap 'kill "$origin"' EXIT
./veriprox --config examples/local.json --serve
```

From another terminal, check the proxy, admin API and metrics.

```sh
curl -fsS http://localhost:21880/local.json
curl -fsS http://127.0.0.1:22019/health
curl -fsS http://127.0.0.1:22020/metrics
curl -fsSk --http2 https://localhost:21443/local.json
```

The local example creates a temporary self-signed identity. The `-k` flag is only for this disposable loopback test. Real listeners require mounted certificate and key files and clients must verify the server. See [operations](docs/OPERATIONS.md) for issuer integration and live rotation.

## Operate through JSON

Use `--schema` to export the config contract. `--validate` runs semantic checks without opening sockets or fetching keys. `--serve` additionally checks local TLS material, required files and binds. Diagnostics use JSON for validation errors and a nonzero process status on failure.

| Local endpoint | Operation |
| --- | --- |
| `GET /health`, `/healthz`, `/readyz` | Inspect version, route count and generation. Readiness waits for the first successful Kubernetes snapshot. |
| `GET /config` | Read the current configuration. It can include internal names and file locations. |
| `POST /load` | Validate and atomically replace the policy. A rejected candidate leaves the previous generation serving. |
| `PATCH /config` | Apply JSON Merge Patch or the typed shortcut fields. Arrays replace the old array. |
| `GET /explain`, `POST /explain` | Simulate a route and gate decision. Simulated identity inputs grant no live access. |
| `GET /waf/traces`, `/swarm/status` | Inspect bounded traces, pressure, active slots and guard counters. |
| `GET /metrics` | Export Prometheus or OpenMetrics from the real peer's allowed CIDR. |

```sh
admin=http://127.0.0.1:22019
curl -fsS "$admin/config" > previous.json
curl -fsS -X PATCH --json '{"waf":{"block_threshold":75}}' "$admin/config"
curl -fsS --json '{"host":"localhost","target":"/local.json"}' "$admin/explain"
curl -fsS --json @previous.json "$admin/load"
```

Keep the unauthenticated admin listener on a trusted loopback interface, or set it to `null`. Never publish it through another proxy or a Kubernetes Service. The separate metrics listener serves only metrics and health paths. Listener changes, connection limits, the Loki destination and ACME plan require a restart.

## Features and boundaries

| Area | Available in the server |
| --- | --- |
| HTTP | Bounded request parsing, content-length and chunk framing, keep-alive, HEAD, streaming responses, SSE and HTTP/1.1 WebSocket upgrades. Multiplexed H2/H3 have independent reply queues. |
| Policy | Exact paths, prefix boundaries, deny paths, host and SNI matching, peer CIDRs, Access assertions, identity stripping and optional private origin credentials. |
| Origins | HTTP/1.1 over TCP or pinned mTLS, DNS and IP endpoints, round-robin or sticky-cookie selection, active checks, passive ejection, host overrides and connection reuse. |
| Automated clients | TLS ClientHello and header-order profiles, bounded scoring, typed query fields, per-route and principal concurrency, costs, retry limits, traps and MCP method and tool restrictions. Profiles are heuristic. |
| Observability | Structured JSON stderr, optional batched Loki delivery, request histograms, gate and WAF decisions, pressure, active slots, process RSS and file descriptors, origin health and certificate expiry. |
| Deployment | Graceful drain, HTTPS Kubernetes reconciliation, generated CRDs, scoped RBAC and [official cloudflared ingress generation](docs/OPERATIONS.md). |

The origin hop speaks HTTP/1.1. Native gRPC forwarding, WebRTC media, an ACME issuer and an embedded production Cloudflare connector are outside this release. Use a managed certificate issuer and the official tunnel connector. The [Rust comparison](docs/MIGRATION.md) distinguishes implemented server behavior from the historical prototypes.

## Verify and measure

```sh
tools/native tools/verify
./benches/run_benchmarks.sh
```

The verification command needs Python 3 with PyYAML, jsonschema and cryptography, plus OpenSSL, kubectl and cloudflared. Its network tests use temporary local origins, keys and an HTTPS Kubernetes fixture. The build wrapper supplies an HTTP/3-capable curl. Fetch dependencies once before offline work.

* [Architecture and trust boundaries](docs/ARCHITECTURE.md)
* [Verification scope](docs/VERIFICATION.md)
* [Operations and deployment](docs/OPERATIONS.md)
* [Migration and feature coverage](docs/MIGRATION.md)
* [Benchmark methods and results](docs/BENCHMARKS.md)

The Rust spike is preserved at `da97573` and the retired Lean model at `df35ed1`.
