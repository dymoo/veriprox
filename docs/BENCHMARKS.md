# Veriprox Benchmarks

Reproducible local benchmarks comparing **`veriprox` (WAF-off)**, **`veriprox` (WAF-on)**, and **`caddy v2.11.9`** across HTTP/1.1, HTTP/2 (TLS 1.3 + live ClientHello JA4 profiling), and HTTP/3 (QUIC UDP), with deep labeled Prometheus telemetry enabled.

## Test Environment

- **Host**: Linux 6.1 (Debian amd64), 32 vCPUs, 27 GiB RAM
- **Toolchain**: `rustc 1.98.1` (`--release`, `lto = "thin"`, `opt-level = 3`, stripped binary)
- **Baseline Proxy**: `caddy v2.11.9` (`h1`, `h2`, `h3` enabled; `admin off`, `auto_https off`). *(Note: `nginx` was not installed on this unprivileged test VM, so Caddy — the exact proxy in the target reference stack — serves as the apples-to-apples baseline.)*
- **Load Generator & Origin**: Zero-`unsafe` Rust async harness (`benches/loadgen`: `veriprox-loadgen` + `bench-upstream` keep-alive origin returning `200 OK` `"ok"`).
- **Parameters**: 32 concurrent persistent client connections, 5 seconds per run, loopback transport.

### Reproducing

```bash
cargo build --release --workspace
CONCURRENCY=32 DURATION=5 ./benches/run_benchmarks.sh
```

## Results (After Lock-Free Prefilter & 64-Shard Behavioral/Swarm Engine)

| Proxy | Protocol | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | RSS Memory | Errors |
|---|---|---:|---:|---:|---:|---:|---:|
| **`veriprox` (WAF-off)** | HTTP/1.1 | **81,740.6** | 383 | **537** | **624** | **10.22 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/1.1 | **78,701.3** | 395 | **564** | **693** | **11.52 MiB** | 0 |
| `caddy v2.11.9` | HTTP/1.1 | 74,488.8 | **298** | 1,271 | 2,158 | 65.78 MiB | 0 |
| **`veriprox` (WAF-off)** | HTTP/2 (TLS + JA4) | **57,830.9** | **524** | **806** | **1,055** | **19.88 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/2 (TLS + JA4) | **53,127.0** | **557** | **947** | **1,353** | **19.55 MiB** | 0 |
| `caddy v2.11.9` | HTTP/2 (TLS) | 17,194.7 | 1,542 | 3,948 | 5,225 | 71.84 MiB | 0 |
| **`veriprox` (WAF-off)** | HTTP/3 (QUIC) | **49,281.3** | **601** | **934** | **1,198** | **32.39 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/3 (QUIC) | **44,566.0** | **647** | **1,108** | **1,724** | **34.62 MiB** | 0 |
| `caddy v2.11.9` | HTTP/3 (QUIC) | 16,004.1 | 1,643 | 4,157 | 5,371 | 73.32 MiB | 0 |

## Key Findings

1. **Outperforms Caddy Across Every Protocol — Even With Full WAF + Client Profiling + Prometheus Telemetry On**:
   - **HTTP/1.1**: **81.7k req/s** WAF-off (**78.7k req/s** WAF-on) vs. Caddy **74.5k req/s**, with **3.5× lower p99 latency** (`0.62 ms` vs. `2.16 ms`) and **5.7–6.4× lower RSS memory** (`10.2–11.5 MiB` vs. `65.8 MiB`).
   - **HTTP/2 (TLS 1.3 + live ClientHello JA4)**: **57.8k req/s** WAF-off (**53.1k req/s** WAF-on) vs. Caddy **17.2k req/s** (**3.36× faster**, **5.0× lower p99**, **3.6× lower RSS**).
   - **HTTP/3 (QUIC)**: **49.3k req/s** WAF-off (**44.6k req/s** WAF-on) vs. Caddy **16.0k req/s** (**3.08× faster**, **4.5× lower p99**, **2.3× lower RSS**).
2. **Impact of Removing the Single Global `WafEngine` Mutex**:
   - In our initial spike measurement, a single `Mutex<WafEngine>` capped HTTP/1.1 at ~15k req/s and H2/H3 at ~20k req/s under 32 concurrent workers.
   - Hoisting the immutable Aho-Corasick `WafPrefilter` out of any lock and sharding `BehaviorEngine` + `SwarmDefenseEngine` across 64 independent locks lifted HTTP/1.1 by **5.5×** (15k → 81.7k req/s) and H2/H3 by **2.6–2.8×**!
3. **Minimal WAF Overhead**:
   - Enabling the full Day-0 `O(n)` WAF costs just **+12 µs p50 / 3.7% throughput** on HTTP/1.1, **+33 µs p50 / 8.1%** on HTTP/2, and **+46 µs p50 / 9.6%** on HTTP/3.
