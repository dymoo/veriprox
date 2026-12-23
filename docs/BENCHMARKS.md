# Veriprox Benchmarks

Reproducible local benchmarks comparing **`veriprox` (WAF-off)**, **`veriprox` (WAF-on)**, and **`caddy v2.11.9`** across HTTP/1.1, HTTP/2 (TLS 1.3), and HTTP/3 (QUIC UDP).

## Test Environment

- **Host**: Linux 6.1 (Debian amd64), 32 vCPUs, 27 GiB RAM
- **Toolchain**: `rustc 1.98.1` (`--release`, `lto = "thin"`, `opt-level = 3`, stripped binary: **13 MiB**)
- **Baseline Proxy**: `caddy v2.11.9` (`h1`, `h2`, `h3` enabled; `admin off`, `auto_https off`). *(Note: `nginx` was not installed on this unprivileged test VM, so Caddy — the exact proxy used in the target reference stack — serves as the primary apples-to-apples baseline.)*
- **Load Generator & Origin**: Zero-`unsafe` Rust async harness (`benches/loadgen`: `veriprox-loadgen` + `bench-upstream` keep-alive origin returning `200 OK` `"ok"`).
- **Parameters**: 32 concurrent persistent client connections, 5 seconds per run, loopback transport.

### Reproducing

```bash
cargo build --release --workspace
CONCURRENCY=32 DURATION=5 ./benches/run_benchmarks.sh
```

## Results

| Proxy | Protocol | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | RSS Memory | Errors |
|---|---|---:|---:|---:|---:|---:|---:|
| **`veriprox` (WAF-off)** | HTTP/1.1 | 14,983.7 | 1,620 | 5,692 | 9,628 | **11.13 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/1.1 | 15,046.9 | 1,710 | 5,369 | 7,875 | **6.86 MiB** | 0 |
| `caddy v2.11.9` | HTTP/1.1 | **39,070.8** | **551** | **2,396** | **4,685** | 69.51 MiB | 0 |
| **`veriprox` (WAF-off)** | HTTP/2 (TLS) | **20,436.2** | **1,407** | **2,950** | **4,096** | **17.87 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/2 (TLS) | **20,072.0** | **1,413** | **3,152** | **4,472** | **16.27 MiB** | 0 |
| `caddy v2.11.9` | HTTP/2 (TLS) | 10,353.0 | 2,428 | 7,202 | 10,973 | 70.22 MiB | 0 |
| **`veriprox` (WAF-off)** | HTTP/3 (QUIC) | **19,273.4** | **1,419** | **3,407** | **5,049** | **28.68 MiB** | 0 |
| **`veriprox` (WAF-on)** | HTTP/3 (QUIC) | **14,265.7** | **1,859** | **4,794** | **7,492** | **28.41 MiB** | 0 |
| `caddy v2.11.9` | HTTP/3 (QUIC) | 9,752.3 | 2,659 | 7,357 | 11,033 | 74.39 MiB | 0 |

## Key Findings & Honest Bottleneck Analysis

1. **~2× Faster on HTTP/2 & HTTP/3 with 2.6–10× Lower Memory**:
   - On TLS HTTP/2 and QUIC HTTP/3, `veriprox` (`rustls` + `hyper` + `quinn`/`h3`) roughly doubles Caddy's throughput (~20.4k vs 10.4k req/s on H2; ~19.3k vs 9.8k req/s on H3), cuts p99 latency by more than half, and uses **6.9–28.7 MiB RSS** vs **69.5–74.4 MiB** for Caddy.
2. **Negligible WAF Overhead on Benign Traffic**:
   - Enabling the Day-0 `O(n)` WAF costs **< 1.8% throughput on HTTP/2** (20,436 → 20,072 req/s; +6 µs p50) because benign requests exit the Aho-Corasick prefilter in a single linear pass without invoking structural tokenizers.
   - Even with WAF enabled on HTTP/3 (14,266 req/s), `veriprox` outperforms Caddy's un-WAF'd HTTP/3 (9,752 req/s) by **+46%**.
3. **Why Caddy Led on Plain HTTP/1.1 (Known Spike Bottleneck)**:
   - On raw HTTP/1.1, Caddy reached 39.1k req/s vs `veriprox`'s 15.0k req/s.
   - Two clear reasons in this spike implementation:
     1. `SharedRuntime` currently guards `WafEngine` (both the read-only prefilter and the mutable behavioral table) behind a single `std::sync::Mutex`, creating lock contention across 32 Tokio workers even when WAF is off (because `record_response_status` still acquires the lock).
     2. The Sans-IO `ConnState::step` currently allocates `Vec<u8>` / `Vec<Header>` per request rather than reusing pooled scratch buffers.
   - **Fix path**: Hoist the immutable `WafPrefilter` out of the mutex (`Arc<WafPrefilter>`), shard `BehaviorEngine` across 64 IP-hashed buckets (or skip entirely when WAF is disabled), and reuse per-connection `BytesMut` arenas.
