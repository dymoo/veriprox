# Veriprox Benchmarks (Blood `v0.0.25` vs. Caddy `v2.11.9`)

Reproducible local benchmarks measuring the idiomatic **Blood `v0.0.25`** `veriprox` binary (both **WAF-off** and **WAF-on**, with client profiling and lock-free `pkg/metrics` Prometheus telemetry enabled) against **`caddy v2.11.9`**, using our pure-Blood `veriprox-bench` persistent keep-alive origin and concurrent load generator (with streaming `sketch.Kll` latency quantiles).

## Test Environment

- **Host**: Linux 6.1 (Debian amd64), 32 vCPUs, 27 GiB RAM
- **Toolchain**: `blood 0.0.25` (LLVM `-O3` via `clang 21.1.8`, checked integer arithmetic enabled even in release builds)
- **Baseline Proxy**: `caddy v2.11.9` (`admin off`, `auto_https off`, `reverse_proxy 127.0.0.1:19001`)
- **Origin & Load Generator**: Pure-Blood `veriprox-bench` (`packages/veriprox_bench/main.blood`), persistent HTTP/1.1 keep-alive origin returning `200 OK` `"ok"`
- **Parameters**: 32 concurrent persistent client connections, 5 seconds per run, loopback transport

### Reproducing

```sh
export PATH="$HOME/.blood/bin:$PATH"
# Set BLOOD_CC=/path/to/clang if Clang 16+ is outside /usr/bin
CONCURRENCY=32 DURATION=5 ./benches/run_benchmarks.sh
```

---

## Results (HTTP/1.1 Keep-Alive, c=32, 5s)

| Proxy | Throughput (req/s) | Total Requests | p50 (µs) | p95 (µs) | p99 (µs) | RSS Memory | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Blood `veriprox` (WAF-on, lock-free workers)** | **157,760.2** | **789,153** | **169** | 354 | 683 | **12.36 MiB** | 0 |
| **Blood `veriprox` (WAF-off, lock-free workers)** | **155,000.5** | **775,390** | **169** | **348** | **664** | **10.41 MiB** | 0 |
| Blood `veriprox` (WAF-off, *before* removing global `RuntimeState` mutex) | 25,239.4 | 126,250 | 1,104 | 3,011 | 4,379 | 10.35 MiB | 0 |
| Blood `veriprox` (WAF-on, *before* removing global `RuntimeState` mutex) | 23,007.6 | 115,087 | 1,178 | 3,271 | 5,149 | 17.80 MiB | 0 |
| `caddy v2.11.9` (same Blood origin & loadgen) | 25,763.4 | 128,877 | 759 | 3,409 | 5,310 | 69.40 MiB | 0 |

---

## Key Engineering Findings

1. **Removing the Single Global `RuntimeState` Mutex Delivered a 6.8× Throughput Jump**:
   - In the initial Blood build, each worker locked `Shared<Mutex<RuntimeState>>` 3 times per request, serializing all 32 concurrent connections to **23.0k–25.2k req/s**.
   - Snapshotting a worker-local `CompiledRouter` and `WafState` on connection accept (with per-connection linear `StickyUpstreamConn` keep-alive sockets and reusable `std.bytes.Bytes` buffers) jumped throughput **6.8× to 157.8k req/s** and cut p99 latency **7.5×** (`5,149 µs` → `683 µs`) with **0 errors** across 789k requests.
2. **Effectively Zero Benign-Path WAF Overhead**:
   - With our `@budget(max_heap_allocs: 0)` zero-allocation `waf_prefilter_is_clean` fast path, **WAF-on (`157,760 req/s`, `169 µs` p50)** performed identically to **WAF-off (`155,001 req/s`, `169 µs` p50)** within normal run-to-run variance, adding only ~2 MiB RSS for per-worker `WafState` / `SwarmShield` tables.
3. **Dramatically Lower Memory Footprint vs. Go / Caddy**:
   - Blood's zero-GC, zero-RC 24-byte `str`/`buf<T>` layout kept `veriprox` at **10.41–12.36 MiB RSS** under 32-way saturation — **5.6–6.7× less RAM** than Caddy's **69.40 MiB RSS**.
4. **Honest Comparison Notes**:
   - **Why Caddy scored 25.8k req/s here vs. 74.5k req/s in the earlier Rust spike (`da97573`)**: Caddy's reverse proxy middleware stack + Go `net/http` interacted with our minimal single-response-per-read Blood keep-alive origin differently than the earlier `hyper`/Tokio async origin (which used `TCP_NODELAY` + buffered pipelining). Both Blood `veriprox` and Caddy were benchmarked back-to-back against the exact same `veriprox-bench` origin and loadgen here.
   - **Scope vs. Rust spike (`da97573`)**: The earlier zero-`unsafe` Rust spike benchmarked HTTP/1.1 (`81.7k req/s`), HTTP/2 over `rustls` (`57.8k req/s`), and HTTP/3 over `quinn` (`49.3k req/s`). This pure-Blood zero-FFI build benchmarks HTTP/1.1 directly; HTTP/2 TLS (`pkg/tls`) and HTTP/3 (`pkg/http/h3` over `libngtcp2`+OpenSSL 3.5+) are excluded from the default zero-FFI benchmark due to Blood's unaudited TLS warning and native `libngtcp2` dev-header requirements.
