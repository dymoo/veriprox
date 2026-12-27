# HTTP/1.1 benchmark

The release candidate, archived Rust executable and Caddy were measured against the same local Blood origin and load generator on 2026-12-27. The [individual runs](benchmark-rc1.json) include elapsed time, requests, errors, throughput, estimated percentiles and RSS.

| Proxy | Median req/s | Range across three runs | p50 µs | p95 µs | p99 µs | RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Blood 0.3.0-rc.1, WAF on | 37,191 | 35,748–37,649 | 666 | 2,112 | 3,581 | 52.38 |
| Rust da97573, WAF on | 35,109 | 34,414–42,795 | 714 | 1,969 | 3,501 | 12.83 |
| Blood 0.3.0-rc.1, WAF off | 39,828 | 38,216–40,616 | 645 | 1,930 | 2,696 | 50.82 |
| Rust da97573, WAF off | 46,509 | 45,954–61,499 | 562 | 1,483 | 2,547 | 10.94 |
| Caddy 2.11.9 | 18,566 | 13,863–20,920 | 881 | 5,577 | 12,322 | 67.04 |

All 15 timed runs reported zero errors. Each column shows the median of the three per-run summaries. The WAF-on throughput ranges overlap. The Rust build used considerably less memory and achieved higher throughput with filtering disabled. Treat the variation as material. A short shared-host run cannot establish a general performance ranking.

## Reproduce

Use a Linux x86-64 machine, the Blood 0.0.25 toolchain and Nix. Install Caddy to include its row. For the historical comparison, build the archived release from commit `da97573` separately. Pass its executable path to `--rust`. Omit that flag to run with just the available current proxies.

```sh
./benches/run_benchmarks.sh --rust /path/to/archived/veriprox > comparison.json
```

The wrapper builds the development toolchain's optimized binaries. To compare the generic portable release directly, use the following command after building the benchmark executable.

```sh
python3 benches/compare.py \
  --blood target/release/veriprox-linux-x86_64.bin \
  --bench target/veriprox-bench \
  --rust /path/to/archived/veriprox \
  --concurrency 32 --duration 5 --repeats 3 > comparison.json
```

## Method and limits

* Debian 12 Linux VM, 32 shared vCPUs. All three processes ran on the same machine. The test randomized proxy order with a fixed seed for each round and used fresh proxy processes, loopback-only listeners and one persistent origin.
* Each run used 32 HTTP/1.1 keep-alive clients for five seconds, one outstanding GET per client, a two-byte `ok` body and a preflight exchange. Access logs were disabled. The proxy cases used equivalent public routes and a single persistent origin. Swarm defense was off. Caddy used a plain reverse proxy.
* The load generator waits for a complete successful response with the expected bytes. A KLL sketch estimates latency in each run. RSS is a post-run sample from `/proc`. There was no CPU isolation or load-generator correction for coordinated omission.
* The 157k req/s figure from `df35ed1` used a different server and a client that stopped timing at the end of the headers. It is historical and unsuitable for a release capacity decision.
* There are separate correctness tests for HTTPS, multiplexing, SSE, WebSockets and large downloads. Capacity planning also needs realistic TLS termination, origin latency, long-lived connections, body distributions and resident-memory measurements under load.
