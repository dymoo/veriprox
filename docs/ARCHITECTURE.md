# Request processing and trust boundaries

Veriprox separates a capability-free policy engine from its TCP, UDP, filesystem, clock, metrics and control-plane adapters.

## Request lifetime

1. The server binds the configured listeners and validates the identities needed to serve. A binding failure aborts startup. Plain HTTP and TLS use accepted TCP peers. QUIC uses the current transport peer. Request headers cannot set the peer address.
2. The HTTP/1.1 decoder checks framing, consumes a bounded request body and retains any bytes belonging to the next request. The HTTP/2 and HTTP/3 codecs maintain separate stream IDs and flow-control windows. Requests are buffered before inspection. The server limits body size, headers, active connections and queued jobs.
3. Each worker refreshes its compiled router snapshot at request dispatch when the published generation changes. The snapshot remains valid for the duration of a request. The control plane validates a candidate before swapping it and advances the generation only after success. Existing connections see the new generation on subsequent requests.
4. The server verifies Access assertions only for the selected protected route. The core canonicalizes the target, matches a route, enforces SNI and gates, profiles the client, applies the WAF and swarm policy, and strips configured identity headers. A successful outcome carries a sealed linear `ForwardPermit`. Redirects and rejections carry a linear audit record.
5. Workers choose an eligible origin, bind the intended Host and optional client identity, then forward the scrubbed request. A reusable origin socket is scoped to its route, endpoint and generation. Unsolicited data, EOF, upgrade, a response without a reusable boundary or a failed exchange excludes a socket from reuse. The proxy does not replay the request after a failed exchange.
6. Response bodies stream through bounded buffers. A complete fixed-length body already present with its headers can be written in one call. Chunked bodies are decoded incrementally. HTTP/1.1 WebSocket upgrades relay the buffered tails and both directions of the connection. The H2/H3 reactors drain separate, bounded reply channels for each stream.
7. The worker consumes the permit to record the outcome, release any slot and account for the upstream cost. The core constructs the redacted audit record. Emission, suppression and optional asynchronous Loki delivery are host responsibilities.

## Shared state

`Traffic` owns 64 policy shards. Ordinary requests hash by peer. An enabled swarm policy hashes by route, so every worker consults the same route ceiling and principal counters. Each protected route has its own windows and sketches. A hot protected route still contends on one shard. No network I/O occurs while a policy shard is held.

Count-Min sketches estimate cost and repeated requests. HyperLogLog estimates distinct principals. A Bloom filter requires exact confirmation before a poisoned cluster is denied. Per-route pacing uses a bounded keyed GCRA limiter. The new window clears prior penalties and pacing keys while preserving outstanding permits. Shared subnet and fingerprint groupings can produce false positives behind NAT or a tunnel. They never establish identity.

Independent locks guard origin selection. Active checks use the configured transport and origin Host. Passive ejection has a retry deadline. Cookie affinity hashes the configured cookie when present. No healthy candidate yields HTTP 503. Existing in-flight requests retain their configuration while a newer generation publishes.

The listener uses Blood's scoped tasks and bounded channels. Each accepted HTTP/1.1 connection occupies a worker until close or idle timeout. The TCP pool has at most 128 workers, and multiplexed origin work has at most 32 workers. Larger configured connection limits do not imply that many simultaneous HTTP/1.1 workers. Size CPU, memory and idle timeouts from a workload-specific soak.

## Transport and authentication

* OpenSSL handles TCP TLS, validates X.509 chains and exact origin DNS SANs, verifies pinned client identities and verifies RS256 and ES256 Access signatures through EVP. The request path never accepts an unsigned subject or an identity declared by an arbitrary header.
* Blood's HTTP/2 engine owns HPACK and stream processing. The pinned [HTTP/3 and QUIC sources](../vendor/blood/README.md) own QPACK, HTTP/3 streams and ngtcp2 integration. QUIC uses OpenSSL TLS 1.3. The adapter reads actual SNI and captures one bounded ClientHello per connection. Client profiling is a heuristic and the local fingerprint format is not a cross-product compatibility guarantee.
* The server gets signing keys from the configured team's HTTPS endpoint. It can use an operator-managed HTTPS mirror with a CA bundle. The cache separates trust sources, expires entries after five minutes and limits refresh attempts to one per 30 seconds for a given source. Network or verification failures cannot create a valid subject.
* The official cloudflared process owns public-edge registration, QUIC transport and reconnects. The local ingress generator emits explicitly allowed hostnames. Private hostname routes stay with the connector operator. The Blood tunnel frame codec and mock sessions are a deterministic lab model.

## Trusted computing base

| Component | Responsibility and evidence |
| --- | --- |
| `packages/veriprox_core` | The manifest declares `caps: []`. The package contains no host or FFI binding. Linear permits and audit records enforce consumption in well-typed code. Policy behavior is checked by finite models, tests and differential samples. |
| `packages/veriprox_server` | Listener, task scheduling, state publication, key selection, origin pooling, streaming, administration and instrumentation. The integration suite exercises the compiled binary. |
| `packages/veriprox_io` | Native Linux adapter for peer addresses, deadlines, OpenSSL and libcurl. C code must be trusted and reviewed separately. |
| `vendor/blood` | Pinned HTTP/3 and QUIC runtime sources and their C adapter. See the vendor notes for the local API changes. |
| Compiler and environment | Blood, generated code, the runtime, standard library, Clang/LLVM, ngtcp2, libcurl, OpenSSL, libc, kernel, scheduler, entropy, trust stores and the operator's credential provisioning. |

Blood's early TLS and JWT packages remain available for offline fixtures and dependency APIs. Production transport and signature verification use the native libraries described above. The model checks do not cover C memory safety, compiler correctness, all input sizes, all thread schedules, the public tunnel service or a deployed cluster. See [verification](VERIFICATION.md).
