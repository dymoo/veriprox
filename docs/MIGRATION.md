# Migration from the Rust spike

The reference Rust tree is `da97573`. The first Blood implementation was `df35ed1`. This release restores the main wire and operational contracts and keeps a separate trust boundary for host I/O.

| Rust surface | Blood release | Evidence or remaining boundary |
| --- | --- | --- |
| HTTP/1.1, fixed and chunked messages, persistent origins | Live | Tests include split chunk framing, the next keep-alive request, HEAD and large responses. |
| TLS, H2 and H3 | Live | OpenSSL, Blood HTTP/2 and HTTP/3, ngtcp2. Tests force protocol selection, SNI mismatch, session reuse, concurrent streams, upload, download and file rotation. |
| WebSocket and SSE | Live | HTTP/1.1 upgrade and duplex echo, event delivery before the next origin write. |
| Origin routing and mTLS | Live | DNS or IP endpoints, cookie affinity, health checks, passive ejection, exact origin SAN, client key and CA. |
| Client and swarm policy | Live | The 64 shards preserve a shared route budget. Gate and WAF rules, typed queries, traces, MCP method and tool rules and bounded throttle delays have targeted tests. |
| Admin and metrics | Live | Atomic full loads, typed and nested merge patches, rollback, explain, readiness, process metrics, Prometheus, OpenMetrics and redacted Loki batches. |
| Kubernetes | Live HTTPS list reconciliation | Explicit class `veriprox`, Service ports, ready EndpointSlices and three CRDs. The suite uses a local HTTPS API. Gateway API routes and a general Kubernetes load balancer are outside the controller. |
| Cloudflare Access | Live | Verifies signatures, issuer, audience and time using HTTPS JWKS. Offline integration uses temporary RS256 and ES256 keys. |
| Cloudflare Tunnel | Official connector integration | The Rust executable did not start its experimental QUIC RPC client. Veriprox emits validated connector ingress and observes local HA metrics. A running official connector is required. No production compatibility claim is made for the laboratory RPC codec. |
| DNS-01 | External issuer | The Rust ACME surface described a plan. Veriprox prints the plan and consumes rotated PEM files. The issuer remains responsible for DNS updates, issuance and renewal. |
| Verification | Blood-only | The previous mathematical model is available in history. The active tests check a finite model, executable refinement and selected concurrent histories. |

## Config migration

Start with `--validate`, examine `--schema`, then test each route through `--explain METHOD HOST PATH`. Both an ordered header list and the earlier string map are accepted for `response_headers`. A nested `upstream.mtls` or one complete legacy flat pin set selects TLS. Mixed or partial sets are rejected. A single `upstream.health` block replaces the legacy `health_check_path` when setting additional probe options.

The admin API must bind loopback. Internal CIDRs and allowed metrics peers default to loopback. Explicitly enumerate intended peers. An HTTP/1.1 origin cannot carry native gRPC or terminate WebRTC media. Keep the appropriate existing transport for those applications.

## Rollout

1. Run the release check locally and preserve the current ingress and last known good configuration. Start with unprivileged loopback ports and a read-only route. Keep the admin listener disabled when it is unnecessary.
2. Exercise the primary and alias hosts, base-path redirects, blocked siblings, range reads, upgrades and event streams. Confirm that the intended peer is visible. Never infer owner or internal access from forwarded headers.
3. Test each pinned origin with the intended SNI, client identity and origin CA. Verify failure isolation, certificate rotation, scrape labels and redaction. Retain the upstream identity provider on routes requiring browser sessions or forwarded identity.
4. Confirm real connector and cluster behavior in the target environment. Soak long-lived connections, measure memory and tail latency, and verify that a drain completes before the supervisor timeout.
5. Promote one route at a time through the infrastructure owner's normal deployment process. Keep DNS, tunnel policy, prior ingress and rollback under separate control until the observed route meets its acceptance criteria.
