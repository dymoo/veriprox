# Migration Guide: Consolidating a Multi-Layer Homelab / k3s Ingress Stack

This guide maps a typical multi-layer self-hosted / k3s ingress stack — consisting of an external reverse-proxy VM running a Jinja-templated `Caddyfile`, a separate `cloudflared` daemon/sidecar over loopback HTTPS, MetalLB L2 static IPs per app, and per-pod mTLS receiver sidecars — onto a single unified **Blood** `veriprox` ingress controller.

*(All examples below use generic RFC 2606 / RFC 5737 placeholders.)*

## 1. Component-by-Component Replacement Map

| Legacy Layer | Pain Points | `veriprox` (Blood) Replacement | Status |
|---|---|---|---|
| **External reverse-proxy VM + ~1,350-line `Caddyfile.j2`** | Jinja template drift; reloads silently retaining stale upstreams | Single Blood binary (`veriprox`) with `@derive(std.Json)` canonical config, `--validate`, and `@derive(http.Api)` atomic reload (`POST /load`, `PATCH /config`) with automatic rollback | **Replaced** |
| **Separate `cloudflared` daemon + loopback HTTPS hop (`noTLSVerify: true`) + per-app tunnel sidecars** | 3-file sync across Terraform + Ansible + reverse proxy; extra loopback hop | `veriprox_tunnel` HA 4-connection pool + `TunnelRoute` CRD + `pkg/jwt` fail-closed `Cf-Access-Jwt-Assertion` verifier dispatching straight into the linear `ForwardPermit` pipeline | **Protocol + MockEdge + Ed25519/HMAC JWT verified** *(see edge-interop caveat below)* |
| **MetalLB L2 IP-per-app allocation (`192.0.2.200-250`)** | Static IP catalog sprawl per k3s service; manual IP updates | `veriprox_k8s` watches `EdgePolicy`/`WafPolicy`/`TunnelRoute` + `EndpointSlice` over `http.Client` and routes directly to ready pod IPs | **Replaced** |
| **Per-pod Caddy `mtls-receiver` + `curl` readiness sidecars** | Extra 2 containers per pod; rolling restarts on cert rotation | In-cluster `veriprox` removes cross-VLAN hops for k3s pods; external pinned mTLS remains gated on upstream client-cert support in Blood's `pkg/tls` (or an audited TLS sidecar/FFI) | **Replaced for in-cluster k3s; external mTLS awaits audited TLS** |
| **Handwritten snippets (`owner_peer_gate`, `internal_peer_gate`, `tunnel_only`, identity-header stripping)** | Easy to miss an import or accidentally expose internal hosts publicly | Compiler-sealed `linear struct ForwardPermit` + `trie.IpTable` CIDR gates + `never_public_hosts` validation guardrail + mandatory identity-header scrubbing + Lean 4 & `pkg/verify` proofs | **Replaced & formally verified** |
| **Custom JSON log-filter blocks** | Easy to miss new sensitive headers/query params across vhosts | Compiler-sealed `linear struct RedactedAuditLog` + `std.Redacted<str>` secrets + Lean 4 & shrinking property proofs | **Replaced & compiler-enforced** |
| **No edge WAF / anti-agent-swarm protection** | SQLi, XSS, SSRF, JSON bombs, credential stuffing, and runaway AI agent swarms hit origins | Day-0 `O(n)` zero-ReDoS WAF (`@budget(max_heap_allocs: 0)` prefilter) + `sketch.{CountMin,HyperLogLog,Bloom}` + `ratelimit` GCRA budgets + `jsonrpc` Layer-7 MCP tool policy | **Added Day-0** |
| **Scattered metrics / log collectors** | Unbounded label cardinality or noisy 2xx healthcheck spam | Dedicated peer-CIDR-gated `:2020/metrics` (`pkg/metrics` Prometheus `0.0.4` & OpenMetrics `1.0.0`) + Loki-native JSON logs with native 2xx healthcheck suppression | **Built-in** |

## 2. What Stays Outside `veriprox` (Managed by Terraform / Infra)

1. **Cloudflare DNS records, Tunnel creation, and Access Applications/Policies** remain Terraform-managed; Terraform exports tunnel secrets and Access `aud` tags into Kubernetes Secrets / CRDs.
2. **Hardware Router & Hypervisor Firewalls** (VLAN zone isolation, default-drop forward chains, WireGuard VPN termination, BMC egress guards) remain outside the proxy as defense-in-depth.
3. **Production Internet TLS Termination (Until Blood Crypto Audit)**: Because Blood `v0.0.25` explicitly marks `std.crypto`, `pkg/tls`, and `pkg/jwt` as **early pre-alpha and unaudited**, terminate public internet TLS in front of Blood with an audited terminator (Cloudflare edge, Caddy, nginx, or HAProxy) or link an audited native TLS/crypto library before production cutover.
4. **Live Cloudflare Edge `tunnelrpc.capnp` Cutover**: `veriprox_tunnel` verifies the HA 4-conn state machine, binary framing, `MockEdge`, and Access JWT verification end-to-end; live production Cloudflare edge registration still requires exact `tunnelrpc.capnp` method IDs over QUIC datagrams.

## 3. Recommended Operating Model: Terraform + GitOps

- **Cloud Control Plane (Terraform)**: Manage Cloudflare DNS, Tunnel creation, and Access apps.
- **Ingress Data Plane (Kubernetes CRDs or Canonical JSON)**:
  - In **k3s/Kubernetes**: Deploy `k8s/` (Kustomize), generate/apply CRDs with `veriprox --k8s-crds`, and manage `EdgePolicy`, `WafPolicy`, and `TunnelRoute` via GitOps.
  - In **Standalone VM mode**: Generate `veriprox.json` via Terraform `jsonencode(...)` (zero Jinja), gate CI with `veriprox --validate` and `veriprox --schema`, and push atomic updates to `POST /load` or `PATCH /config` on `127.0.0.1:2019`.
