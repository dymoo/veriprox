# Migration Guide: Consolidating a Multi-Layer Homelab / k3s Ingress Stack

This guide maps a typical multi-layer self-hosted / k3s ingress stack — consisting of an external reverse-proxy VM running a Jinja-templated `Caddyfile`, a separate `cloudflared` daemon/sidecar over loopback HTTPS, MetalLB L2 static IPs per app, and per-pod mTLS receiver sidecars — onto a single unified `veriprox` ingress controller.

*(All examples below use generic RFC 5737 / RFC 2606 placeholders.)*

## 1. Component-by-Component Replacement Map

| Legacy Layer | Pain Points | `veriprox` Replacement | Status in Spike |
|---|---|---|---|
| **External reverse-proxy VM + 1,350-line `Caddyfile.j2`** | Jinja template drift; graceful reloads silently retaining stale upstreams (forcing full container restarts) | Single `veriprox` binary (standalone JSON or K8s controller) with atomic `ArcSwap` reload (`POST /load` / `PATCH /config`) and automatic validation rollback | **Replaced** |
| **Separate `cloudflared` daemon + loopback HTTPS hop (`noTLSVerify: true`) + per-app tunnel sidecars** | 3-file sync across Terraform + Ansible + reverse proxy; extra loopback TLS hop and duplicate connector lifecycle | Native outbound QUIC `veriprox-tunnel` client + `TunnelRoute` CRD routing streams straight into `veriprox-core` (zero loopback hop) + built-in fail-closed Cloudflare Access JWT verifier | **Protocol + Mock Edge E2E implemented** *(see edge-interop caveat below)* |
| **MetalLB L2 IP-per-app allocation (`192.0.2.200-250`)** | Static IP catalog sprawl per k3s service; manual IP updates in reverse proxy config | `veriprox-k8s` watches `Service` + `EndpointSlice` directly and routes to `Ready` pod IPs in-cluster (only `veriprox` itself needs a single LoadBalancer or NodePort/tunnel egress) | **Replaced** |
| **Per-pod Caddy `mtls-receiver` + `curl` readiness sidecars** | Extra 2 containers per pod; secret rotation requires rolling restarts; manual exact-SAN wiring | In-cluster `veriprox` eliminates the cross-VLAN hop for k3s workloads; for external VM/LXC origins, `veriprox` natively supports **pinned per-origin mTLS** (`server_ca_pem_path`, `client_cert_pem_path`, `require_exact_san: true`, `Host == SNI`) | **Replaced for K8s; native pinned mTLS for external origins** |
| **Handwritten snippets (`owner_peer_gate`, `internal_peer_gate`, `tunnel_only`, identity header stripping)** | Easy to forget an import or relax a matcher during refactors | First-class, Lean-verified `SecurityGate` enum (`OwnerOnly`, `InternalOnly`, `TunnelOnly`, `AccessGated`) + mandatory identity-header scrubbing (`X-Authentik-*`, `Remote-*`, `X-Remote-*`, `X-WEBAUTH-*`, `X-Pgadmin-User`, `X-Forwarded-*`) + `never_public_hosts` validation guardrail | **Replaced & formally verified** |
| **Custom JSON log-filter blocks** | Easy to miss new sensitive headers or query params across vhosts | Built-in `RedactedLogRecord` + WAF evidence redactor with Lean-proved absence of sensitive headers (`Authorization`, `Cookie`, `X-Management-Key`, etc.) and query params (`code`, `state`, `password`, `token`, `redirect_url`) | **Replaced & formally verified** |
| **Direct-WAN UDP/TCP 443 media & API routing** | Separate HTTP/3 handling and manual security header snippets | First-class HTTP/3 (QUIC) + HTTP/2 + HTTP/1.1 with `Alt-Svc`, ALPN, TLS 1.2/1.3, and per-route `response_headers` | **Replaced** |
| **No edge WAF / naive regex filtering** | Path-traversal, SQLi, XSS, SSRF, JSON bombs, and scanner sprays reach origins | Day-0 `O(n)` zero-ReDoS WAF (anti-evasion canonicalizer + structural tokenizers + positive JSON schema + bounded behavioral scorer) | **Added Day-0** |

## 2. What Stays Outside `veriprox` (Managed by Terraform / Infra)

`veriprox` intentionally does **not** replace the cloud or hardware network control plane:
1. **Cloudflare DNS records, Tunnel creation, and Access Applications/Policies** (MFA, owner allowlists, MCP portal definitions) remain Terraform-managed. Terraform exports only the Tunnel secret and Access `aud` tags into Kubernetes Secrets / `EdgePolicy` CRDs.
2. **Hardware Router & Hypervisor Firewalls** (VLAN zone isolation, default-drop forward chains, WireGuard VPN termination, BMC egress guards) remain outside the reverse proxy as defense-in-depth.
3. **Cloudflare Workers** (static edge responses, edge redirects, Workers-hosted APIs) remain at the Cloudflare edge.
4. **Raw SSH break-glass (`ssh://`) tunneling**: Current spike focuses on HTTP/1.1, HTTP/2, HTTP/3, and HTTP-over-Tunnel; raw TCP/SSH tunnel streams remain a follow-up milestone.

## 3. Honest Edge-Interop Status (Native Cloudflare Tunnel)

`veriprox-tunnel` implements the full outbound QUIC transport (`quinn`, ALPN `argotunnel`), Cap'n Proto single-segment aligned wire framing, the Sans-IO `TunnelSession` control-plane state machine (`RegisterConnection`, `UnregisterConnection`, `UpdateConfiguration`, `HeartbeatPing`/`Pong`, multiplexed HTTP streams, private hostname routing), fail-closed `Cf-Access-Jwt-Assertion` verification (`RS256`/`ES256`, JWKS caching/rotation, `iss` + `aud` validation), and a deterministic in-process `MockCfEdge` QUIC server tested end-to-end.

**Gap before live Cloudflare production cutover**: Cloudflare's production edge expects the exact compiled Cap'n Proto binary RPC schema (`tunnelrpc.capnp` method IDs & capability tables) over `cloudflared`'s `quic` datagram/stream multiplexer. Compiling the official `tunnelrpc.capnp` schema via `capnp-rust` (`capnp` CLI was not installed on the spike VM) and testing against a live Cloudflare sandbox account is the final wire-compatibility step required before retiring `cloudflared` in production.

## 4. Recommended Operating Model: Terraform + GitOps

- **Cloud Control Plane (Terraform)**: Manage Cloudflare DNS, Tunnel creation, and Access apps.
- **Ingress Data Plane (Kubernetes CRDs or Canonical JSON)**:
  - In **k3s/Kubernetes**: Deploy `k8s/` (Kustomize), apply `Ingress`/`HTTPRoute` + `EdgePolicy` + `WafPolicy` + `TunnelRoute` via GitOps. Live `EndpointSlice` updates eliminate stale upstreams and MetalLB IP sprawl.
  - In **Standalone VM mode**: Generate `veriprox.json` via Terraform `jsonencode(...)` (zero Jinja) or push atomic updates via `POST /load` on `127.0.0.1:2019` with `veriprox --validate` in CI.
