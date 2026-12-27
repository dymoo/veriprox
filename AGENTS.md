# Veriprox Agent Guide

`veriprox` is written in **Blood** (`v0.0.25`) with executable state-space / refinement / mutation verification via Blood's **`pkg/verify`**.

## Required Reading Before Editing `.blood` Files

Read [.agents/skills/blood/SKILL.md](.agents/skills/blood/SKILL.md) (mirrored at `.claude/skills/blood/SKILL.md`) before writing or modifying any Blood code.

## Workspace Layout & Capability Boundaries

- `packages/veriprox_core/` — **`caps: []` (strict zero-I/O, zero-FFI core)**. Never add host capabilities here. Keep `ForwardPermit` and `RedactedAuditLog` sealed `linear struct`s so non-bypassability and log redaction remain compiler-enforced.
- `packages/veriprox_tunnel/` — Cloudflare Tunnel `tunnelrpc` state machine, deterministic `TunnelTransport` service, and fail-closed Cloudflare Access JWT verifier (`pkg/jwt`).
- `packages/veriprox_k8s/` — Day-1 Kubernetes CRD (`EdgePolicy`, `WafPolicy`, `TunnelRoute`) compiler, YAML emitter (`pkg/yaml`), and `http.Client` API watcher (tested zero-socket via `http.Client.Stub`).
- `packages/veriprox_io/` — Linux peer lookup, stream deadlines, OpenSSL and libcurl adapters. Keep native operations outside the core.
- `packages/veriprox_server/` — Binary entry (`veriprox.server.main`), `@derive(http.Api)` Admin API, `:2020/metrics` Prometheus/OpenMetrics exporter (`pkg/metrics`), Loki-native JSON logging, upstream pool, and HTTP proxy listener.
- `packages/veriprox_bench/` — Pure-Blood keep-alive origin and concurrent load generator.

## Commands

```sh
export PATH="$HOME/.blood/bin:$PATH"
# tools/native pins the Linux native libraries. Set BLOOD_CC to reuse an installed Nix Clang wrapper.
tools/native blood test                       # Inner loop (unit + property + pkg/verify model checks)
tools/native blood check && tools/native blood lint        # Finish gate
tools/native blood build veriprox.server.main -o ./veriprox
```

## Public Repo Hygiene (Strict)

This repository is **PUBLIC**. Never commit personal domains, private homelab IPs, emails, tokens, credentials, or internal cluster identifiers. Use RFC 2606 (`example.com`, `example.test`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) placeholders only.
