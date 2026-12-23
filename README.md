# veriprox

An engineering spike for an **agent-ready, Lean 4 verified, zero-`unsafe` async Rust reverse proxy & Kubernetes ingress controller**.

## Goals

- **Zero-`unsafe` Sans-IO Core** (`#![forbid(unsafe_code)]` across workspace crates)
- **First-Class HTTP/3 (QUIC) + HTTP/2 + HTTP/1.1** with TLS 1.2/1.3, ACME DNS-01, and pinned mTLS upstreams
- **Day-0 Intelligent, Performant WAF** (linear-time `O(n)`, zero-ReDoS, grammar/tokenizer structural analyzers, positive schema enforcement, bounded-memory behavioral scoring)
- **Day-1 Kubernetes Support** (`kube-rs` controller watching Gateway API / Ingress, typed security CRDs, and `Service`/`EndpointSlice`)
- **Native Cloudflare Tunnel & Fail-Closed Access JWT** support
- **Agent-Ready DevOps UX** (canonical JSON config, `--validate`, atomic localhost Admin API with rollback, structured JSON telemetry, deterministic offline replay tests)
- **Lean 4 Formal Verification** (`proofs/`, zero `sorry`s) covering non-bypassable access/peer gates, mandatory identity-header scrubbing, log redaction, request-smuggling impossibility, bounded resources, and WAF non-bypassability/termination

*Status: initial repository bootstrap — spike implementation in progress.*
