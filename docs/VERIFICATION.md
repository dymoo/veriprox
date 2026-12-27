# Verification scope

Run `blood test` with Blood 0.0.25. The production core has no host capabilities. The concurrent tests run in the server package so its scheduler never enters the core.

* The finite connection model uses two tenants and up to two requests per connection. A separate transition table predicts both the state and the output of `step_conn` for every generated edge. Liveness assumes weak fairness for upstream completion or reset. Four deliberately faulty models must violate the expected invariants.
* The pair model explores two interchangeable connections competing for one slot. It checks ownership, tenant clearing and capacity in the concrete and symmetry-folded graphs. The test requires the folded graph to be smaller and both searches to finish.
* The server test records invocation and response times around real shared `SwarmShield` operations. Wing–Gong search checks those histories against a one-slot, three-credit sequential model. A history admitting two concurrent owners must fail. This covers the recorded schedules only.
* Differential tests compare normalized paths against a split-and-replace implementation over a finite input grammar, and WAF dispatch against a small independent classification table. Seeds and shrinking make failures reproducible. Property tests also sample framing, redaction and count estimates.
* The heap allocation budget applies to the named classifier test. No allocation bound is claimed for the entire request.

## Live contracts

Run `tools/native tools/verify` for the complete repository gate. In addition to the Blood suite it checks the built CLI, schema, CRDs, Kustomize output and the official connector validator. The Python suite starts the compiled executable and ephemeral local services. It covers HTTP/1.1, H2 and H3 with simultaneous streams, split transfers, HEAD, SSE, WebSocket echo, TLS rotation with rollback, mTLS, Access JWKS, Prometheus and Loki, connection caps, reloads, SIGTERM and Kubernetes recovery.

To check a packaged binary independently, set `VERIPROX` to its path and run `tools/native python3 tests/contracts.py` followed by `tools/native python3 tests/live.py`. This uses the pinned HTTP/3-capable curl. No homelab credentials or production traffic are needed.

These tests depend on the Blood compiler, runtime and libraries. They give no unbounded mathematical proof or verification of the network stack. The previous Lean files remain in git history at `df35ed1`.

### Isolated Kubernetes API

The CI workflow downloads a checksum-pinned Kubernetes SIGs envtest archive. For a local run, set `KUBEBUILDER_ASSETS` to the directory containing `kube-apiserver`, `etcd` and `kubectl` and run `VERIPROX=./target/veriprox python3 tests/kubernetes.py`. The test creates temporary certificates, binds its processes only to loopback and supplies its own explicit API endpoint and client credentials. It installs the rendered standard resources including the CRDs in this disposable API, exercises real ServiceAccount RBAC, verifies named port resolution, removes the test binding and checks recovery after restoring it. No scheduler, nodes, external ingress or live cluster is involved.

### Concurrent reload rehearsal

Run `VERIPROX=./target/veriprox python3 tests/soak.py` for the longer local check. Eight clients keep their original TCP or TLS connection open while a ninth client submits 25 valid updates and 25 invalid ones. Each of the two local origins must receive 4,000 requests. The test also checks that the generation reaches 26 and both reload counters agree with the submitted changes. The smaller CI invocation uses the same assertions.
