# Verification scope

Run `blood test` with Blood 0.0.25. The production core has no host capabilities. The concurrent tests run in the server package so its scheduler never enters the core.

* The finite connection model uses two tenants and up to two requests per connection. A separate transition table predicts both the state and the output of `step_conn` for every generated edge. Liveness assumes weak fairness for upstream completion or reset. Four deliberately faulty models must violate the expected invariants.
* The pair model explores two interchangeable connections competing for one slot. It checks ownership, tenant clearing and capacity in the concrete and symmetry-folded graphs. The test requires the folded graph to be smaller and both searches to finish.
* The server test records invocation and response times around real shared `SwarmShield` operations. Wing–Gong search checks those histories against a one-slot, three-credit sequential model. A history admitting two concurrent owners must fail. This covers the recorded schedules only.
* Differential tests compare normalized paths against a split-and-replace implementation over a finite input grammar, and WAF dispatch against a small independent classification table. Seeds and shrinking make failures reproducible. Property tests also sample framing, redaction and count estimates.
* The heap allocation budget applies to the named classifier test. No allocation bound is claimed for the entire request.

These tests depend on the Blood compiler, runtime and libraries. They give no unbounded mathematical proof or verification of the network stack. The previous Lean files remain in git history at `df35ed1`.
