import Veriprox.Basic
import Veriprox.Framing
import Veriprox.Canonical
import Veriprox.Security
import Veriprox.Waf

/-
  Veriprox.StateMachine
  Formal proofs of end-to-end Sans-IO pipeline invariants:
  1. `ForwardUpstream` requires valid framing, clean canonicalization, allowlisted path/method,
     `Host == SNI`, passing zero-trust gate, non-bypassable post-canonicalization WAF evaluation,
     and scrubbed identity headers.
  2. Strict upstream response tenant / pooled keep-alive isolation.
  3. Bounded per-connection buffer invariant.
  Mirrors `crates/veriprox-core/src/state_machine.rs`.
-/

namespace Veriprox

structure IncomingRequest where
  headSummary : HeadSummary
  method      : String
  host        : String
  rawTokens   : List PathToken
  headers     : List Header
  query       : List (String × String)
  wafFields   : List (String × List UInt8 × Nat)
  keepAlive   : Bool
deriving Repr

/-- Check path/method allowlists with `denyPrefixes` taking strict precedence. -/
def routeAllowsRequest (route : RouteConfig) (method host canonicalPath : String) : Bool :=
  route.hosts.contains host &&
  !(route.denyPrefixes.any (fun d => canonicalPath.startsWith d)) &&
  (route.allowedPrefixes.isEmpty || route.allowedPrefixes.any (fun p => canonicalPath.startsWith p)) &&
  (route.allowedMethods.isEmpty || route.allowedMethods.contains method)

def joinSegments (segs : List String) : String :=
  "/" ++ String.intercalate "/" segs

/-- Pure Sans-IO request evaluation step matching `ConnState::evaluate_complete_request`. -/
def stepRequest
    (st : ConnState)
    (limits : ResourceLimits)
    (trust : TrustConfig)
    (route : RouteConfig)
    (wafThresholds : WafThresholds)
    (wafShadow : Bool)
    (meta : TransportMeta)
    (req : IncomingRequest)
    (binding : UpstreamBinding) : (ConnState × List Action) :=
  match st.phase with
  | .closed => (st, [])
  | .awaitingUpstream _ _ =>
      ({ st with phase := .closed, recvBufLen := 0 }, [.abortConnection "pipelined_while_awaiting"])
  | .readingHead =>
      -- Stage 1: Strict unambiguous HTTP/1.1 framing
      match validateFraming limits req.headSummary with
      | .error _ =>
          ({ st with phase := .closed, recvBufLen := 0 }, [.sendResponse 400 true])
      | .ok _ =>
          -- Stage 2: Bounded anti-evasion canonicalization
          match (canonicalizeTokens req.rawTokens).1 with
          | none =>
              let log := buildRedactedLog none req.method req.host "<rejected>" req.headers [] 400
              ({ st with phase := .closed, recvBufLen := 0 },
               [.emitLog log, .sendResponse 400 true])
          | some segs =>
              let cPath := joinSegments segs
              -- Stage 3: Strict host / path / method allowlist & deny_paths
              if !routeAllowsRequest route req.method req.host cPath then
                let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 403
                (st, [.emitLog log, .sendResponse 403 (!req.keepAlive)])
              else
                -- Stage 4: Non-bypassable zero-trust security gate + Host==SNI
                match evalGate route trust meta req.host with
                | .denyForbidden =>
                    let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 403
                    (st, [.emitLog log, .sendResponse 403 (!req.keepAlive)])
                | .abortConnection =>
                    let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 444
                    ({ st with phase := .closed, recvBufLen := 0 },
                     [.emitLog log, .abortConnection "gate_aborted"])
                | .allow =>
                    -- Stage 5: Non-bypassable Day-0 O(n) WAF (post-canonicalization, pre-ForwardUpstream)
                    let wafDec := evalWaf route.wafEnabled wafShadow wafThresholds req.wafFields
                    match wafDec.action with
                    | .block =>
                        let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 403
                        (st, [.emitLog log, .sendResponse 403 (!req.keepAlive)])
                    | .throttle =>
                        let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 429
                        (st, [.emitLog log, .sendResponse 429 (!req.keepAlive)])
                    | .abort =>
                        let log := buildRedactedLog (some route.id) req.method req.host cPath req.headers req.query 444
                        ({ st with phase := .closed, recvBufLen := 0 },
                         [.emitLog log, .abortConnection "waf_aborted"])
                    | .allow | .shadowLog =>
                        -- Stage 6: Mandatory identity-header scrubbing
                        let scrubbed := scrubIdentityHeaders req.headers
                        let fwd : ForwardPayload :=
                          { binding       := binding
                            routeId       := route.id
                            canonicalPath := cPath
                            headers       := scrubbed
                            wafEvaluated  := wafDec.evaluated
                            wafAction     := wafDec.action }
                        let allowKa := req.keepAlive && (st.requestsHandled + 1 < limits.maxKeepAliveReqs)
                        ({ st with
                            phase := .awaitingUpstream binding allowKa,
                            requestsHandled := st.requestsHandled + 1 },
                         [.forwardUpstream fwd])

/-- Pure Sans-IO upstream response handler enforcing strict keep-alive pool tenant isolation. -/
def stepUpstreamResponse
    (st : ConnState)
    (incomingBinding : UpstreamBinding)
    (status : Nat) : (ConnState × List Action) :=
  match st.phase with
  | .awaitingUpstream expectedBinding keepAlive =>
      if expectedBinding == incomingBinding then
        let nextPhase := if keepAlive then ConnPhase.readingHead else ConnPhase.closed
        ({ st with phase := nextPhase }, [.sendResponse status (!keepAlive)])
      else
        ({ st with phase := .closed, recvBufLen := 0 },
         [.abortConnection "upstream_binding_mismatch_isolation_guard"])
  | .readingHead | .closed =>
      ({ st with phase := .closed, recvBufLen := 0 },
       [.abortConnection "stray_upstream_response_tenant_isolation"])

/-- Bounded buffer ingestion step matching `ConnState::on_client_bytes`. -/
def stepIngestBytes (st : ConnState) (maxBufBytes chunkLen : Nat) : (ConnState × Option Action) :=
  if st.recvBufLen + chunkLen > maxBufBytes then
    ({ st with phase := .closed, recvBufLen := 0 }, some (.sendResponse 413 true))
  else
    ({ st with recvBufLen := st.recvBufLen + chunkLen }, none)

/-- Master Theorem 1 (End-to-End `ForwardUpstream` Security Invariant):
    Whenever `stepRequest` produces `Action.forwardUpstream fwd`, ALL of the following hold:
    1. Framing was unambiguous (`validateFraming = .ok`),
    2. Canonicalization succeeded (zero `..`, double-encoding, or backslash/NUL),
    3. Route path/method allowlist and `deny_paths` passed,
    4. Zero-trust security gate (`evalGate`) returned `.allow` (including `Host == SNI`),
    5. If `route.wafEnabled = true`, the O(n) WAF executed (`fwd.wafEvaluated = true`)
       and returned `.allow` or `.shadowLog` (never `.block`/`.throttle`/`.abort`),
    6. Every forwarded header is guaranteed free of caller-supplied identity/forwarding headers. -/
theorem forward_upstream_implies_all_invariants
    (st : ConnState) (limits : ResourceLimits) (trust : TrustConfig)
    (route : RouteConfig) (wafTh : WafThresholds) (wafShadow : Bool)
    (meta : TransportMeta) (req : IncomingRequest) (binding : UpstreamBinding)
    (fwd : ForwardPayload)
    (hFwd : Action.forwardUpstream fwd ∈
      (stepRequest st limits trust route wafTh wafShadow meta req binding).2) :
    (∃ f, validateFraming limits req.headSummary = .ok f) ∧
    (∃ segs, (canonicalizeTokens req.rawTokens).1 = some segs ∧
      routeAllowsRequest route req.method req.host (joinSegments segs) = true) ∧
    evalGate route trust meta req.host = .allow ∧
    (route.wafEnabled = true → fwd.wafEvaluated = true) ∧
    (fwd.wafAction = .allow ∨ fwd.wafAction = .shadowLog) ∧
    (∀ h ∈ fwd.headers, isIdentityHeader h.lowerName = false) := by
  unfold stepRequest at hFwd
  cases hPhase : st.phase with
  | closed => rw [hPhase] at hFwd; simp at hFwd
  | awaitingUpstream _ _ => rw [hPhase] at hFwd; simp at hFwd
  | readingHead =>
    rw [hPhase] at hFwd
    cases hFraming : validateFraming limits req.headSummary with
    | error e => rw [hFraming] at hFwd; simp at hFwd
    | ok f =>
      rw [hFraming] at hFwd
      cases hCanon : (canonicalizeTokens req.rawTokens).1 with
      | none => rw [hCanon] at hFwd; simp at hFwd
      | some segs =>
        rw [hCanon] at hFwd
        dsimp at hFwd
        by_cases hRoute : routeAllowsRequest route req.method req.host (joinSegments segs) = true
        · simp [hRoute] at hFwd
          cases hGate : evalGate route trust meta req.host with
          | denyForbidden => rw [hGate] at hFwd; simp at hFwd
          | abortConnection => rw [hGate] at hFwd; simp at hFwd
          | allow =>
            rw [hGate] at hFwd
            dsimp at hFwd
            cases hWafAct : (evalWaf route.wafEnabled wafShadow wafTh req.wafFields).action with
            | block => rw [hWafAct] at hFwd; simp at hFwd
            | throttle => rw [hWafAct] at hFwd; simp at hFwd
            | abort => rw [hWafAct] at hFwd; simp at hFwd
            | allow =>
              rw [hWafAct] at hFwd
              simp at hFwd
              subst hFwd
              refine ⟨⟨f, rfl⟩, ⟨segs, rfl, hRoute⟩, rfl, ?_, Or.inl rfl, ?_⟩
              · intro hEn
                simp [evalWaf, hEn]
              · exact scrub_removes_all_identity_headers req.headers
            | shadowLog =>
              rw [hWafAct] at hFwd
              simp at hFwd
              subst hFwd
              refine ⟨⟨f, rfl⟩, ⟨segs, rfl, hRoute⟩, rfl, ?_, Or.inr rfl, ?_⟩
              · intro hEn
                simp [evalWaf, hEn]
              · exact scrub_removes_all_identity_headers req.headers
        · have hRouteFalse : routeAllowsRequest route req.method req.host (joinSegments segs) = false :=
            Bool.eq_false_iff.mpr hRoute
          simp [hRouteFalse] at hFwd

/-- Master Theorem 2 (Pooled Keep-Alive Tenant Isolation):
    `stepUpstreamResponse` emits `Action.sendResponse` ONLY when the connection is awaiting
    an upstream response AND the incoming binding matches the exact expected binding.
    Any cross-connection or stray response aborts and closes the connection. -/
theorem upstream_response_tenant_isolation
    (st : ConnState) (incoming : UpstreamBinding) (status : Nat) (closeFlag : Bool)
    (hResp : Action.sendResponse status closeFlag ∈ (stepUpstreamResponse st incoming status).2) :
    ∃ ka, st.phase = .awaitingUpstream incoming ka := by
  unfold stepUpstreamResponse at hResp
  cases hPhase : st.phase with
  | readingHead => rw [hPhase] at hResp; simp at hResp
  | closed => rw [hPhase] at hResp; simp at hResp
  | awaitingUpstream expected ka =>
    rw [hPhase] at hResp
    dsimp at hResp
    by_cases hEq : expected == incoming
    · simp [hEq] at hResp
      have hEq' : expected = incoming := beq_iff_eq.mp hEq
      subst hEq'
      exact ⟨ka, rfl⟩
    · simp [hEq] at hResp

/-- Master Theorem 3 (Bounded Per-Connection Buffer Invariant):
    If `st.recvBufLen ≤ maxBufBytes`, then after ingesting any chunk of arbitrary size,
    the resulting `recvBufLen` remains `≤ maxBufBytes`. -/
theorem bounded_buffer_invariant
    (st : ConnState) (maxBufBytes chunkLen : Nat)
    (_hPre : st.recvBufLen ≤ maxBufBytes) :
    (stepIngestBytes st maxBufBytes chunkLen).1.recvBufLen ≤ maxBufBytes := by
  unfold stepIngestBytes
  split
  · simp
  · dsimp
    omega

end Veriprox
