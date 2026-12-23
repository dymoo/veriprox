import Veriprox.Basic

/-
  Veriprox.Framing
  Formal proofs of unambiguous HTTP/1.1 framing (request-smuggling impossibility)
  and `Host == SNI` verification. Mirrors `crates/veriprox-core/src/http1.rs`
  and `crates/veriprox-core/src/security.rs`.
-/

namespace Veriprox

/-- Summary of framing-relevant headers extracted from an HTTP/1.1 request head. -/
structure HeadSummary where
  headerCount         : Nat
  hostCount           : Nat
  contentLengths      : List Nat
  transferEncodings   : List String
deriving Repr, DecidableEq

/-- Strict RFC 9112 framing validator matching `parse_http1_head`. -/
def validateFraming (limits : ResourceLimits) (h : HeadSummary) : Except FramingError Framing :=
  if h.headerCount > limits.maxHeaderCount then
    .error .tooManyHeaders
  else if h.hostCount == 0 then
    .error .missingHostHeader
  else if h.hostCount > 1 then
    .error .duplicateHostHeader
  else
    match h.contentLengths, h.transferEncodings with
    | _ :: _, _ :: _ => .error .smugglingConflictClTe
    | _ :: _ :: _, [] => .error .duplicateContentLength
    | [n], [] =>
        if n > limits.maxBodyBytes then
          .error .bodyTooLarge
        else if n == 0 then
          .ok .noBody
        else
          .ok (.contentLength n)
    | [], [te] =>
        if te == "chunked" then
          .ok .chunked
        else
          .error .unsupportedTransferEncoding
    | [], _ :: _ :: _ => .error .unsupportedTransferEncoding
    | [], [] => .ok .noBody

/-- `Host == SNI` verification predicate matching `check_host_eq_sni`. -/
def checkHostEqSni (host : String) (sni : Option String) (required : Bool) : Bool :=
  if !required then
    true
  else
    match sni with
    | some s => host == s
    | none   => true

/-- Theorem 1 (Request-Smuggling Impossibility — CL + TE Conflict):
    No request carrying both `Content-Length` and `Transfer-Encoding` can ever be
    accepted by `validateFraming`. -/
theorem smuggling_cl_te_impossible
    (limits : ResourceLimits) (h : HeadSummary)
    (cl : Nat) (cls : List Nat) (te : String) (tes : List String)
    (hCl : h.contentLengths = cl :: cls)
    (hTe : h.transferEncodings = te :: tes)
    (f : Framing) :
    validateFraming limits h ≠ .ok f := by
  unfold validateFraming
  rw [hCl, hTe]
  split
  · simp
  · split
    · simp
    · split
      · simp
      · simp

/-- Theorem 2 (Duplicate Content-Length Impossibility):
    No request carrying two or more `Content-Length` headers can ever be accepted. -/
theorem duplicate_cl_impossible
    (limits : ResourceLimits) (h : HeadSummary)
    (a b : Nat) (rest : List Nat)
    (hCl : h.contentLengths = a :: b :: rest)
    (f : Framing) :
    validateFraming limits h ≠ .ok f := by
  unfold validateFraming
  rw [hCl]
  cases hTe : h.transferEncodings with
  | nil =>
    split <;> try simp
    split <;> try simp
    split <;> simp
  | cons te tes =>
    split <;> try simp
    split <;> try simp
    split <;> simp

/-- Theorem 3 (Bounded Content-Length Invariant):
    Every accepted `ContentLength n` framing obeys `n ≤ limits.maxBodyBytes`. -/
theorem framing_implies_bounded_body
    (limits : ResourceLimits) (h : HeadSummary) (n : Nat)
    (hOk : validateFraming limits h = .ok (.contentLength n)) :
    n ≤ limits.maxBodyBytes := by
  unfold validateFraming at hOk
  split at hOk
  · cases hOk
  · split at hOk
    · cases hOk
    · split at hOk
      · cases hOk
      · cases hCl : h.contentLengths with
        | nil =>
          rw [hCl] at hOk
          cases hTe : h.transferEncodings with
          | nil => rw [hTe] at hOk; cases hOk
          | cons te tes =>
            rw [hTe] at hOk
            cases tes with
            | nil =>
              by_cases hChunk : te == "chunked"
              · simp [hChunk] at hOk
              · simp [hChunk] at hOk
            | cons _ _ => cases hOk
        | cons m ms =>
          rw [hCl] at hOk
          cases hTe : h.transferEncodings with
          | cons _ _ => rw [hTe] at hOk; simp at hOk
          | nil =>
            rw [hTe] at hOk
            cases ms with
            | cons _ _ => simp at hOk
            | nil =>
              dsimp at hOk
              by_cases hGt : m > limits.maxBodyBytes
              · simp [hGt] at hOk
              · by_cases hZero : m == 0
                · simp [hGt, hZero] at hOk
                · simp [hGt, hZero] at hOk
                  cases hOk
                  omega

/-- Theorem 4 (`Host == SNI` Enforcement):
    When `requireHostEqSni = true` and a TLS SNI is present that differs from `Host`,
    `checkHostEqSni` strictly returns `false`. -/
theorem host_sni_mismatch_rejected (host sni : String) (hNe : host ≠ sni) :
    checkHostEqSni host (some sni) true = false := by
  unfold checkHostEqSni
  simp [hNe]

end Veriprox
