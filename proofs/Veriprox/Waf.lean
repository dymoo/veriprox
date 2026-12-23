import Veriprox.Basic
import Veriprox.Security

/-
  Veriprox.Waf
  Formal proofs of the Day-0 O(n) Intelligent WAF invariants:
  1. Strictly bounded linear-time execution (guaranteed termination, ReDoS-free).
  2. Preserves log redaction across all emitted WAF telemetry signals.
  3. Non-bypassable enforcement ordering (proved jointly in `StateMachine.lean`).
  Mirrors `crates/veriprox-core/src/waf/`.
-/

namespace Veriprox

def maxWafInspectBytes : Nat := 65536

structure WafThresholds where
  throttleAt : Nat
  blockAt    : Nat
  abortAt    : Nat
deriving Repr, DecidableEq

structure WafSignal where
  category         : String
  field            : String
  score            : Nat
  redactedEvidence : String
deriving Repr, DecidableEq

structure WafDecision where
  evaluated     : Bool
  action        : WafAction
  totalScore    : Nat
  signals       : List WafSignal
  stepsExecuted : Nat
  stepBudget    : Nat
deriving Repr, DecidableEq

/-- Redact WAF evidence so sensitive header or query parameter values are never emitted raw. -/
def redactWafEvidence (fieldName rawPreview : String) : String :=
  if isSensitiveLogHeader fieldName || isSensitiveQueryParam fieldName then
    "[REDACTED]"
  else
    rawPreview

/-- Bounded linear scan over a single field (`O(min(len, maxWafInspectBytes))` steps).
    Models the Aho-Corasick prefilter + single-pass tokenizer pipeline. -/
def scanFieldLinear (fieldName : String) (bytes : List UInt8) (triggerScore : Nat) :
    (Option WafSignal × Nat) :=
  let bounded := bytes.take maxWafInspectBytes
  let steps := bounded.length
  if triggerScore > 0 then
    (some { category := "structural",
            field := fieldName,
            score := triggerScore,
            redactedEvidence := redactWafEvidence fieldName "<snippet>" },
     steps)
  else
    (none, steps)

/-- Evaluate the Day-0 O(n) WAF over a list of `(fieldName, bytes, analyzerScore)` tuples. -/
def evalFieldsAux :
    List (String × List UInt8 × Nat) → List WafSignal → Nat → Nat →
    (List WafSignal × Nat × Nat)
  | [], sigs, score, steps => (sigs.reverse, score, steps)
  | (fname, bytes, sc) :: rest, sigs, score, steps =>
      let (sigOpt, s) := scanFieldLinear fname bytes sc
      match sigOpt with
      | some sig => evalFieldsAux rest (sig :: sigs) (score + sig.score) (steps + s)
      | none     => evalFieldsAux rest sigs score (steps + s)

def scoreToAction (th : WafThresholds) (shadowMode : Bool) (score : Nat) : WafAction :=
  let raw :=
    if score ≥ th.abortAt then .abort
    else if score ≥ th.blockAt then .block
    else if score ≥ th.throttleAt then .throttle
    else .allow
  if shadowMode then
    match raw with
    | .allow => .allow
    | _      => .shadowLog
  else
    raw

def evalWaf
    (enabled shadowMode : Bool)
    (th : WafThresholds)
    (fields : List (String × List UInt8 × Nat)) : WafDecision :=
  let budget := fields.length * maxWafInspectBytes
  if !enabled then
    { evaluated := false, action := .allow, totalScore := 0, signals := [],
      stepsExecuted := 0, stepBudget := budget }
  else
    let (sigs, score, steps) := evalFieldsAux fields [] 0 0
    { evaluated := true,
      action := scoreToAction th shadowMode score,
      totalScore := score,
      signals := sigs,
      stepsExecuted := steps,
      stepBudget := budget }

/-- Helper bound for `scanFieldLinear`. -/
theorem scanFieldLinear_steps_bounded (fname : String) (bytes : List UInt8) (sc : Nat) :
    (scanFieldLinear fname bytes sc).2 ≤ maxWafInspectBytes := by
  unfold scanFieldLinear
  split <;> simp [List.length_take, Nat.min_le_left]

theorem evalFieldsAux_steps_bounded
    (fields : List (String × List UInt8 × Nat))
    (sigs : List WafSignal) (score steps : Nat) :
    (evalFieldsAux fields sigs score steps).2.2 ≤ steps + fields.length * maxWafInspectBytes := by
  induction fields generalizing sigs score steps with
  | nil => simp [evalFieldsAux]
  | cons hd tl ih =>
    rcases hd with ⟨fname, bytes, sc⟩
    simp only [evalFieldsAux, List.length_cons]
    have hScan := scanFieldLinear_steps_bounded fname bytes sc
    cases hOpt : (scanFieldLinear fname bytes sc).1 with
    | none =>
      dsimp
      have hRec := ih sigs score (steps + (scanFieldLinear fname bytes sc).2)
      have hMul : (tl.length + 1) * maxWafInspectBytes =
          tl.length * maxWafInspectBytes + maxWafInspectBytes := by
        rw [Nat.add_mul, Nat.one_mul]
      omega
    | some sig =>
      dsimp
      have hRec := ih (sig :: sigs) (score + sig.score) (steps + (scanFieldLinear fname bytes sc).2)
      have hMul : (tl.length + 1) * maxWafInspectBytes =
          tl.length * maxWafInspectBytes + maxWafInspectBytes := by
        rw [Nat.add_mul, Nat.one_mul]
      omega

/-- Theorem 1 (ReDoS-Free Linear Step Bound & Guaranteed Termination):
    For any input fields, `evalWaf` always terminates within `fields.length * maxWafInspectBytes`
    steps (`stepsExecuted ≤ stepBudget`). -/
theorem waf_bounded_steps_redos_free
    (enabled shadowMode : Bool) (th : WafThresholds)
    (fields : List (String × List UInt8 × Nat)) :
    (evalWaf enabled shadowMode th fields).stepsExecuted ≤
      (evalWaf enabled shadowMode th fields).stepBudget := by
  unfold evalWaf
  split
  · simp
  · have h := evalFieldsAux_steps_bounded fields [] 0 0
    simpa using h

/-- Helper: every signal produced by `evalFieldsAux` preserves sensitive-field redaction. -/
def signalIsProperlyRedacted (sig : WafSignal) : Prop :=
  (isSensitiveLogHeader sig.field = true ∨ isSensitiveQueryParam sig.field = true) →
    sig.redactedEvidence = "[REDACTED]"

theorem scanFieldLinear_preserves_redaction
    (fname : String) (bytes : List UInt8) (sc : Nat) (sig : WafSignal)
    (hSome : (scanFieldLinear fname bytes sc).1 = some sig) :
    signalIsProperlyRedacted sig := by
  unfold scanFieldLinear at hSome
  split at hSome
  · cases hSome
    intro hSens
    unfold redactWafEvidence
    rcases hSens with hH | hQ
    · simp [hH]
    · simp [hQ]
  · cases hSome

theorem evalFieldsAux_preserves_redaction
    (fields : List (String × List UInt8 × Nat))
    (sigs : List WafSignal) (score steps : Nat)
    (hAcc : ∀ s ∈ sigs, signalIsProperlyRedacted s) :
    ∀ s ∈ (evalFieldsAux fields sigs score steps).1, signalIsProperlyRedacted s := by
  induction fields generalizing sigs score steps with
  | nil =>
    simp only [evalFieldsAux]
    intro s hs
    exact hAcc s (List.mem_reverse.mp hs)
  | cons hd tl ih =>
    rcases hd with ⟨fname, bytes, sc⟩
    simp only [evalFieldsAux]
    cases hOpt : (scanFieldLinear fname bytes sc).1 with
    | none => exact ih sigs score (steps + (scanFieldLinear fname bytes sc).2) hAcc
    | some sig =>
      apply ih (sig :: sigs) (score + sig.score) (steps + (scanFieldLinear fname bytes sc).2)
      intro s hs
      cases hs with
      | head => exact scanFieldLinear_preserves_redaction fname bytes sc sig hOpt
      | tail _ hIn => exact hAcc s hIn

/-- Theorem 2 (WAF Alert Telemetry Log-Redaction Preservation):
    Every alert signal emitted by `evalWaf` for a sensitive header or query parameter
    provably carries `redactedEvidence = "[REDACTED]"`. -/
theorem waf_preserves_log_redaction
    (enabled shadowMode : Bool) (th : WafThresholds)
    (fields : List (String × List UInt8 × Nat)) :
    ∀ sig ∈ (evalWaf enabled shadowMode th fields).signals, signalIsProperlyRedacted sig := by
  unfold evalWaf
  split
  · intro sig hMem; cases hMem
  · exact evalFieldsAux_preserves_redaction fields [] 0 0 (by intro s hs; cases hs)

end Veriprox
