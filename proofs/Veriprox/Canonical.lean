import Veriprox.Basic

/-
  Veriprox.Canonical
  Formal proofs of single-pass bounded canonicalization & anti-evasion front gate.
  Mirrors `crates/veriprox-core/src/canonical.rs`.
-/

namespace Veriprox

def maxCanonicalBytes : Nat := 8192

inductive PathToken where
  | plainSegment (s : String)
  | dotSegment
  | parentTraversal   -- ".."
  | doubleEncoded     -- "%25..."
  | encodedSepOrDot   -- "%2f" / "%5c" / "%2e"
  | backslashOrNull   -- '\\' or NUL/control
deriving Repr, DecidableEq

/-- Single-pass bounded anti-evasion canonicalizer operating over tokenized path input.
    Returns `(acceptedSegments?, stepsExecuted)`. -/
def canonicalizeTokensAux : List PathToken → List String → Nat → (Option (List String) × Nat)
  | [], acc, steps => (some acc.reverse, steps)
  | tok :: rest, acc, steps =>
      match tok with
      | .parentTraversal => (none, steps + 1)
      | .doubleEncoded   => (none, steps + 1)
      | .encodedSepOrDot => (none, steps + 1)
      | .backslashOrNull => (none, steps + 1)
      | .dotSegment      => canonicalizeTokensAux rest acc (steps + 1)
      | .plainSegment s  =>
          if s == ".." then
            (none, steps + 1)
          else if s == "" || s == "." then
            canonicalizeTokensAux rest acc (steps + 1)
          else
            canonicalizeTokensAux rest (s :: acc) (steps + 1)

def canonicalizeTokens (toks : List PathToken) : (Option (List String) × Nat) :=
  if toks.length > maxCanonicalBytes then
    (none, 0)
  else
    canonicalizeTokensAux toks [] 0

/-- Theorem 1 (Bounded Linear Time `O(n)`):
    `canonicalizeTokensAux` always executes at most `toks.length` additional steps. -/
theorem canonicalize_aux_bounded_steps (toks : List PathToken) (acc : List String) (steps : Nat) :
    (canonicalizeTokensAux toks acc steps).2 ≤ steps + toks.length := by
  induction toks generalizing acc steps with
  | nil => simp [canonicalizeTokensAux]
  | cons tok rest ih =>
    cases tok with
    | parentTraversal => simp [canonicalizeTokensAux]
    | doubleEncoded   => simp [canonicalizeTokensAux]
    | encodedSepOrDot => simp [canonicalizeTokensAux]
    | backslashOrNull => simp [canonicalizeTokensAux]
    | dotSegment =>
      simp only [canonicalizeTokensAux, List.length_cons]
      have h := ih acc (steps + 1)
      omega
    | plainSegment s =>
      simp only [canonicalizeTokensAux, List.length_cons]
      split
      · simp
      · split
        · have h := ih acc (steps + 1); omega
        · have h := ih (s :: acc) (steps + 1); omega

theorem canonicalize_bounded_steps (toks : List PathToken) :
    (canonicalizeTokens toks).2 ≤ toks.length ∧ (canonicalizeTokens toks).2 ≤ maxCanonicalBytes := by
  unfold canonicalizeTokens
  split
  · constructor <;> omega
  · have h := canonicalize_aux_bounded_steps toks [] 0
    simp at h
    constructor <;> omega

/-- Helper: forbidden anti-evasion tokens always cause rejection. -/
def isForbiddenToken : PathToken → Bool
  | .parentTraversal => true
  | .doubleEncoded   => true
  | .encodedSepOrDot => true
  | .backslashOrNull => true
  | .plainSegment s  => s == ".."
  | .dotSegment      => false

theorem canonicalize_aux_rejects_forbidden
    (toks : List PathToken) (acc : List String) (steps : Nat)
    (t : PathToken) (hMem : t ∈ toks) (hForb : isForbiddenToken t = true) :
    (canonicalizeTokensAux toks acc steps).1 = none := by
  induction toks generalizing acc steps with
  | nil => cases hMem
  | cons hd tl ih =>
    cases hMem with
    | head =>
      cases t with
      | parentTraversal => rfl
      | doubleEncoded   => rfl
      | encodedSepOrDot => rfl
      | backslashOrNull => rfl
      | dotSegment      => simp [isForbiddenToken] at hForb
      | plainSegment s  =>
        simp [isForbiddenToken] at hForb
        simp [canonicalizeTokensAux, hForb]
    | tail _ hInTl =>
      cases hd with
      | parentTraversal => rfl
      | doubleEncoded   => rfl
      | encodedSepOrDot => rfl
      | backslashOrNull => rfl
      | dotSegment      => exact ih acc (steps + 1) hInTl
      | plainSegment s  =>
        simp only [canonicalizeTokensAux]
        split
        · rfl
        · split
          · exact ih acc (steps + 1) hInTl
          · exact ih (s :: acc) (steps + 1) hInTl

/-- Theorem 2 (Anti-Evasion Impossibility):
    Any path containing `..`, double-encoding (`%25`), encoded separators/dots (`%2f`/`%2e`),
    or backslash/NUL is guaranteed to be rejected before routing or WAF inspection. -/
theorem canonicalize_rejects_evasion
    (toks : List PathToken) (t : PathToken)
    (hMem : t ∈ toks) (hForb : isForbiddenToken t = true) :
    (canonicalizeTokens toks).1 = none := by
  unfold canonicalizeTokens
  split
  · rfl
  · exact canonicalize_aux_rejects_forbidden toks [] 0 t hMem hForb

/-- Theorem 3 (No Traversal Segment in Canonical Output):
    Every accepted canonical segment list contains zero `".."` segments. -/
theorem canonicalize_aux_no_parent_in_output
    (toks : List PathToken) (acc : List String) (steps : Nat) (out : List String)
    (hAcc : ∀ x ∈ acc, x ≠ "..")
    (hOk : (canonicalizeTokensAux toks acc steps).1 = some out) :
    ∀ x ∈ out, x ≠ ".." := by
  induction toks generalizing acc steps out with
  | nil =>
    simp [canonicalizeTokensAux] at hOk
    subst hOk
    intro x hx
    exact hAcc x (List.mem_reverse.mp hx)
  | cons hd tl ih =>
    cases hd with
    | parentTraversal => simp [canonicalizeTokensAux] at hOk
    | doubleEncoded   => simp [canonicalizeTokensAux] at hOk
    | encodedSepOrDot => simp [canonicalizeTokensAux] at hOk
    | backslashOrNull => simp [canonicalizeTokensAux] at hOk
    | dotSegment => exact ih acc (steps + 1) out hAcc hOk
    | plainSegment s =>
      simp only [canonicalizeTokensAux] at hOk
      by_cases hDotDot : s == ".."
      · simp [hDotDot] at hOk
      · simp [hDotDot] at hOk
        split at hOk
        · exact ih acc (steps + 1) out hAcc hOk
        · apply ih (s :: acc) (steps + 1) out
          · intro x hx
            cases hx with
            | head =>
              intro hEq
              subst hEq
              simp at hDotDot
            | tail _ hIn => exact hAcc x hIn
          · exact hOk

theorem canonicalize_output_free_of_traversal
    (toks : List PathToken) (out : List String)
    (hOk : (canonicalizeTokens toks).1 = some out) :
    ∀ seg ∈ out, seg ≠ ".." := by
  unfold canonicalizeTokens at hOk
  split at hOk
  · cases hOk
  · exact canonicalize_aux_no_parent_in_output toks [] 0 out (by intro x hx; cases hx) hOk

end Veriprox
