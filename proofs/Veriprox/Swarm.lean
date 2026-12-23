import Veriprox.Basic

/-
  Veriprox.Swarm
  Formal proofs of Anti-Agent-Swarm defense & MCP Layer-7 guardrails:
  1. Sybil-proof O(1) bounded memory for Count-Min Sketch tracking under arbitrary attacker IPs.
  2. Hard concurrency ceiling enforcement (`inFlight < maxInFlight`).
  3. Cost-weighted budget ceiling enforcement (`spent + cost ≤ budget`).
  4. Honeypot `trap_paths` non-bypassability (always aborts, never forwards).
  5. MCP / JSON-RPC tool allowlist & denylist non-bypassability.
  6. OODA-loop uniform error masking under Swarm Defense Mode.
  Mirrors `crates/veriprox-core/src/waf/{swarm,mcp}.rs`.
-/

namespace Veriprox

/-- Fixed-size Count-Min Sketch dimensions (4 rows × 256 cols = 1024 cells). -/
def cmsRows : Nat := 4
def cmsCols : Nat := 256
def cmsMaxCells : Nat := cmsRows * cmsCols

/-- Fixed-capacity sketch represented as a flat cell array of exact length `cmsMaxCells`. -/
structure BoundedSketch where
  cells : List Nat
  hLen  : cells.length = cmsMaxCells

/-- Update a single cell in-place (preserving exact length `cmsMaxCells`). -/
def updateCell (xs : List Nat) (idx delta : Nat) : List Nat :=
  match xs, idx with
  | [], _ => []
  | x :: rest, 0 => (x + delta) :: rest
  | x :: rest, k + 1 => x :: updateCell rest k delta

theorem updateCell_length (xs : List Nat) (idx delta : Nat) :
    (updateCell xs idx delta).length = xs.length := by
  induction xs generalizing idx with
  | nil => simp [updateCell]
  | cons x rest ih =>
    cases idx with
    | zero => simp [updateCell]
    | succ k => simp [updateCell, ih k]

def sketchAdd (sk : BoundedSketch) (idx delta : Nat) : BoundedSketch :=
  { cells := updateCell sk.cells (idx % cmsMaxCells) delta
    hLen  := by rw [updateCell_length, sk.hLen] }

/-- Theorem 1 (Sybil-Proof Bounded Memory):
    After any arbitrary sequence of distinct attacker IPs/fingerprints is inserted into
    the Count-Min Sketch, memory usage remains identically equal to `cmsMaxCells` (`O(1)`). -/
theorem cms_memory_strictly_bounded
    (sk : BoundedSketch) (events : List (Nat × Nat)) :
    (events.foldl (fun acc ev => sketchAdd acc ev.1 ev.2) sk).cells.length = cmsMaxCells := by
  induction events generalizing sk with
  | nil => exact sk.hLen
  | cons ev rest ih => exact ih (sketchAdd sk ev.1 ev.2)

structure SwarmPolicy where
  enabled             : Bool
  maxInFlight         : Nat
  maxPrincipalInFlight: Nat
  requestCost         : Nat
  principalBudget     : Nat
  trapPaths           : List String
  maskErrorsInSwarm   : Bool
deriving Repr, DecidableEq

structure SwarmState where
  routeInFlight     : Nat
  principalInFlight : Nat
  principalSpent    : Nat
  clusterPoisoned   : Bool
  swarmDefenseOn    : Bool
deriving Repr, DecidableEq

inductive SwarmVerdict where
  | allow
  | denyConcurrency
  | denyBudget
  | abortTrapPath
  | abortPoisonedCluster
deriving Repr, DecidableEq

/-- Deterministic swarm admission step matching `SwarmDefenseEngine::admit_request`. -/
def evalSwarmAdmission
    (policy : SwarmPolicy) (st : SwarmState) (canonicalPath : String) : SwarmVerdict :=
  if !policy.enabled then
    .allow
  else if policy.trapPaths.contains canonicalPath then
    .abortTrapPath
  else if st.clusterPoisoned then
    .abortPoisonedCluster
  else if st.routeInFlight ≥ policy.maxInFlight then
    .denyConcurrency
  else if st.principalInFlight ≥ policy.maxPrincipalInFlight then
    .denyConcurrency
  else if st.principalSpent + policy.requestCost > policy.principalBudget then
    .denyBudget
  else
    .allow

/-- Theorem 2 (Trap-Path Non-Bypassability):
    When swarm defense is enabled, any request targeting a configured `trap_path`
    ALWAYS returns `.abortTrapPath` (never `.allow`). -/
theorem trap_path_always_aborts
    (policy : SwarmPolicy) (st : SwarmState) (path : String)
    (hEn : policy.enabled = true)
    (hTrap : policy.trapPaths.contains path = true) :
    evalSwarmAdmission policy st path = .abortTrapPath := by
  unfold evalSwarmAdmission
  rw [hEn, hTrap]
  rfl

/-- Theorem 3 (Hard Concurrency Ceiling Invariant):
    When swarm defense is enabled, admission succeeds ONLY if BOTH route-level and
    principal-level in-flight counts are strictly below their configured caps. -/
theorem concurrency_ceiling_enforced
    (policy : SwarmPolicy) (st : SwarmState) (path : String)
    (hEn : policy.enabled = true)
    (hAllow : evalSwarmAdmission policy st path = .allow) :
    st.routeInFlight < policy.maxInFlight ∧ st.principalInFlight < policy.maxPrincipalInFlight := by
  unfold evalSwarmAdmission at hAllow
  simp [hEn] at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · cases hAllow
    · split at hAllow
      · cases hAllow
      · split at hAllow
        · cases hAllow
        · rename_i _ _ hRoute hPrinc
          constructor <;> omega

/-- Theorem 4 (Cost-Weighted Budget Invariant):
    When swarm defense is enabled, admission succeeds ONLY if `principalSpent + requestCost ≤ principalBudget`. -/
theorem cost_budget_enforced
    (policy : SwarmPolicy) (st : SwarmState) (path : String)
    (hEn : policy.enabled = true)
    (hAllow : evalSwarmAdmission policy st path = .allow) :
    st.principalSpent + policy.requestCost ≤ policy.principalBudget := by
  unfold evalSwarmAdmission at hAllow
  simp [hEn] at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · cases hAllow
    · split at hAllow
      · cases hAllow
      · split at hAllow
        · cases hAllow
        · split at hAllow
          · cases hAllow
          · rename_i _ _ _ _ hBud
            omega

/-- MCP / JSON-RPC Tool Policy matching `evaluate_mcp_policy`. -/
structure McpPolicy where
  enabled      : Bool
  allowedTools : List String
  deniedTools  : List String
deriving Repr, DecidableEq

def evalMcpPolicy (policy : McpPolicy) (toolName : Option String) : Bool :=
  if !policy.enabled then
    true
  else
    match toolName with
    | none => true
    | some tool =>
        if policy.deniedTools.contains tool then
          false
        else if policy.allowedTools.isEmpty then
          true
        else
          policy.allowedTools.contains tool

/-- Theorem 5 (MCP Tool Denylist Precedence & Allowlist Non-Bypassability):
    When MCP policy is enabled:
    - Any tool in `deniedTools` is ALWAYS rejected (even if also present in `allowedTools`).
    - When `allowedTools` is non-empty, only tools in `allowedTools` are accepted. -/
theorem mcp_denied_tool_always_rejected
    (policy : McpPolicy) (tool : String)
    (hEn : policy.enabled = true)
    (hDenied : policy.deniedTools.contains tool = true) :
    evalMcpPolicy policy (some tool) = false := by
  unfold evalMcpPolicy
  rw [hEn]
  dsimp
  rw [hDenied]
  rfl

theorem mcp_allowlist_enforced
    (policy : McpPolicy) (tool : String)
    (hEn : policy.enabled = true)
    (hNonEmpty : policy.allowedTools.isEmpty = false)
    (hOk : evalMcpPolicy policy (some tool) = true) :
    policy.allowedTools.contains tool = true ∧ policy.deniedTools.contains tool = false := by
  unfold evalMcpPolicy at hOk
  rw [hEn] at hOk
  dsimp at hOk
  cases hDen : policy.deniedTools.contains tool with
  | true => rw [hDen] at hOk; cases hOk
  | false =>
    rw [hDen, hNonEmpty] at hOk
    dsimp at hOk
    exact ⟨hOk, rfl⟩

/-- OODA-loop starvation: uniform error masking under Swarm Defense Mode. -/
def maskResponseBody (swarmDefenseOn maskEnabled : Bool) (status : Nat) (upstreamBody : String) :
    String :=
  if swarmDefenseOn && maskEnabled && status ≥ 400 then
    "{\"error\":\"denied\"}"
  else
    upstreamBody

/-- Theorem 6 (Zero Oracle Leakage Under Swarm Pressure):
    When Swarm Defense Mode and error masking are active, any `status ≥ 400` response
    produces the constant uniform body `"{\"error\":\"denied\"}"`, independent of `upstreamBody`. -/
theorem error_masking_hides_upstream_details
    (status : Nat) (body1 body2 : String) (hErr : status ≥ 400) :
    maskResponseBody true true status body1 = maskResponseBody true true status body2 := by
  unfold maskResponseBody
  simp [hErr]

end Veriprox
