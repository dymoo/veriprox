import Veriprox.Basic
import Veriprox.Framing

/-
  Veriprox.Security
  Formal proofs of:
  1. Non-bypassable Zero-Trust Peer & Cloudflare Access Gates (transport peer IP only).
  2. Mandatory Identity-Header Scrubbing prior to `ForwardUpstream`.
  3. Strict Log Redaction (sensitive headers and query params provably absent).
  Mirrors `crates/veriprox-core/src/security.rs`.
-/

namespace Veriprox

inductive GateDecision where
  | allow
  | denyForbidden
  | abortConnection
deriving Repr, DecidableEq

/-- Non-bypassable zero-trust security gate. Takes ONLY `TransportMeta` (never HTTP headers). -/
def evalGate (route : RouteConfig) (trust : TrustConfig) (meta : TransportMeta) (host : String) :
    GateDecision :=
  if !checkHostEqSni host meta.tlsSni route.requireHostEqSni then
    .abortConnection
  else
    match route.gate with
    | .publicGate => .allow
    | .ownerOnly =>
        if trust.ownerIps.contains meta.peerIp then .allow else .denyForbidden
    | .internalOnly =>
        if trust.internalIps.contains meta.peerIp then .allow else .denyForbidden
    | .tunnelOnly =>
        if meta.viaTunnel || trust.tunnelIps.contains meta.peerIp then .allow else .abortConnection
    | .accessGated team auds reqTunnel =>
        if reqTunnel && !(meta.viaTunnel || trust.tunnelIps.contains meta.peerIp) then
          .abortConnection
        else
          match meta.verifiedAccess with
          | some id =>
              if id.teamName == team && id.audience.any (fun a => auds.contains a) then
                .allow
              else
                .denyForbidden
          | none => .denyForbidden

/-- Theorem 1 (`OwnerOnly` Non-Bypassability):
    An `OwnerOnly` route can evaluate to `.allow` ONLY if the verified OS socket peer IP
    is in `trust.ownerIps`. -/
theorem owner_gate_non_bypassable
    (route : RouteConfig) (trust : TrustConfig) (meta : TransportMeta) (host : String)
    (hGate : route.gate = .ownerOnly)
    (hAllow : evalGate route trust meta host = .allow) :
    trust.ownerIps.contains meta.peerIp = true := by
  unfold evalGate at hAllow
  rw [hGate] at hAllow
  dsimp at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · assumption
    · cases hAllow

/-- Theorem 2 (`InternalOnly` Non-Bypassability):
    An `InternalOnly` route can evaluate to `.allow` ONLY if the verified OS socket peer IP
    is in `trust.internalIps`. -/
theorem internal_gate_non_bypassable
    (route : RouteConfig) (trust : TrustConfig) (meta : TransportMeta) (host : String)
    (hGate : route.gate = .internalOnly)
    (hAllow : evalGate route trust meta host = .allow) :
    trust.internalIps.contains meta.peerIp = true := by
  unfold evalGate at hAllow
  rw [hGate] at hAllow
  dsimp at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · assumption
    · cases hAllow

/-- Theorem 3 (`TunnelOnly` Non-Bypassability):
    A `TunnelOnly` route can evaluate to `.allow` ONLY if `viaTunnel = true` or
    `peerIp ∈ trust.tunnelIps`. -/
theorem tunnel_gate_non_bypassable
    (route : RouteConfig) (trust : TrustConfig) (meta : TransportMeta) (host : String)
    (hGate : route.gate = .tunnelOnly)
    (hAllow : evalGate route trust meta host = .allow) :
    meta.viaTunnel = true ∨ trust.tunnelIps.contains meta.peerIp = true := by
  unfold evalGate at hAllow
  rw [hGate] at hAllow
  dsimp at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · rename_i hCond
      exact Bool.or_eq_true _ _ |>.mp hCond
    · cases hAllow

/-- Theorem 4 (`AccessGated` Fail-Closed Non-Bypassability):
    An `AccessGated` route can evaluate to `.allow` ONLY if a cryptographically verified
    Cloudflare Access JWT exists with matching `teamName` and an allowed `aud` tag. -/
theorem access_gate_non_bypassable
    (route : RouteConfig) (trust : TrustConfig) (meta : TransportMeta) (host : String)
    (team : String) (auds : List String) (reqTunnel : Bool)
    (hGate : route.gate = .accessGated team auds reqTunnel)
    (hAllow : evalGate route trust meta host = .allow) :
    ∃ id, meta.verifiedAccess = some id ∧
      id.teamName = team ∧
      id.audience.any (fun a => auds.contains a) = true := by
  unfold evalGate at hAllow
  rw [hGate] at hAllow
  dsimp at hAllow
  split at hAllow
  · cases hAllow
  · split at hAllow
    · cases hAllow
    · cases hAcc : meta.verifiedAccess with
      | none => rw [hAcc] at hAllow; cases hAllow
      | some id =>
        rw [hAcc] at hAllow
        dsimp at hAllow
        split at hAllow
        · rename_i hCond
          have ⟨hTeam, hAud⟩ := Bool.and_eq_true _ _ |>.mp hCond
          exact ⟨id, rfl, beq_iff_eq.mp hTeam, hAud⟩
        · cases hAllow

/-- Forbidden caller-supplied identity/forwarding header predicate matching
    `is_identity_or_forwarding_header` in Rust. -/
def isIdentityHeader (lowerName : String) : Bool :=
  lowerName.startsWith "x-authentik-" ||
  lowerName.startsWith "remote-" ||
  lowerName.startsWith "x-remote-" ||
  lowerName.startsWith "x-webauth-" ||
  lowerName == "x-pgadmin-user" ||
  lowerName.startsWith "x-forwarded-" ||
  lowerName == "forwarded" ||
  lowerName == "x-real-ip"

/-- Mandatory identity-header scrubber. -/
def scrubIdentityHeaders (headers : List Header) : List Header :=
  headers.filter (fun h => !isIdentityHeader h.lowerName)

/-- Theorem 5 (Mandatory Identity-Header Scrubbing):
    No header remaining after `scrubIdentityHeaders` can ever be an identity or
    forwarding header (`X-Authentik-*`, `Remote-*`, `X-Remote-*`, `X-WEBAUTH-*`,
    `X-Pgadmin-User`, `X-Forwarded-*`, `Forwarded`, `X-Real-Ip`). -/
theorem scrub_removes_all_identity_headers (headers : List Header) :
    ∀ h ∈ scrubIdentityHeaders headers, isIdentityHeader h.lowerName = false := by
  intro h hMem
  unfold scrubIdentityHeaders at hMem
  have hFilt := List.mem_filter.mp hMem
  have hNot : (!isIdentityHeader h.lowerName) = true := hFilt.2
  cases hId : isIdentityHeader h.lowerName with
  | false => rfl
  | true => rw [hId] at hNot; cases hNot

/-- Sensitive log headers that must never appear in structured access/error/WAF logs. -/
def sensitiveLogHeaders : List String :=
  [ "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-management-key", "x-clickhouse-key", "x-api-key",
    "cf-access-jwt-assertion", "cf-access-token", "x-auth-token" ]

/-- Sensitive query parameters that must never appear in structured logs. -/
def sensitiveQueryParams : List String :=
  [ "code", "state", "password", "passwd", "token", "access_token",
    "refresh_token", "redirect_url", "secret", "api_key", "key", "query" ]

def isSensitiveLogHeader (lowerName : String) : Bool :=
  sensitiveLogHeaders.contains lowerName

def isSensitiveQueryParam (name : String) : Bool :=
  sensitiveQueryParams.contains name

def buildRedactedLog
    (routeId : Option String) (method host canonicalPath : String)
    (headers : List Header) (query : List (String × String)) (status : Nat) :
    RedactedLogRecord :=
  { routeId       := routeId
    method        := method
    host          := host
    canonicalPath := canonicalPath
    safeHeaders   := headers.filter (fun h => !isSensitiveLogHeader h.lowerName)
    redactedQuery := query.filter (fun kv => !isSensitiveQueryParam kv.1)
    status        := status }

/-- Theorem 6 (Log Redaction Invariant — Headers):
    Sensitive headers (`Authorization`, `Cookie`, `X-Management-Key`, `X-Clickhouse-Key`, etc.)
    are provably absent from emitted structured log records. -/
theorem log_redaction_headers_absent
    (routeId : Option String) (method host path : String)
    (headers : List Header) (query : List (String × String)) (status : Nat) :
    ∀ h ∈ (buildRedactedLog routeId method host path headers query status).safeHeaders,
      isSensitiveLogHeader h.lowerName = false := by
  intro h hMem
  unfold buildRedactedLog at hMem
  dsimp at hMem
  have hNot : (!isSensitiveLogHeader h.lowerName) = true := (List.mem_filter.mp hMem).2
  cases hS : isSensitiveLogHeader h.lowerName with
  | false => rfl
  | true => rw [hS] at hNot; cases hNot

/-- Theorem 7 (Log Redaction Invariant — Query Parameters):
    Sensitive query params (`code`, `state`, `password`, `token`, `redirect_url`, etc.)
    are provably absent from emitted structured log records. -/
theorem log_redaction_query_absent
    (routeId : Option String) (method host path : String)
    (headers : List Header) (query : List (String × String)) (status : Nat) :
    ∀ kv ∈ (buildRedactedLog routeId method host path headers query status).redactedQuery,
      isSensitiveQueryParam kv.1 = false := by
  intro kv hMem
  unfold buildRedactedLog at hMem
  dsimp at hMem
  have hNot : (!isSensitiveQueryParam kv.1) = true := (List.mem_filter.mp hMem).2
  cases hS : isSensitiveQueryParam kv.1 with
  | false => rfl
  | true => rw [hS] at hNot; cases hNot

end Veriprox
