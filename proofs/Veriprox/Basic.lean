/-
  Veriprox.Basic
  1:1 formal model of core types in `crates/veriprox-core/src/{config,http1,security,state_machine}.rs`.
-/

namespace Veriprox

structure Header where
  lowerName : String
  value     : String
deriving Repr, DecidableEq

structure ResourceLimits where
  maxHeaderBytes      : Nat
  maxHeaderCount      : Nat
  maxRequestLineBytes : Nat
  maxBodyBytes        : Nat
  maxKeepAliveReqs    : Nat
deriving Repr, DecidableEq

inductive Framing where
  | noBody
  | contentLength (len : Nat)
  | chunked
deriving Repr, DecidableEq

inductive FramingError where
  | smugglingConflictClTe
  | duplicateContentLength
  | bodyTooLarge
  | unsupportedTransferEncoding
  | missingHostHeader
  | duplicateHostHeader
  | tooManyHeaders
deriving Repr, DecidableEq

structure VerifiedAccessIdentity where
  teamName : String
  audience : List String
deriving Repr, DecidableEq

/-- Transport metadata derived exclusively from the OS socket / TLS handshake / native tunnel.
    Explicitly excludes caller-controlled HTTP headers (`X-Forwarded-For`, `PROXY`, etc.). -/
structure TransportMeta where
  peerIp         : String
  tlsSni         : Option String
  viaTunnel      : Bool
  verifiedAccess : Option VerifiedAccessIdentity
deriving Repr, DecidableEq

structure TrustConfig where
  ownerIps    : List String
  internalIps : List String
  tunnelIps   : List String
deriving Repr, DecidableEq

inductive SecurityGate where
  | publicGate
  | ownerOnly
  | internalOnly
  | tunnelOnly
  | accessGated (teamName : String) (audTags : List String) (requireTunnel : Bool)
deriving Repr, DecidableEq

inductive WafAction where
  | allow
  | shadowLog
  | throttle
  | block
  | abort
deriving Repr, DecidableEq

structure RouteConfig where
  id               : String
  hosts            : List String
  allowedPrefixes  : List String
  denyPrefixes     : List String
  allowedMethods   : List String
  gate             : SecurityGate
  requireHostEqSni : Bool
  wafEnabled       : Bool
deriving Repr, DecidableEq

structure UpstreamBinding where
  routeId    : String
  poolKey    : String
  requestSeq : Nat
deriving Repr, DecidableEq

structure RedactedLogRecord where
  routeId       : Option String
  method        : String
  host          : String
  canonicalPath : String
  safeHeaders   : List Header
  redactedQuery : List (String × String)
  status        : Nat
deriving Repr, DecidableEq

structure ForwardPayload where
  binding       : UpstreamBinding
  routeId       : String
  canonicalPath : String
  headers       : List Header
  wafEvaluated  : Bool
  wafAction     : WafAction
deriving Repr, DecidableEq

inductive Action where
  | forwardUpstream (req : ForwardPayload)
  | sendResponse (status : Nat) (closeAfter : Bool)
  | abortConnection (reason : String)
  | emitLog (record : RedactedLogRecord)
deriving Repr, DecidableEq

inductive ConnPhase where
  | readingHead
  | awaitingUpstream (binding : UpstreamBinding) (keepAlive : Bool)
  | closed
deriving Repr, DecidableEq

structure ConnState where
  phase           : ConnPhase
  recvBufLen      : Nat
  requestsHandled : Nat
deriving Repr, DecidableEq

end Veriprox
