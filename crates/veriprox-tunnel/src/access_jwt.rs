#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;
use veriprox_core::VerifiedAccessIdentity;

#[derive(Debug, Clone, Error)]
pub enum AccessJwtError {
    #[error("missing Cf-Access-Jwt-Assertion header")]
    MissingToken,
    #[error("malformed JWT header: {0}")]
    MalformedHeader(String),
    #[error("disallowed JWT algorithm {0:?} (only RS256/ES256 accepted)")]
    DisallowedAlgorithm(Algorithm),
    #[error("missing key id (kid) in JWT header")]
    MissingKid,
    #[error("unknown signing key '{0}' after JWKS refresh")]
    UnknownKid(String),
    #[error("JWKS fetch failed (fail-closed): {0}")]
    JwksFetchFailed(String),
    #[error("JWT signature or claims validation failed: {0}")]
    ValidationFailed(String),
    #[error("JWT audience mismatch for route")]
    AudienceMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkEntry {
    pub kid: String,
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<JwkEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct AccessClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    aud: AudClaim,
    iss: String,
    #[allow(dead_code)]
    exp: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    One(String),
    Many(Vec<String>),
}

impl AudClaim {
    fn into_vec(self) -> Vec<String> {
        match self {
            AudClaim::One(s) => vec![s],
            AudClaim::Many(v) => v,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedTeamJwks {
    keys: BTreeMap<String, JwkEntry>,
    fetched_at: Instant,
}

/// Fail-closed Cloudflare Access JWT verifier with JWKS caching and rotation support.
///
/// Enforces:
/// - Asymmetric algorithms only (`RS256`, `ES256`); rejects `none` and symmetric `HS*` confusion.
/// - Exact issuer match: `https://<team_name>.cloudflareaccess.com`.
/// - Exact `aud` membership against route-configured `aud_tags`.
/// - Automatic JWKS refresh on key rotation (`kid` miss) with rate limiting.
/// - Fail-closed behavior on any network/parse/crypto error.
#[derive(Clone)]
pub struct AccessJwtVerifier {
    cache: Arc<RwLock<BTreeMap<String, CachedTeamJwks>>>,
    http_client: reqwest::Client,
    cache_ttl: Duration,
    min_refresh_interval: Duration,
    offline_only: bool,
}

impl AccessJwtVerifier {
    pub fn new() -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest client builds");
        Self {
            cache: Arc::new(RwLock::new(BTreeMap::new())),
            http_client,
            cache_ttl: Duration::from_secs(3600),
            min_refresh_interval: Duration::from_secs(30),
            offline_only: false,
        }
    }

    /// Create an offline-only verifier preloaded with static JWKS (for hermetic replay tests).
    pub fn offline_with_jwks(team_name: &str, jwks: JwksDocument) -> Self {
        let mut keys = BTreeMap::new();
        for k in jwks.keys {
            keys.insert(k.kid.clone(), k);
        }
        let mut map = BTreeMap::new();
        map.insert(
            team_name.to_ascii_lowercase(),
            CachedTeamJwks {
                keys,
                fetched_at: Instant::now(),
            },
        );
        Self {
            cache: Arc::new(RwLock::new(map)),
            http_client: reqwest::Client::new(),
            cache_ttl: Duration::from_secs(86400),
            min_refresh_interval: Duration::from_secs(30),
            offline_only: true,
        }
    }

    /// Insert or rotate static JWKS keys for a team (useful for tests and local sandboxes).
    pub async fn upsert_team_jwks(&self, team_name: &str, jwks: JwksDocument) {
        let mut keys = BTreeMap::new();
        for k in jwks.keys {
            keys.insert(k.kid.clone(), k);
        }
        let mut guard = self.cache.write().await;
        guard.insert(
            team_name.to_ascii_lowercase(),
            CachedTeamJwks {
                keys,
                fetched_at: Instant::now(),
            },
        );
    }

    /// Verify a `Cf-Access-Jwt-Assertion` token fail-closed against `team_name` and `allowed_auds`.
    pub async fn verify(
        &self,
        token: &str,
        team_name: &str,
        allowed_auds: &[String],
    ) -> Result<VerifiedAccessIdentity, AccessJwtError> {
        if token.trim().is_empty() {
            return Err(AccessJwtError::MissingToken);
        }

        let header =
            decode_header(token).map_err(|e| AccessJwtError::MalformedHeader(e.to_string()))?;

        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(AccessJwtError::DisallowedAlgorithm(header.alg));
        }
        let kid = header.kid.ok_or(AccessJwtError::MissingKid)?;

        let jwk = self.resolve_jwk(team_name, &kid).await?;
        let decoding_key = jwk_to_decoding_key(&jwk)?;

        let expected_iss = format!("https://{}.cloudflareaccess.com", team_name.to_ascii_lowercase());
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[expected_iss.as_str()]);
        validation.validate_exp = true;
        validation.validate_aud = false; // Checked strictly below against `allowed_auds`.

        let token_data = decode::<AccessClaims>(token, &decoding_key, &validation)
            .map_err(|e| AccessJwtError::ValidationFailed(e.to_string()))?;

        let claims = token_data.claims;
        let aud_list = claims.aud.into_vec();
        let aud_ok = aud_list
            .iter()
            .any(|a| allowed_auds.iter().any(|allowed| allowed == a));
        if !aud_ok {
            return Err(AccessJwtError::AudienceMismatch);
        }

        Ok(VerifiedAccessIdentity {
            subject: claims.sub,
            email: claims.email,
            audience: aud_list,
            issuer: claims.iss,
            team_name: team_name.to_ascii_lowercase(),
        })
    }

    async fn resolve_jwk(&self, team_name: &str, kid: &str) -> Result<JwkEntry, AccessJwtError> {
        let team_key = team_name.to_ascii_lowercase();
        let need_refresh = {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(&team_key) {
                if entry.fetched_at.elapsed() < self.cache_ttl {
                    if let Some(jwk) = entry.keys.get(kid) {
                        return Ok(jwk.clone());
                    }
                    // Unknown kid: refresh only if min_refresh_interval elapsed.
                    entry.fetched_at.elapsed() >= self.min_refresh_interval
                } else {
                    true
                }
            } else {
                true
            }
        };

        if need_refresh && !self.offline_only {
            self.fetch_jwks(&team_key).await?;
        }

        let guard = self.cache.read().await;
        guard
            .get(&team_key)
            .and_then(|e| e.keys.get(kid))
            .cloned()
            .ok_or_else(|| AccessJwtError::UnknownKid(kid.to_string()))
    }

    async fn fetch_jwks(&self, team_key: &str) -> Result<(), AccessJwtError> {
        let url = format!("https://{}.cloudflareaccess.com/cdn-cgi/access/certs", team_key);
        let resp = self
            .http_client
            .get(&url)
            .send()
            .await
            .map_err(|e| AccessJwtError::JwksFetchFailed(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AccessJwtError::JwksFetchFailed(format!(
                "HTTP {}",
                resp.status()
            )));
        }
        let doc: JwksDocument = resp
            .json()
            .await
            .map_err(|e| AccessJwtError::JwksFetchFailed(e.to_string()))?;
        self.upsert_team_jwks(team_key, doc).await;
        Ok(())
    }
}

impl Default for AccessJwtVerifier {
    fn default() -> Self {
        Self::new()
    }
}

fn jwk_to_decoding_key(jwk: &JwkEntry) -> Result<DecodingKey, AccessJwtError> {
    match jwk.kty.as_str() {
        "RSA" => {
            let n = jwk
                .n
                .as_deref()
                .ok_or_else(|| AccessJwtError::ValidationFailed("RSA JWK missing n".into()))?;
            let e = jwk
                .e
                .as_deref()
                .ok_or_else(|| AccessJwtError::ValidationFailed("RSA JWK missing e".into()))?;
            DecodingKey::from_rsa_components(n, e)
                .map_err(|err| AccessJwtError::ValidationFailed(err.to_string()))
        }
        "EC" => {
            let x = jwk
                .x
                .as_deref()
                .ok_or_else(|| AccessJwtError::ValidationFailed("EC JWK missing x".into()))?;
            let y = jwk
                .y
                .as_deref()
                .ok_or_else(|| AccessJwtError::ValidationFailed("EC JWK missing y".into()))?;
            DecodingKey::from_ec_components(x, y)
                .map_err(|err| AccessJwtError::ValidationFailed(err.to_string()))
        }
        other => Err(AccessJwtError::ValidationFailed(format!(
            "unsupported JWK kty '{}'",
            other
        ))),
    }
}

/// Helper to generate an ephemeral ES256 (P-256) test keypair + JWK + signed JWT for offline tests.
pub mod test_support {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        email: String,
        aud: Vec<String>,
        iss: String,
        exp: usize,
        iat: usize,
    }

    /// Generate a deterministic ephemeral ES256 keypair (via `rcgen` P-256) and JWK for tests.
    pub fn generate_es256_test_signer(kid: &str) -> (EncodingKey, JwkEntry) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("P-256 keypair generates");
        let pkcs8_der = kp.serialize_der();
        let pub_raw = kp.public_key_raw(); // Uncompressed SEC1: 0x04 || X(32) || Y(32)
        assert_eq!(pub_raw.len(), 65);
        assert_eq!(pub_raw[0], 0x04);
        let x = URL_SAFE_NO_PAD.encode(&pub_raw[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_raw[33..65]);
        let jwk = JwkEntry {
            kid: kid.to_string(),
            kty: "EC".to_string(),
            alg: Some("ES256".to_string()),
            n: None,
            e: None,
            x: Some(x),
            y: Some(y),
            crv: Some("P-256".to_string()),
        };
        let enc = EncodingKey::from_ec_der(&pkcs8_der);
        (enc, jwk)
    }

    pub fn sign_test_access_jwt(
        enc: &EncodingKey,
        kid: &str,
        team_name: &str,
        aud_tag: &str,
        email: &str,
        exp_unix: usize,
    ) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.to_string());
        let claims = TestClaims {
            sub: "user-12345".to_string(),
            email: email.to_string(),
            aud: vec![aud_tag.to_string()],
            iss: format!("https://{}.cloudflareaccess.com", team_name),
            exp: exp_unix,
            iat: exp_unix.saturating_sub(3600),
        };
        encode(&header, &claims, enc).expect("JWT encodes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn verifies_valid_es256_access_jwt_and_rejects_wrong_aud() {
        let (enc, jwk) = test_support::generate_es256_test_signer("kid-1");
        let verifier = AccessJwtVerifier::offline_with_jwks("example-team", JwksDocument { keys: vec![jwk] });
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as usize;
        let token = test_support::sign_test_access_jwt(
            &enc,
            "kid-1",
            "example-team",
            "aud-app-alpha",
            "owner@example.com",
            now + 600,
        );

        let ok = verifier
            .verify(&token, "example-team", &["aud-app-alpha".to_string()])
            .await
            .unwrap();
        assert_eq!(ok.email.as_deref(), Some("owner@example.com"));

        let bad_aud = verifier
            .verify(&token, "example-team", &["aud-app-beta".to_string()])
            .await;
        assert!(matches!(bad_aud, Err(AccessJwtError::AudienceMismatch)));

        let expired = test_support::sign_test_access_jwt(
            &enc,
            "kid-1",
            "example-team",
            "aud-app-alpha",
            "owner@example.com",
            now.saturating_sub(3600),
        );
        assert!(verifier
            .verify(&expired, "example-team", &["aud-app-alpha".to_string()])
            .await
            .is_err());
    }
}
