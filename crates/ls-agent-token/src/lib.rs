//! Agent tokens (S4 design decision 1): short-lived JWTs (RFC 7519) that the control plane mints
//! for a registered agent and the gateway verifies through the published JWKS.
//!
//! Post-quantum (owner decision 2026-12-06): tokens are signed with the composite
//! `ML-DSA-44-Ed25519` of the IETF JOSE draft draft-ietf-jose-pq-composite-sigs ([`composite`]):
//! ML-DSA-44 and Ed25519 over the same message, both required. The JWS is compact
//! (`header.payload.signature`, base64url without padding) with header
//! `{"alg":"ML-DSA-44-Ed25519","typ":"JWT","kid":...}`; a token is about 3.7 KB. Tokens signed
//! with EdDSA alone are no longer accepted: they lived 15 minutes, so a deploy only makes agents
//! get a new one.
//!
//! A token carries only the agent id (`sub`), the org id (`org`), the audience (`aud`, always
//! [`AUDIENCE`]), its issue and expiry times, a random token id (`jti`) and, when its agent asked for one MCP server,
//! that server's path (`resource`). It never carries a secret, a grant or a name.
//! Honest label: containment, not prevention. A stolen token works until it expires
//! ([`DEFAULT_TTL`]); grants are checked on every relay call, so revoking a grant stops it
//! sooner.
//!
//! The signing key comes from one 32-byte seed held only by the control plane (and the core): the
//! Ed25519 key is the seed itself and the ML-DSA-44 seed is HKDF-SHA256 of it with info
//! [`ML_DSA_SEED_INFO`], so the existing `LOCKSMITH_AGENT_SIGNING_KEY` keeps working.
//! [`AgentTokenSigner`] has no `Debug`, `Display` or `Clone`; the keys zeroize on drop. The key id
//! is the RFC 7638 JWK thumbprint of the public key (`alg`, `kty`, `pub`), so rotating the key
//! changes the `kid` without any configuration.

pub mod composite;
pub mod limits;

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

pub use composite::ALG;

/// The only audience agent tokens are minted for.
pub const AUDIENCE: &str = "gateway";
/// The only audience service account tokens are minted for. An agent token never has it, so neither passes as the other.
pub const SERVICE_AUDIENCE: &str = "service-account";
/// Lifetime of a minted token (S4 design decision 1).
pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
/// Clock skew a verifier tolerates on `exp`.
pub const LEEWAY_SECS: u64 = 30;
/// HKDF info that derives the ML-DSA-44 seed from the agent signing seed.
pub const ML_DSA_SEED_INFO: &str = "locksmith.agent-token.ml-dsa-44.v1";
/// HKDF label of [`AgentTokenSigner::account_key`].
pub const ACCOUNT_KEY_INFO: &str = "locksmith.account-key.v1";
/// The largest token a verifier reads.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// The JWK key type of a composite key (draft-ietf-jose-pq-composite-sigs).
pub const KTY: &str = "AKP";

/// The claims of an agent token. Ids and times only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentClaims {
    /// The agent id.
    pub sub: Uuid,
    /// The agent's org id.
    pub org: Uuid,
    /// Always [`AUDIENCE`].
    pub aud: String,
    /// Issued at (seconds since the Unix epoch).
    pub iat: i64,
    /// Expiry (seconds since the Unix epoch).
    pub exp: i64,
    /// The token's unique id (RFC 7519 section 4.1.7): the key of the session the gateway reports
    /// and of a revoke-one (T8 design decision 6). Every minted token has one; a token signed
    /// before T8 has none and can only be stopped by pausing agents or by its expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<Uuid>,
    /// The one MCP server of the gateway this token is for, as its path there (`/mcp`, `/mcp/upstream/tickets`): the
    /// `resource` its agent asked for (RFC 8707). Every other route refuses the token. `None`: the whole gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// The claims of a service account token: what a CI job or a server holds after it signed in. Ids, times and the
/// fingerprint of a public key, and which run it is; never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceClaims {
    /// The service account's id.
    pub sub: Uuid,
    pub org: Uuid,
    /// Always [`SERVICE_AUDIENCE`].
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: Uuid,
    /// What it signed in with: one of the account's trusts, or one of its API keys. No id is ever in both tables.
    pub trust: Uuid,
    /// Whether this was the first use of the platform's identity token; always so with an API key. A token given on a repeat never reads a value
    /// or sends one out, whatever the account may do.
    pub first: bool,
    /// The base64url SHA-256 of the public key values may be sealed to. Without one no value can be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Which run it is, as the audit log words it, from the verified identity token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

/// What [`ServiceClaims::key`] holds of a public key.
pub fn key_fingerprint(public_key: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(public_key))
}

/// The JWS header. Nothing else is accepted (no `crit`, `jku` or embedded key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub kid: String,
}

/// Why a token was refused. Carries no token text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    Expired,
    WrongAudience,
    BadSignature,
    Malformed,
}

/// The parts of a compact token: the header, the signing input and the signature.
fn split(token: &str) -> Result<(TokenHeader, &str, Vec<u8>), VerifyError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Malformed);
    };
    let header: TokenHeader = URL_SAFE_NO_PAD
        .decode(h)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(VerifyError::Malformed)?;
    let signature = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| VerifyError::Malformed)?;
    Ok((header, &token[..h.len() + 1 + p.len()], signature))
}

/// The header of `token` (to pick the key by `kid`), before any check of the signature.
pub fn header(token: &str) -> Result<TokenHeader, VerifyError> {
    split(token).map(|(h, _, _)| h)
}

/// Verify `token` against one public key: algorithm [`ALG`] only (no negotiation), both
/// signatures, audience [`AUDIENCE`], `exp` with [`LEEWAY_SECS`] of skew. The gateway picks the
/// key by the header `kid` from the JWKS.
pub fn verify(token: &str, key: &composite::VerifyingKey) -> Result<AgentClaims, VerifyError> {
    verify_at(token, key, OffsetDateTime::now_utc().unix_timestamp())
}

fn verify_at(
    token: &str,
    key: &composite::VerifyingKey,
    now: i64,
) -> Result<AgentClaims, VerifyError> {
    let claims: AgentClaims = signed(token, key)?;
    current(&claims.aud, AUDIENCE, claims.exp, now)?;
    Ok(claims)
}

/// Verify a service account token: as [`verify`], for [`SERVICE_AUDIENCE`]. An agent token is refused.
pub fn verify_service(
    token: &str,
    key: &composite::VerifyingKey,
) -> Result<ServiceClaims, VerifyError> {
    let claims: ServiceClaims = signed(token, key)?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    current(&claims.aud, SERVICE_AUDIENCE, claims.exp, now)?;
    Ok(claims)
}

/// The payload of `token`, once both signatures hold.
fn signed<T: serde::de::DeserializeOwned>(
    token: &str,
    key: &composite::VerifyingKey,
) -> Result<T, VerifyError> {
    let (header, input, signature) = split(token)?;
    if header.alg != ALG || !key.verify(input.as_bytes(), &signature) {
        return Err(VerifyError::BadSignature);
    }
    let payload = &input[input.find('.').ok_or(VerifyError::Malformed)? + 1..];
    URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(VerifyError::Malformed)
}

fn current(aud: &str, expected: &str, exp: i64, now: i64) -> Result<(), VerifyError> {
    if aud != expected {
        return Err(VerifyError::WrongAudience);
    }
    let leeway = i64::try_from(LEEWAY_SECS).unwrap_or(0);
    if exp.saturating_add(leeway) <= now {
        return Err(VerifyError::Expired);
    }
    Ok(())
}

/// One public key in the JWKS: a composite `AKP` key (draft-ietf-jose-pq-composite-sigs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Jwk {
    /// Always `AKP`.
    pub kty: String,
    /// Always `ML-DSA-44-Ed25519`.
    pub alg: String,
    /// The composite public key (ML-DSA-44 then Ed25519, 1344 bytes), base64url without
    /// padding.
    #[serde(rename = "pub")]
    pub pub_: String,
    /// Key id: the RFC 7638 SHA-256 thumbprint of this key (`alg`, `kty`, `pub`).
    pub kid: String,
    /// Always `sig`.
    #[serde(rename = "use")]
    pub use_: String,
}

impl Jwk {
    /// A verifying key for [`verify`]; `None` for any other key type, algorithm or size.
    pub fn verifying_key(&self) -> Option<composite::VerifyingKey> {
        if self.kty != KTY || self.alg != ALG {
            return None;
        }
        composite::VerifyingKey::from_bytes(&URL_SAFE_NO_PAD.decode(&self.pub_).ok()?)
    }
}

/// The JWK set published at `/.well-known/jwks.json`. Public keys only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

/// Why a signing key could not be built. Never carries key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerError {
    /// The seed is not 32 bytes of standard or URL-safe base64.
    InvalidSeed,
    /// The OS random source failed.
    Rng,
    /// The key could not be encoded or used.
    Key,
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidSeed => "agent signing key must be 32 bytes, base64-encoded",
            Self::Rng => "system random number generator failed",
            Self::Key => "agent signing key could not be used",
        })
    }
}

impl std::error::Error for SignerError {}

/// A token minted for an agent. No `Debug` or `Clone`: the token is a bearer credential.
pub struct MintedToken {
    pub token: String,
    /// The token's `jti`, so the issuer can name the session the token belongs to. Not a secret.
    pub jti: Uuid,
    pub expires_at: OffsetDateTime,
    pub ttl: Duration,
}

/// The control plane's agent-token signing key. No `Debug`, `Display` or `Clone`.
pub struct AgentTokenSigner {
    key: composite::SigningKey,
    jwk: Jwk,
    ttl: Duration,
    account_key: ls_crypto::SecretKey32,
    /// Keys that never sign here, while the signing key is being replaced.
    also_trusted: Vec<AgentTokenSigner>,
}

impl AgentTokenSigner {
    /// Build from the 32-byte seed. The seed is wiped when this returns.
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Result<Self, SignerError> {
        let ml_seed = Zeroizing::new(*ls_crypto::kdf::hkdf(&seed[..], ML_DSA_SEED_INFO).expose());
        let account_key = ls_crypto::kdf::hkdf(&seed[..], ACCOUNT_KEY_INFO);
        let key = composite::SigningKey::from_seeds(ml_seed, seed);
        let pub_ = URL_SAFE_NO_PAD.encode(key.public_key());
        Ok(Self {
            jwk: Jwk {
                kty: KTY.to_owned(),
                alg: ALG.to_owned(),
                kid: thumbprint(&pub_),
                pub_,
                use_: "sig".to_owned(),
            },
            key,
            ttl: DEFAULT_TTL,
            account_key,
            also_trusted: Vec::new(),
        })
    }

    /// Build from `LOCKSMITH_AGENT_SIGNING_KEY`: a base64 (standard or URL-safe, padding optional) 32-byte seed, or
    /// several separated by commas while the key is being replaced. The first signs. The others are only trusted:
    /// their public halves are published too ([`Self::jwks`]) and what was sealed under them still opens
    /// ([`Self::account_keys`]).
    pub fn from_base64_seed(encoded: &str) -> Result<Self, SignerError> {
        let mut seeds = encoded.split(',');
        let mut signer = Self::from_one_seed(seeds.next().unwrap_or_default())?;
        signer.also_trusted = seeds.map(Self::from_one_seed).collect::<Result<_, _>>()?;
        Ok(signer)
    }

    fn from_one_seed(encoded: &str) -> Result<Self, SignerError> {
        let trimmed = encoded.trim().trim_end_matches('=');
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(trimmed)
                .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
                .map_err(|_| SignerError::InvalidSeed)?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        if decoded.len() != seed.len() {
            return Err(SignerError::InvalidSeed);
        }
        seed.copy_from_slice(&decoded);
        Self::from_seed(seed)
    }

    /// A fresh random key (dev only: tokens stop verifying when the process restarts).
    pub fn generate() -> Result<Self, SignerError> {
        let key = ls_crypto::SecretKey32::random().map_err(|_| SignerError::Rng)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(key.expose());
        Self::from_seed(seed)
    }

    /// The key the API encrypts users' authenticator secrets under: derived from the same seed under a label of its
    /// own, so every install has one without another setting. It signs nothing.
    pub fn account_key(&self) -> &ls_crypto::SecretKey32 {
        &self.account_key
    }

    /// [`Self::account_key`], then that of every other trusted key: a secret sealed under any of them opens.
    pub fn account_keys(&self) -> impl Iterator<Item = &ls_crypto::SecretKey32> {
        std::iter::once(&self.account_key).chain(self.also_trusted.iter().map(|s| &s.account_key))
    }

    /// The public key this signer signs with.
    pub fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    /// Every trusted public key, the signing one first: what the JWKS publishes.
    pub fn jwks(&self) -> Vec<Jwk> {
        std::iter::once(&self.jwk)
            .chain(self.also_trusted.iter().map(|s| &s.jwk))
            .cloned()
            .collect()
    }

    /// Sign `claims` as-is (tests use this to build expired or wrong-audience tokens).
    pub fn sign(&self, claims: &AgentClaims) -> Result<String, SignerError> {
        self.sign_claims(claims)
    }

    fn sign_claims<T: Serialize>(&self, claims: &T) -> Result<String, SignerError> {
        let header = TokenHeader {
            alg: ALG.to_owned(),
            typ: Some("JWT".to_owned()),
            kid: self.jwk.kid.clone(),
        };
        let header = serde_json::to_vec(&header).map_err(|_| SignerError::Key)?;
        let claims = serde_json::to_vec(claims).map_err(|_| SignerError::Key)?;
        let mut token = URL_SAFE_NO_PAD.encode(header);
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(claims));
        let signature = self.key.sign(token.as_bytes());
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(signature));
        Ok(token)
    }

    /// Mint a token for `agent_id` in `org_id`, valid from `now` for the configured TTL.
    pub fn mint(
        &self,
        agent_id: Uuid,
        org_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<MintedToken, SignerError> {
        self.mint_for(agent_id, org_id, None, now)
    }

    /// As [`Self::mint`], for one MCP server of the gateway when `resource` names it ([`AgentClaims::resource`]).
    pub fn mint_for(
        &self,
        agent_id: Uuid,
        org_id: Uuid,
        resource: Option<String>,
        now: OffsetDateTime,
    ) -> Result<MintedToken, SignerError> {
        self.minted(now, |iat, exp, jti| {
            self.sign(&AgentClaims {
                sub: agent_id,
                org: org_id,
                aud: AUDIENCE.to_owned(),
                iat,
                exp,
                jti: Some(jti),
                resource,
            })
        })
    }

    /// Mint a token for a service account that signed in with `grant.trust`, with the same lifetime.
    pub fn mint_service(
        &self,
        grant: ServiceGrant,
        now: OffsetDateTime,
    ) -> Result<MintedToken, SignerError> {
        self.minted(now, |iat, exp, jti| {
            self.sign_claims(&ServiceClaims {
                sub: grant.service_account,
                org: grant.org,
                aud: SERVICE_AUDIENCE.to_owned(),
                iat,
                exp,
                jti,
                trust: grant.trust,
                first: grant.first,
                key: grant.key,
                run: grant.run,
            })
        })
    }

    fn minted(
        &self,
        now: OffsetDateTime,
        sign: impl FnOnce(i64, i64, Uuid) -> Result<String, SignerError>,
    ) -> Result<MintedToken, SignerError> {
        let iat = now.unix_timestamp();
        let ttl_secs = i64::try_from(self.ttl.as_secs()).map_err(|_| SignerError::Key)?;
        let exp = iat + ttl_secs;
        let jti = Uuid::now_v7();
        let token = sign(iat, exp, jti)?;
        let expires_at = OffsetDateTime::from_unix_timestamp(exp).map_err(|_| SignerError::Key)?;
        Ok(MintedToken {
            token,
            jti,
            expires_at,
            ttl: self.ttl,
        })
    }
}

/// Who a service account token is for ([`AgentTokenSigner::mint_service`]); the fields are those of [`ServiceClaims`].
pub struct ServiceGrant {
    pub service_account: Uuid,
    pub org: Uuid,
    pub trust: Uuid,
    pub first: bool,
    pub key: Option<String>,
    pub run: Option<String>,
}

/// RFC 7638 thumbprint of an `AKP` JWK: SHA-256 over the required members (`alg`, `kty`, `pub`)
/// in lexicographic order, base64url without padding.
fn thumbprint(pub_: &str) -> String {
    let canonical = format!(r#"{{"alg":"{ALG}","kty":"{KTY}","pub":"{pub_}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> AgentTokenSigner {
        AgentTokenSigner::from_seed(Zeroizing::new([9u8; 32])).unwrap()
    }

    fn key(s: &AgentTokenSigner) -> composite::VerifyingKey {
        s.jwk().verifying_key().unwrap()
    }

    #[test]
    fn the_key_is_a_composite_akp_jwk_named_by_its_thumbprint() {
        let s = signer();
        let jwk = s.jwk();
        assert_eq!(
            (jwk.kty.as_str(), jwk.alg.as_str(), jwk.use_.as_str()),
            ("AKP", ALG, "sig")
        );
        let public = URL_SAFE_NO_PAD.decode(&jwk.pub_).unwrap();
        assert_eq!(public.len(), composite::PUBLIC_KEY_LEN);
        // The Ed25519 half is the seed's key, as before the switch (RFC 8037 A.1-A.2).
        let rfc = AgentTokenSigner::from_base64_seed("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
            .unwrap();
        let rfc_pub = URL_SAFE_NO_PAD.decode(&rfc.jwk().pub_).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(&rfc_pub[composite::ML_DSA_PUBLIC_KEY_LEN..]),
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        let canonical = format!(
            r#"{{"alg":"ML-DSA-44-Ed25519","kty":"AKP","pub":"{}"}}"#,
            jwk.pub_
        );
        assert_eq!(
            jwk.kid,
            URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
        );
        // The JWK serializes with the draft's member names.
        let v = serde_json::to_value(jwk).unwrap();
        let mut names: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(names, ["alg", "kid", "kty", "pub", "use"]);
    }

    #[test]
    fn an_agent_token_and_a_service_account_token_never_pass_as_each_other() {
        let s = signer();
        let (id, org, trust) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let grant = |key: Option<&str>| ServiceGrant {
            service_account: id,
            org,
            trust,
            first: true,
            key: key.map(str::to_owned),
            run: Some("run_id=777".to_owned()),
        };
        let now = OffsetDateTime::now_utc();
        let minted = s.mint_service(grant(Some("abc")), now).unwrap();
        let claims = verify_service(&minted.token, &key(&s)).unwrap();
        assert_eq!((claims.sub, claims.org, claims.trust), (id, org, trust));
        assert_eq!(
            (claims.jti, claims.key.as_deref()),
            (minted.jti, Some("abc"))
        );
        assert!(claims.first);
        assert_eq!(claims.exp - claims.iat, 900);
        assert_eq!(verify(&minted.token, &key(&s)), Err(VerifyError::Malformed));

        let agent = s.mint(id, org, now).unwrap();
        assert_eq!(
            verify_service(&agent.token, &key(&s)),
            Err(VerifyError::Malformed)
        );
        // The same claims under the agents' audience are refused too.
        let mut other = claims.clone();
        other.aud = AUDIENCE.to_owned();
        let token = s.sign_claims(&other).unwrap();
        assert_eq!(
            verify_service(&token, &key(&s)),
            Err(VerifyError::WrongAudience)
        );
        let old = s
            .mint_service(grant(None), now - time::Duration::hours(1))
            .unwrap();
        assert_eq!(
            verify_service(&old.token, &key(&s)),
            Err(VerifyError::Expired)
        );
        let stranger = AgentTokenSigner::from_seed(Zeroizing::new([8u8; 32])).unwrap();
        assert_eq!(
            verify_service(&minted.token, &key(&stranger)),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn seed_must_be_32_bytes_of_base64() {
        for bad in ["", "not base64!", "AAAA", &"A".repeat(60)] {
            assert_eq!(
                AgentTokenSigner::from_base64_seed(bad).err(),
                Some(SignerError::InvalidSeed)
            );
        }
        // Standard alphabet with padding works too.
        let std = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
        assert!(AgentTokenSigner::from_base64_seed(&std).is_ok());
    }

    #[test]
    fn a_key_being_replaced_is_trusted_and_only_the_first_signs() {
        let b64 = |b: u8| base64::engine::general_purpose::STANDARD.encode([b; 32]);
        let one = |b: u8| AgentTokenSigner::from_base64_seed(&b64(b)).unwrap();
        let both = AgentTokenSigner::from_base64_seed(&format!("{},{}", b64(2), b64(1))).unwrap();
        let (old, new) = (one(1), one(2));
        assert_eq!(both.jwk(), new.jwk());
        assert_eq!(both.jwks(), [new.jwk().clone(), old.jwk().clone()]);
        let keys: Vec<_> = both.account_keys().map(|k| *k.expose()).collect();
        assert_eq!(
            keys,
            [*new.account_key().expose(), *old.account_key().expose()]
        );
        assert_eq!(one(1).jwks(), [old.jwk().clone()]);
        for bad in [format!("{},", b64(1)), format!("{},AAAA", b64(1))] {
            assert_eq!(
                AgentTokenSigner::from_base64_seed(&bad).err(),
                Some(SignerError::InvalidSeed)
            );
        }
    }

    #[test]
    fn minted_token_verifies_with_the_published_key_and_carries_only_ids() {
        let s = signer();
        let (agent, org) = (Uuid::now_v7(), Uuid::now_v7());
        let now = OffsetDateTime::now_utc();
        let minted = s.mint(agent, org, now).unwrap();
        assert_eq!(minted.ttl, DEFAULT_TTL);
        assert!(minted.token.len() < 4000, "{}", minted.token.len());
        let h = header(&minted.token).unwrap();
        assert_eq!(h.alg, ALG);
        assert_eq!(h.typ.as_deref(), Some("JWT"));
        assert_eq!(h.kid, s.jwk().kid);
        let claims = verify(&minted.token, &key(&s)).unwrap();
        assert_eq!(claims.sub, agent);
        assert_eq!(claims.org, org);
        assert_eq!(claims.aud, AUDIENCE);
        assert_eq!(claims.exp - claims.iat, 900);
        assert_eq!(claims.exp, minted.expires_at.unix_timestamp());
        let other = s.mint(agent, org, now).unwrap();
        let other = verify(&other.token, &key(&s)).unwrap();
        assert!(claims.jti.is_some(), "every minted token has a jti");
        assert_ne!(claims.jti, other.jti, "one jti per token");
    }

    #[test]
    fn expired_wrong_audience_and_foreign_key_are_refused() {
        let s = signer();
        let key = key(&s);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = |aud: &str, exp: i64| AgentClaims {
            sub: Uuid::now_v7(),
            org: Uuid::now_v7(),
            aud: aud.to_owned(),
            iat: exp - 900,
            exp,
            jti: None,
            resource: None,
        };
        let expired = s.sign(&claims(AUDIENCE, now - 120)).unwrap();
        assert_eq!(verify(&expired, &key), Err(VerifyError::Expired));
        // Within the leeway it still verifies.
        let just = s.sign(&claims(AUDIENCE, now - 10)).unwrap();
        assert!(verify(&just, &key).is_ok());
        let wrong_aud = s.sign(&claims("control-plane", now + 600)).unwrap();
        assert_eq!(verify(&wrong_aud, &key), Err(VerifyError::WrongAudience));
        let other = AgentTokenSigner::from_seed(Zeroizing::new([8u8; 32])).unwrap();
        let forged = other.sign(&claims(AUDIENCE, now + 600)).unwrap();
        assert_eq!(verify(&forged, &key), Err(VerifyError::BadSignature));
        assert_eq!(verify("a.b.c", &key), Err(VerifyError::Malformed));
        assert_eq!(verify("a.b", &key), Err(VerifyError::Malformed));
    }

    /// Edits to any part, another `alg` (EdDSA, `none`) and extra header members are refused.
    #[test]
    fn tampered_and_downgraded_tokens_are_refused() {
        let s = signer();
        let key = key(&s);
        let now = OffsetDateTime::now_utc();
        let token = s.mint(Uuid::now_v7(), Uuid::now_v7(), now).unwrap().token;
        let parts: Vec<&str> = token.split('.').collect();
        let with = |h: &str, p: &str, sig: &str| format!("{h}.{p}.{sig}");
        let enc = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());

        // Another payload under the original signature.
        let mut claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        claims["org"] = serde_json::json!(Uuid::now_v7());
        let edited = with(parts[0], &enc(claims), parts[2]);
        assert_eq!(verify(&edited, &key), Err(VerifyError::BadSignature));
        // A downgrade to EdDSA or `none` with the same key id.
        for alg in ["EdDSA", "none", "ML-DSA-44"] {
            let h = enc(serde_json::json!({"alg": alg, "typ": "JWT", "kid": s.jwk().kid}));
            let t = with(&h, parts[1], parts[2]);
            assert_eq!(verify(&t, &key), Err(VerifyError::BadSignature), "{alg}");
        }
        // Unknown header members (`crit`, an embedded key) make the token malformed.
        let h = enc(serde_json::json!({"alg": ALG, "kid": s.jwk().kid, "crit": ["x"]}));
        assert_eq!(
            verify(&with(&h, parts[1], parts[2]), &key),
            Err(VerifyError::Malformed)
        );
        // A truncated signature, and a token over the size limit.
        let short = with(parts[0], parts[1], &parts[2][..parts[2].len() - 4]);
        assert_eq!(verify(&short, &key), Err(VerifyError::BadSignature));
        let long = format!("{token}{}", "A".repeat(MAX_TOKEN_BYTES));
        assert_eq!(verify(&long, &key), Err(VerifyError::Malformed));
    }

    #[test]
    fn verifying_key_rejects_wrong_shapes() {
        let mut jwk = signer().jwk().clone();
        jwk.pub_ = URL_SAFE_NO_PAD.encode([1u8; 16]);
        assert!(jwk.verifying_key().is_none());
        let mut jwk = signer().jwk().clone();
        jwk.kty = "OKP".to_owned();
        assert!(jwk.verifying_key().is_none());
        let mut jwk = signer().jwk().clone();
        jwk.alg = "EdDSA".to_owned();
        assert!(jwk.verifying_key().is_none());
        // An old Ed25519 JWK does not even parse as one.
        let old = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "k", "alg": "EdDSA", "use": "sig"});
        assert!(serde_json::from_value::<Jwk>(old).is_err());
    }
}
