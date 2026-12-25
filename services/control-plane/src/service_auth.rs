//! The caller of a route for service accounts: a CI job or a server, by the token it signed in for
//! (`POST /v1/service-account-tokens`).
//!
//! The token says who it is and what it can never do, not what the account may do: it lives 15 minutes, and in that
//! time the account may be paused, its trust removed or its grants taken away. So a handler asks the database with
//! [`standing`] in the transaction that answers. A user's token and an agent's are refused here, and this token is
//! refused everywhere else.

use axum::http::header;
use axum::http::request::Parts;
use secrecy::SecretString;
use uuid::Uuid;

use crate::agent_token::{ServiceClaims, verify_service};
use crate::app::AppState;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::ApiError;
use crate::service_trust::Trusted;

/// A verified service account token. No `Debug`: it holds the token, which the gateway checks again.
pub struct ServiceCaller {
    pub claims: ServiceClaims,
    pub token: SecretString,
}

impl axum::extract::FromRequestParts<AppState> for ServiceCaller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let read = || {
            let value = parts.headers.get(header::AUTHORIZATION)?;
            let token = std::str::from_utf8(ls_service::auth::bearer(value.as_bytes())?).ok()?;
            let key = state.agent_signer()?.jwk().verifying_key()?;
            let claims = verify_service(token, &key).ok()?;
            Some(Self {
                claims,
                token: SecretString::from(token),
            })
        };
        read().ok_or_else(ApiError::unauthenticated)
    }
}

/// `401` unless the account still exists and works, and the trust it signed in through is still there. Returns that
/// trust. The caller has bound the token's org.
pub async fn standing(
    c: &mut PgConnection,
    account: Uuid,
    trust: Uuid,
) -> Result<Trusted, ApiError> {
    let row = sql::query(
        "SELECT t.spec::text AS spec FROM service_account_trusts t \
         JOIN service_accounts a ON a.id = t.service_account_id \
         WHERE t.id = $1 AND a.id = $2 AND a.paused_at IS NULL",
    )
    .bind(trust)
    .bind(account)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::unauthenticated)?;
    let spec: &str = row.try_get("spec")?;
    serde_json::from_str(spec).map_err(|e| sql::Error::Decode(e.into()).into())
}
