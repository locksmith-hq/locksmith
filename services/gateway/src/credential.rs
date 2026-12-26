//! Where a bound credential comes from.
//!
//! This build has one source, the stored secret: the binding's version is decrypted for each session
//! ([`stored`]). A build that makes credentials when they are used adds its own through
//! [`crate::server::Extensions`]: it answers for the bindings it knows and leaves the rest to the
//! stored secret.
//!
//! The caller has already checked the agent's token, its grant and the upstream address, so a source
//! decides only whether and how the credential is made. The credential goes to the upstream leg and
//! nowhere else: never to the agent, a log or an error.

use std::net::SocketAddr;
use std::sync::Arc;

use ls_envelope::SecretBytes;

use crate::auth::AgentIdentity;
use crate::config::PgBinding;
use crate::decrypt::{BoxFuture, ControlPlane, DecryptError, Decryptor};
use crate::internal_hosts::InternalHosts;

/// One authorized session that needs a credential.
pub struct CredentialRequest<'a> {
    pub agent: AgentIdentity,
    pub binding: &'a PgBinding,
    /// The upstream addresses the address guard accepted. A source that connects to the upstream
    /// itself uses only these.
    pub addrs: &'a [SocketAddr],
}

/// What the upstream leg signs in with. No `Debug` or `Clone`: it holds the password.
pub struct Credential {
    pub user: String,
    /// Zeroized on drop.
    pub password: SecretBytes,
    /// When the credential stops working (Unix seconds): the session ends no later. `None`: it has
    /// no end of its own.
    pub expires_at: Option<i64>,
    /// Held until the session is over, however it ends, then dropped.
    pub hold: Option<CredentialHold>,
}

/// Runs once when the session that uses a credential is over: on a normal close, a revoke, a
/// refusal after the credential was made, or an aborted task. It runs in `Drop`, so it only notes
/// the end (an atomic, a channel); slow work belongs to the source.
pub struct CredentialHold(Option<Box<dyn FnOnce() + Send + Sync>>);

impl CredentialHold {
    pub fn new(on_end: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self(Some(Box::new(on_end)))
    }
}

impl Drop for CredentialHold {
    fn drop(&mut self) {
        if let Some(end) = self.0.take() {
            end();
        }
    }
}

/// Why there is no credential.
#[derive(Debug)]
pub enum CredentialError {
    /// The stored secret could not be read or opened.
    Stored(DecryptError),
    /// The source refuses this session (a limit, a pause). The agent is told only that access is
    /// not permitted.
    Refused,
    /// The source could not make one now.
    Unavailable,
}

/// Makes credentials for one org's sessions.
pub trait CredentialSource: Send + Sync {
    /// The credential for this session, or `Ok(None)` when the binding is not this source's: the
    /// stored secret is used then.
    ///
    /// The future is dropped when the handshake deadline passes, so a source that creates something
    /// upstream must record it first and must not rely on the future finishing.
    fn get<'a>(
        &'a self,
        request: CredentialRequest<'a>,
    ) -> BoxFuture<'a, Result<Option<Credential>, CredentialError>>;

    /// The database `agent` means by `name`, asked when the org's bindings have none of that name.
    /// `Ok(None)`: this source has none for this agent. The agent's grant on the binding's secret
    /// and the address are checked afterwards, as for any binding, and private addresses only by
    /// the install's internal hosts ([`InternalHosts`]): the binding cannot allow them itself.
    fn database<'a>(
        &'a self,
        _agent: AgentIdentity,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<Option<PgBinding>, CredentialError>> {
        Box::pin(async { Ok(None) })
    }
}

/// What a source works with.
pub struct SourceParts {
    /// The org's own control-plane client.
    pub control_plane: Arc<ControlPlane>,
    /// The org's own decryptor.
    pub decryptor: Decryptor,
    /// The internal hosts this install may reach, for a source that connects on its own
    /// ([`crate::pg::PgClients`]).
    pub internal_hosts: Arc<InternalHosts>,
}

/// Builds each org's [`CredentialSource`] when the org's app is built, so no state is shared
/// between orgs.
pub trait CredentialSources: Send + Sync {
    fn for_org(&self, parts: SourceParts) -> Arc<dyn CredentialSource>;
}

/// The credential for a session: `source`'s when it answers for the binding, else the stored secret.
pub(crate) async fn credential(
    source: Option<&dyn CredentialSource>,
    decryptor: &Decryptor,
    request: CredentialRequest<'_>,
) -> Result<Credential, CredentialError> {
    let binding = request.binding;
    if let Some(source) = source
        && let Some(made) = source.get(request).await?
    {
        return Ok(made);
    }
    stored(decryptor, binding).await
}

/// The binding's stored password, decrypted, with the binding's user. The secret may hold a whole connection URL, as
/// applications keep it (`DATABASE_URL`): its password is used and the rest is not, so the binding alone says where the
/// gateway signs in.
pub(crate) async fn stored(
    decryptor: &Decryptor,
    binding: &PgBinding,
) -> Result<Credential, CredentialError> {
    let password = decryptor
        .decrypt(binding.secret_id, binding.version)
        .await
        .map_err(CredentialError::Stored)?;
    Ok(Credential {
        user: binding.user.clone(),
        password: password_in(password),
        expires_at: None,
        hold: None,
    })
}

/// The password of a `postgresql://user:password@host/database` URL; any other value is the password itself.
fn password_in(value: SecretBytes) -> SecretBytes {
    let url = value.expose();
    let Some(rest) = url
        .strip_prefix(b"postgresql://".as_slice())
        .or_else(|| url.strip_prefix(b"postgres://"))
    else {
        return value;
    };
    // An unescaped `@` belongs to the password: the last one before the path ends it.
    let authority = rest.split(|b| matches!(b, b'/' | b'?' | b'#')).next();
    let user_info = authority.and_then(|a| Some(&a[..a.iter().rposition(|b| *b == b'@')?]));
    let Some(encoded) = user_info.and_then(|u| Some(&u[u.iter().position(|b| *b == b':')? + 1..]))
    else {
        return value;
    };
    // Room for all of it, so that no half-written copy is left behind.
    let mut password = Vec::with_capacity(encoded.len());
    let mut at = 0;
    while let Some(&byte) = encoded.get(at) {
        let hex = |i: usize| encoded.get(i).and_then(|b| char::from(*b).to_digit(16));
        match (byte, hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                password.push(u8::try_from(high * 16 + low).unwrap_or_default());
                at += 3;
            }
            _ => {
                password.push(byte);
                at += 1;
            }
        }
    }
    SecretBytes::new(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_is_taken_out_of_a_connection_url() {
        let of = |value: &str| {
            let found = password_in(SecretBytes::new(value.as_bytes().to_vec()));
            String::from_utf8(found.expose().to_vec()).unwrap()
        };
        assert_eq!(of("postgresql://app:hunter22@db/shop?x=1"), "hunter22");
        assert_eq!(
            of("postgres://app:p%40ss%2Fw%C3%A9@db:5432"),
            "p@ss/w\u{e9}"
        );
        assert_eq!(of("postgres://app:p@ss:w%rd@db/shop"), "p@ss:w%rd");
        // Not a URL with a password: the value is the password.
        for whole in [
            "hunter22",
            "a:b@c",
            "postgres://app@db/shop",
            "mysql://a:b@c",
        ] {
            assert_eq!(of(whole), whole);
        }
    }
}
