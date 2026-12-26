//! The gateway's own session on a Postgres server.
//!
//! The relay carries an agent's session; this one is the gateway's: a build that makes logins when they are used
//! ([`crate::credential`]) signs in here as the administrator to make and remove them. It reaches servers under the
//! same rules as the relay: the address guard ([`crate::egress::check_host`]) with the connection pinned to the
//! addresses it accepted, the binding's TLS modes, and no cleartext password on a leg that could be read.
//!
//! Statements are sent as written (the simple query protocol), so the caller quotes what it puts in one
//! ([`quote_ident`], [`quote_literal`]). An error is its SQLSTATE only: a server's message can repeat a statement, and
//! a statement can hold a password verifier. An agent's one statement, with its columns, its limits and the server's own
//! error, is [`super::query`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ls_envelope::SecretBytes;
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

use super::listener::TlsSetupError;
use super::upstream::{
    Connector, Fail, Login, Target, Upstream, authenticate, read_message, write_secret_frame,
};
use crate::config::PgTls;
use crate::egress::{self, EgressError, Resolver, SystemResolver};
use crate::internal_hosts::InternalHosts;

/// How long the server may take to become ready after the sign-in.
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest message read, and the most an answer may add up to: these sessions administer, they do not read data.
const MAX_ANSWER: usize = 1024 * 1024;

/// The error code of a server's answer (`42710`), never its text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SqlState([u8; 5]);

impl SqlState {
    /// The code in an `ErrorResponse` body.
    pub(super) fn of(body: &[u8]) -> Option<Self> {
        let code = body
            .split(|b| *b == 0)
            .find_map(|field| field.strip_prefix(b"C"))?;
        let code: [u8; 5] = code.try_into().ok()?;
        code.iter()
            .all(u8::is_ascii_alphanumeric)
            .then_some(Self(code))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl std::fmt::Debug for SqlState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgClientError {
    /// The gateway does not connect to the server's address.
    Address,
    /// The server did not answer, offers no TLS, or its certificate is not trusted.
    Unreachable,
    /// The server refused the sign-in.
    SignIn(Option<SqlState>),
    /// The server refused a statement. The session can go on.
    Statement(SqlState),
    /// The session broke off. Nobody knows whether the last statement ran.
    Broken,
}

impl From<Fail> for PgClientError {
    fn from(f: Fail) -> Self {
        match f {
            Fail::Connect | Fail::Io => Self::Unreachable,
            Fail::Auth(code) => Self::SignIn(code),
            Fail::Cleartext => Self::SignIn(None),
            Fail::Protocol | Fail::Reported => Self::Broken,
        }
    }
}

/// Which server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgServer {
    pub host: String,
    pub port: u16,
    pub tls: PgTls,
}

/// Opens the gateway's own sessions.
pub struct PgClients {
    connector: Connector,
    resolver: Arc<dyn Resolver>,
    internal_hosts: Arc<InternalHosts>,
}

impl PgClients {
    /// `internal_hosts`: the private addresses this install may reach; every other one is refused.
    pub fn new(internal_hosts: Arc<InternalHosts>) -> Result<Self, TlsSetupError> {
        let verified = ls_http::tls_config().map_err(|_| TlsSetupError::Config)?;
        Ok(Self {
            connector: Connector::new(verified)?,
            resolver: Arc::new(SystemResolver),
            internal_hosts,
        })
    }

    /// Signs in to `database` on `server`.
    pub async fn open(
        &self,
        server: &PgServer,
        database: &str,
        user: &str,
        password: &SecretBytes,
    ) -> Result<PgClient, PgClientError> {
        let (addrs, _) = egress::check_host(
            &server.host,
            server.port,
            false,
            &self.internal_hosts,
            self.resolver.as_ref(),
        )
        .await
        .map_err(|e| match e {
            EgressError::Unresolvable => PgClientError::Unreachable,
            EgressError::AddressNotAllowed | EgressError::HostNotAllowed => PgClientError::Address,
        })?;
        let target = Target {
            addrs,
            host: server.host.clone(),
            tls: server.tls,
        };
        sign_in(&self.connector, &target, database, user, password).await
    }
}

/// Signs in to `database` at `target`, whose addresses the address guard accepted.
pub(super) async fn sign_in(
    connector: &Connector,
    target: &Target,
    database: &str,
    user: &str,
    password: &SecretBytes,
) -> Result<PgClient, PgClientError> {
    let mut up = connector
        .connect(target)
        .await
        .map_err(|_| PgClientError::Unreachable)?;
    let parameters = BTreeMap::from([
        ("application_name".to_owned(), "locksmith".to_owned()),
        ("client_encoding".to_owned(), "UTF8".to_owned()),
    ]);
    let login = Login {
        host: &target.host,
        user,
        database,
        parameters: &parameters,
        password,
    };
    authenticate(&mut up, &login).await?;
    let mut client = PgClient { up, broken: false };
    tokio::time::timeout(READY_TIMEOUT, client.ready())
        .await
        .map_err(|_| PgClientError::Unreachable)??;
    Ok(client)
}

/// One signed-in session. Dropping it closes the connection; [`PgClient::close`] says goodbye first.
pub struct PgClient {
    pub(super) up: Upstream,
    /// An answer was not read to its end: the next one could be mistaken for it.
    pub(super) broken: bool,
}

impl std::fmt::Debug for PgClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgClient")
    }
}

/// A column's text, or `None` for NULL.
pub type Row = Vec<Option<String>>;

impl PgClient {
    /// The messages between the sign-in and the first `ReadyForQuery`.
    async fn ready(&mut self) -> Result<(), PgClientError> {
        loop {
            match read_message(&mut self.up.io, MAX_ANSWER).await {
                Ok((b'Z', _)) => return Ok(()),
                Ok((b'E', body)) => return Err(PgClientError::SignIn(SqlState::of(&body))),
                Ok((b'S' | b'K' | b'N', _)) => {}
                _ => return Err(PgClientError::Broken),
            }
        }
    }

    /// Runs `sql` and answers its rows as text. Several statements in one call are one transaction. A call that is
    /// dropped or times out leaves the session unusable.
    pub async fn run(&mut self, sql: &str) -> Result<Vec<Row>, PgClientError> {
        if self.broken || sql.as_bytes().contains(&0) {
            return Err(PgClientError::Broken);
        }
        self.broken = true;
        let mut body = Zeroizing::new(Vec::with_capacity(sql.len() + 1));
        body.extend_from_slice(sql.as_bytes());
        body.push(0);
        write_secret_frame(&mut self.up.io, b'Q', &body)
            .await
            .map_err(|_| PgClientError::Broken)?;
        let (mut rows, mut size, mut refused) = (Vec::new(), 0usize, None);
        loop {
            let (tag, body) = read_message(&mut self.up.io, MAX_ANSWER)
                .await
                .map_err(|_| PgClientError::Broken)?;
            size += body.len();
            if size > MAX_ANSWER {
                return Err(PgClientError::Broken);
            }
            match tag {
                b'Z' => break,
                b'E' => refused = Some(SqlState::of(&body).ok_or(PgClientError::Broken)?),
                b'D' => rows.push(row(&body).ok_or(PgClientError::Broken)?),
                // Column names, completion, notices, parameter changes and an empty statement.
                b'T' | b'C' | b'N' | b'S' | b'A' | b'I' => {}
                _ => return Err(PgClientError::Broken),
            }
        }
        self.broken = false;
        match refused {
            Some(code) => Err(PgClientError::Statement(code)),
            None => Ok(rows),
        }
    }

    pub async fn close(mut self) {
        let _ = write_secret_frame(&mut self.up.io, b'X', &[]).await;
        let _ = self.up.io.shutdown().await;
    }
}

/// A `DataRow` body.
fn row(body: &[u8]) -> Option<Row> {
    let (count, mut rest) = body.split_first_chunk::<2>()?;
    let mut row = Vec::new();
    for _ in 0..u16::from_be_bytes(*count) {
        let (len, after) = rest.split_first_chunk::<4>()?;
        let len = i32::from_be_bytes(*len);
        rest = after;
        if len == -1 {
            row.push(None);
            continue;
        }
        let (value, after) = rest.split_at_checked(usize::try_from(len).ok()?)?;
        row.push(Some(String::from_utf8(value.to_vec()).ok()?));
        rest = after;
    }
    rest.is_empty().then_some(row)
}

/// `name` as an identifier in a statement.
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `text` as a string in a statement, whatever `standard_conforming_strings` says.
pub fn quote_literal(text: &str) -> String {
    let quoted = text.replace('\'', "''");
    if quoted.contains('\\') {
        format!(" E'{}'", quoted.replace('\\', "\\\\"))
    } else {
        format!("'{quoted}'")
    }
}

#[cfg(test)]
#[path = "pg_client_tests.rs"]
mod tests;
