//! The database roles of a self-hosted install, and who may log in as each (gap C-7; rationale in
//! `apps/docs/content/self-hosting/database-roles.md`).
//!
//! Migrations 0001 and 0008 create three roles when they are missing, each with a fixed development password that
//! is public in this repository. They cannot change (a changed migration fails its checksum on every install), so a
//! self-hosted start puts the roles in their final shape around them:
//!
//! - `locksmith_owner` owns every table. Nothing logs in as it: the database's own user (`DATABASE_OWNER_URL`)
//!   reaches it with `SET ROLE` while migrating. It is made `NOLOGIN` with no password.
//! - `locksmith_app` serves requests (row-level security applies). It logs in with the install's own random password,
//!   set at every start ([`set_password`]).
//! - `audit_verifier` reads the whole ledger (`BYPASSRLS`) for `locksmith-audit verify --db` and `export`. It is
//!   `NOLOGIN` until the operator asks for a login (`locksmith audit-login on`), which gets a fresh random password.
//!
//! On a fresh database the roles are made before the migrations run, without a login ([`PRE_CREATE`]), so the public
//! passwords are never set at all. On a database migrated by an earlier version ([`harden`]) they are taken away. A
//! role that still logs in with its public password afterwards is reported, so the server can refuse to start.
//!
//! Passwords reach Postgres only as SCRAM-SHA-256 verifiers ([`scram_verifier`]): no statement, client or server log
//! ever holds one in plaintext.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use sqlx_core::connection::{ConnectOptions as _, Connection as _};
use sqlx_postgres::{PgConnectOptions, PgConnection, PgPool};
use zeroize::Zeroizing;

pub const OWNER: &str = "locksmith_owner";
pub const APP: &str = "locksmith_app";
pub const VERIFIER: &str = "audit_verifier";

/// The development passwords migrations 0001 and 0008 give the roles they create. They are public (in this
/// repository and every release), so no install may keep one: [`harden`] and [`public_logins`] look for them.
pub const PUBLIC_PASSWORDS: [(&str, &str); 3] = [
    (OWNER, "locksmith-owner-dev-only"),
    (APP, "locksmith-app-dev-only"),
    (VERIFIER, "locksmith-audit-verifier-dev-only"),
];

/// PostgreSQL's default SCRAM iteration count.
const ITERATIONS: u32 = 4096;

/// How long a check that a public password still works may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Make each missing role without a login and without a password, before the migrations run, so migrations 0001 and
/// 0008 find them and never set their public passwords. A role this login may not make (`audit_verifier` needs a
/// superuser for `BYPASSRLS`) is left to the migration, and [`harden`] then takes its password away.
pub const PRE_CREATE: &str = "DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'locksmith_owner') THEN
        BEGIN
            CREATE ROLE locksmith_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
        EXCEPTION WHEN duplicate_object OR unique_violation OR insufficient_privilege THEN NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'locksmith_app') THEN
        BEGIN
            CREATE ROLE locksmith_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
        EXCEPTION WHEN duplicate_object OR unique_violation OR insufficient_privilege THEN NULL;
        END;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_verifier') THEN
        BEGIN
            CREATE ROLE audit_verifier NOLOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE;
        EXCEPTION WHEN duplicate_object OR unique_violation OR insufficient_privilege THEN NULL;
        END;
    END IF;
END $$";

fn hmac(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// PBKDF2-HMAC-SHA-256 with one 32-byte block (RFC 8018), as SCRAM's `Hi()`.
fn hi(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(password, &first);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&u);
    for _ in 1..iterations {
        u = hmac(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

/// The `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>` verifier PostgreSQL stores for `password`
/// (RFC 5802 / RFC 7677). The password is used as given: the passwords made here are ASCII, which SASLprep leaves
/// unchanged. The verifier holds no quote, so it is safe inside a SQL literal.
pub fn scram_verifier(password: &SecretString, salt: &[u8]) -> String {
    let salted = hi(password.expose_secret().as_bytes(), salt, ITERATIONS);
    let client_key = hmac(salted.as_ref(), b"Client Key");
    let stored_key = Sha256::digest(client_key.as_slice());
    let server_key = hmac(salted.as_ref(), b"Server Key");
    format!(
        "SCRAM-SHA-256${ITERATIONS}:{}${}:{}",
        B64.encode(salt),
        B64.encode(stored_key),
        B64.encode(server_key.as_slice())
    )
}

/// A role name inlined in SQL: one of the three above, never anything else.
fn checked(role: &str) -> Result<&'static str, sqlx_core::Error> {
    [OWNER, APP, VERIFIER]
        .into_iter()
        .find(|r| *r == role)
        .ok_or_else(|| sqlx_core::Error::Protocol(format!("not a Locksmith role: {role}")))
}

/// One connection through `options` (the owner URL, or `DATABASE_URL` to check), that never logs its statements:
/// role statements hold password verifiers.
pub async fn admin_pool(options: &PgConnectOptions) -> Result<PgPool, sqlx_core::Error> {
    sqlx_postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options.clone().disable_statement_logging())
        .await
}

/// Let `role` log in with `password`, sent as a SCRAM verifier with a fresh random salt.
pub async fn set_password(
    pool: &PgPool,
    role: &str,
    password: &SecretString,
) -> Result<(), sqlx_core::Error> {
    let role = checked(role)?;
    let verifier = scram_verifier(password, uuid::Uuid::new_v4().as_bytes());
    let sql = sqlx_core::sql_str::AssertSqlSafe(format!(
        "ALTER ROLE {role} WITH LOGIN PASSWORD '{verifier}'"
    ));
    sqlx_core::query::query(sql).execute(pool).await?;
    Ok(())
}

/// Take `role`'s login and password away.
pub async fn disable_login(pool: &PgPool, role: &str) -> Result<(), sqlx_core::Error> {
    let role = checked(role)?;
    let sql =
        sqlx_core::sql_str::AssertSqlSafe(format!("ALTER ROLE {role} WITH NOLOGIN PASSWORD NULL"));
    sqlx_core::query::query(sql).execute(pool).await?;
    Ok(())
}

/// Whether `role` exists and may log in (`pg_roles` is readable by every login).
async fn can_log_in(pool: &PgPool, role: &str) -> Result<bool, sqlx_core::Error> {
    let can: Option<bool> = sqlx_core::query_scalar::query_scalar(
        "SELECT rolcanlogin FROM pg_roles WHERE rolname = $1",
    )
    .bind(role)
    .fetch_optional(pool)
    .await?;
    Ok(can.unwrap_or(false))
}

/// Whether Postgres, at `server`'s address, lets `role` in with its public password. Any failure counts as no.
pub async fn accepts_public_password(server: &PgConnectOptions, role: &str) -> bool {
    let Some((_, password)) = PUBLIC_PASSWORDS.iter().find(|(r, _)| *r == role) else {
        return false;
    };
    let options = server
        .clone()
        .username(role)
        .password(password)
        .disable_statement_logging();
    match tokio::time::timeout(PROBE_TIMEOUT, PgConnection::connect_with(&options)).await {
        Ok(Ok(c)) => {
            let _ = c.close().await;
            true
        }
        _ => false,
    }
}

/// The login this pool runs as.
async fn session_user(pool: &PgPool) -> Result<String, sqlx_core::Error> {
    sqlx_core::query_scalar::query_scalar("SELECT session_user::text")
        .fetch_one(pool)
        .await
}

/// After the migrations, through the database's own user: `locksmith_owner` loses its login (unless it is the very
/// login migrating, which an operator chose), and `audit_verifier` loses its login when that login is the public
/// password (an operator's own `locksmith audit-login on` password stays). Returns each role that still logs in
/// with its public password because this login may not change it.
pub async fn harden(
    pool: &PgPool,
    server: &PgConnectOptions,
) -> Result<Vec<&'static str>, sqlx_core::Error> {
    // A role this login may not change is reported through the returned list (the caller names it and stops), so
    // the error itself is dropped: it holds nothing the operator needs beyond the role and the fix.
    let me = session_user(pool).await?;
    let mut still_public = Vec::new();
    if me != OWNER && can_log_in(pool, OWNER).await? {
        if disable_login(pool, OWNER).await.is_err() && accepts_public_password(server, OWNER).await
        {
            still_public.push(OWNER);
        }
    } else if me == OWNER && accepts_public_password(server, OWNER).await {
        still_public.push(OWNER);
    }
    if can_log_in(pool, VERIFIER).await?
        && accepts_public_password(server, VERIFIER).await
        && disable_login(pool, VERIFIER).await.is_err()
    {
        still_public.push(VERIFIER);
    }
    Ok(still_public)
}

/// Every Locksmith role that logs in with its public password at `server`'s address, checked through `pool` (any
/// login) and one sign-in attempt per role that may log in. For an install that sets its own `DATABASE_URL`.
pub async fn public_logins(
    pool: &PgPool,
    server: &PgConnectOptions,
) -> Result<Vec<&'static str>, sqlx_core::Error> {
    let mut found = Vec::new();
    for (role, _) in PUBLIC_PASSWORDS {
        if can_log_in(pool, role).await? && accepts_public_password(server, role).await {
            found.push(role);
        }
    }
    Ok(found)
}

/// What an operator runs, as a superuser, to close a public login this server could not.
pub fn fix_hint(role: &str) -> String {
    if role == APP {
        format!(
            "give {APP} a password of your own (in psql: \\password {APP}) and put it in DATABASE_URL, \
             or leave DATABASE_URL unset so the server sets a random one at every start"
        )
    } else {
        format!("run as a superuser: ALTER ROLE {role} NOLOGIN PASSWORD NULL")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677's example: user "user", password "pencil", salt "W22ZaJ0SNY7soEsUEjb6gQ==", 4096 iterations.
    #[test]
    fn the_verifier_matches_rfc_7677() {
        let salt = B64.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let salted = hi(b"pencil", &salt, 4096);
        let client_key = hmac(salted.as_ref(), b"Client Key");
        let server_key = hmac(salted.as_ref(), b"Server Key");
        // From the RFC's exchange: ServerSignature = HMAC(ServerKey, AuthMessage).
        let auth = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                    s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let signature = hmac(server_key.as_slice(), auth.as_bytes());
        assert_eq!(
            B64.encode(signature.as_slice()),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
        let proof: Vec<u8> = client_key
            .iter()
            .zip(hmac(&Sha256::digest(client_key.as_slice()), auth.as_bytes()).iter())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(
            B64.encode(proof),
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
    }

    #[test]
    fn a_verifier_has_postgres_shape_and_never_the_password() {
        let pw = SecretString::from("pencil".to_owned());
        let v = scram_verifier(&pw, b"0123456789abcdef");
        assert!(v.starts_with("SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$"));
        assert!(!v.contains("pencil") && !v.contains('\''));
        assert_ne!(v, scram_verifier(&pw, b"fedcba9876543210"));
    }

    #[test]
    fn only_locksmith_roles_go_into_sql() {
        assert!(checked("locksmith_app").is_ok());
        assert!(checked("postgres; DROP TABLE x").is_err());
    }

    #[test]
    fn the_public_passwords_are_the_migrations_own() {
        let m1 = include_str!("../migrations/0001_roles.sql");
        let m8 = include_str!("../migrations/0008_audit_ledger.sql");
        for (_, pw) in PUBLIC_PASSWORDS {
            assert!(m1.contains(pw) || m8.contains(pw), "{pw}");
        }
    }
}
