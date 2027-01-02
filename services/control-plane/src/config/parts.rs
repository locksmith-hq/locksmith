//! The settings that are read together, each from its own variables.

use super::*;

/// The `Strict-Transport-Security` value ([`ENV_HSTS`]). Also read by the server for the console's own files.
pub fn hsts_from(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<axum::http::HeaderValue>, ConfigError> {
    let on = match get(ENV_HSTS).as_deref().map(str::trim) {
        None | Some("" | "1") => true,
        Some("0") => false,
        Some(_) => return Err(ConfigError::Invalid(ENV_HSTS)),
    };
    Ok(ls_service::rate_limit::hsts(
        get(ENV_CONSOLE_URL).as_deref(),
        on,
    ))
}

/// All three `LOCKSMITH_OIDC_*` variables or none; an unset or empty issuer means none.
pub(super) fn human_auth_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<HumanAuthConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(issuer) = value(ENV_OIDC_ISSUER) else {
        return Ok(None);
    };
    let audience = value(ENV_OIDC_AUDIENCE).ok_or(ConfigError::Missing(ENV_OIDC_AUDIENCE))?;
    let jwks_url = value(ENV_OIDC_JWKS_URL).ok_or(ConfigError::Missing(ENV_OIDC_JWKS_URL))?;
    if !is_http_url(&jwks_url) {
        return Err(ConfigError::Invalid(ENV_OIDC_JWKS_URL));
    }
    Ok(Some(HumanAuthConfig {
        issuer,
        audience,
        jwks_url,
    }))
}

/// Cookie sign-in settings (sessions live in [`Config::redis`], else in memory). No `Debug` or
/// `Clone`: they hold the client secret.
pub struct ConsoleSessionsConfig {
    pub client: crate::console_sessions::web::ClientConfig,
}

/// The shared Redis store. No `Debug` or `Clone`: the URL holds its password.
pub struct RedisConfig {
    pub url: SecretString,
    pub key: SecretString,
    pub ca_pem: Option<String>,
    /// [`ENV_REDIS_CLUSTER`].
    pub mode: ls_redis::Mode,
    /// [`ENV_REDIS_IAM_CACHE`].
    pub iam: Option<ls_redis::Iam>,
}

/// [`ENV_REDIS_URL`] and what goes with it, or none.
pub(super) fn redis_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<RedisConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_REDIS_URL) else {
        return Ok(None);
    };
    let mode = ls_redis::Mode::from_setting(get(ENV_REDIS_CLUSTER).as_deref())
        .ok_or(ConfigError::Invalid(ENV_REDIS_CLUSTER))?;
    ls_redis::check_url(&url, mode).map_err(|_| ConfigError::Invalid(ENV_REDIS_URL))?;
    let iam = match value(ENV_REDIS_IAM_CACHE) {
        None => None,
        Some(cache) => {
            let region = value(ENV_AWS_REGION).ok_or(ConfigError::Missing(ENV_AWS_REGION))?;
            let iam = ls_redis::Iam::from_setting(&cache, &region)
                .ok_or(ConfigError::Invalid(ENV_REDIS_IAM_CACHE))?;
            // A user, TLS and no password: checked by building a store, without connecting.
            ls_redis::Store::new("check", &url, None, mode, Some(iam.clone()))
                .map_err(|_| ConfigError::Invalid(ENV_REDIS_URL))?;
            Some(iam)
        }
    };
    let key = get(ENV_REDIS_KEY)
        .filter(|v| !v.is_empty())
        .ok_or(ConfigError::Missing(ENV_REDIS_KEY))?;
    {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(key.trim())
            .map(zeroize::Zeroizing::new)
            .map_err(|_| ConfigError::Invalid(ENV_REDIS_KEY))?;
        if bytes.len() < 32 {
            return Err(ConfigError::Invalid(ENV_REDIS_KEY));
        }
    }
    let ca_pem = value(ENV_REDIS_CA_PEM);
    if let Some(pem) = &ca_pem {
        ls_redis::check_ca(pem).map_err(|_| ConfigError::Invalid(ENV_REDIS_CA_PEM))?;
    }
    Ok(Some(RedisConfig {
        url: SecretString::from(url),
        key: SecretString::from(key),
        ca_pem,
        mode,
        iam,
    }))
}

/// `LOCKSMITH_OIDC_CLIENT_ID` and what goes with it, or none.
pub(super) fn console_sessions_from(
    get: &impl Fn(&str) -> Option<String>,
    has_issuer: bool,
    has_console_url: bool,
    has_redis: bool,
) -> Result<Option<ConsoleSessionsConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(client_id) = value(ENV_OIDC_CLIENT_ID) else {
        return Ok(None);
    };
    if !has_issuer {
        return Err(ConfigError::Missing(ENV_OIDC_ISSUER));
    }
    if !has_console_url {
        return Err(ConfigError::Missing(ENV_CONSOLE_URL));
    }
    let url = |var: &'static str| -> Result<String, ConfigError> {
        let v = value(var).ok_or(ConfigError::Missing(var))?;
        if is_http_url(&v) {
            Ok(v)
        } else {
            Err(ConfigError::Invalid(var))
        }
    };
    let authorize_url = url(ENV_OIDC_AUTHORIZE_URL)?;
    let token_url = url(ENV_OIDC_TOKEN_URL)?;
    let revoke_url = match value(ENV_OIDC_REVOKE_URL) {
        Some(_) => Some(url(ENV_OIDC_REVOKE_URL)?),
        None => None,
    };
    // On Lambda every instance has its own memory: a session made on one would be unknown to the
    // next, and people would be signed out at random. (The runtime sets this name.)
    if !has_redis && get("AWS_LAMBDA_FUNCTION_NAME").is_some_and(|v| !v.trim().is_empty()) {
        return Err(ConfigError::Missing(ENV_REDIS_URL));
    }
    Ok(Some(ConsoleSessionsConfig {
        client: crate::console_sessions::web::ClientConfig {
            client_id,
            client_secret: value(ENV_OIDC_CLIENT_SECRET).map(SecretString::from),
            authorize_url,
            token_url,
            revoke_url,
            resource: value(ENV_OIDC_RESOURCE),
        },
    }))
}

/// `LOCKSMITH_CONSOLE_URL`, with `LOCKSMITH_OAUTH_ISSUER` when the issuer is another front door.
/// Both are http(s) URLs.
pub(super) fn agent_oauth_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<AgentOAuth>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(console) = value(ENV_CONSOLE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&console) {
        return Err(ConfigError::Invalid(ENV_CONSOLE_URL));
    }
    let issuer = value(ENV_OAUTH_ISSUER);
    if issuer.as_deref().is_some_and(|i| !is_http_url(i)) {
        return Err(ConfigError::Invalid(ENV_OAUTH_ISSUER));
    }
    let api = value(ENV_PUBLIC_API_URL);
    if api.as_deref().is_some_and(|u| !is_http_url(u)) {
        return Err(ConfigError::Invalid(ENV_PUBLIC_API_URL));
    }
    let mut oauth = AgentOAuth::new(&console, issuer.as_deref());
    oauth.public_api_url = api.map(|u| u.trim_end_matches('/').to_owned());
    Ok(Some(oauth))
}

/// The mail transport: SMTP when `SMTP_HOST`, `SMTP_PORT` and `SMTP_FROM` are all set, else the
/// queue when `LOCKSMITH_MAIL_QUEUE_URL` is set (it then needs the AWS keys), else none.
pub(super) fn mail_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<MailConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let secret = |var: &'static str| value(var).map(SecretString::from);
    if let (Some(host), Some(port), Some(from)) = (
        value(ENV_SMTP_HOST),
        value(ENV_SMTP_PORT),
        value(ENV_SMTP_FROM),
    ) {
        return Ok(Some(MailConfig::Smtp(SmtpConfig {
            host,
            port: port
                .parse()
                .ok()
                .filter(|p| *p != 0)
                .ok_or(ConfigError::Invalid(ENV_SMTP_PORT))?,
            from,
            secure: match value(ENV_SMTP_SECURE).as_deref() {
                None | Some("0") => false,
                Some("1") => true,
                Some(_) => return Err(ConfigError::Invalid(ENV_SMTP_SECURE)),
            },
            user: value(ENV_SMTP_USER),
            password: secret(ENV_SMTP_PASSWORD),
        })));
    }
    let Some(queue_url) = value(ENV_MAIL_QUEUE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&queue_url) {
        return Err(ConfigError::Invalid(ENV_MAIL_QUEUE_URL));
    }
    Ok(Some(MailConfig::Queue(QueueConfig {
        queue_url,
        region: value(ENV_AWS_REGION),
        access_key_id: value(ENV_AWS_ACCESS_KEY_ID)
            .ok_or(ConfigError::Missing(ENV_AWS_ACCESS_KEY_ID))?,
        secret_access_key: secret(ENV_AWS_SECRET_ACCESS_KEY)
            .ok_or(ConfigError::Missing(ENV_AWS_SECRET_ACCESS_KEY))?,
        session_token: secret(ENV_AWS_SESSION_TOKEN),
    })))
}

/// `LOCKSMITH_CORE_URL` with `LOCKSMITH_CORE_SERVICE_TOKEN`, or neither (an unset or empty URL
/// means none).
pub(super) fn core_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<CoreConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_CORE_URL) else {
        return Ok(None);
    };
    if !is_http_url(&url) {
        return Err(ConfigError::Invalid(ENV_CORE_URL));
    }
    Ok(Some(CoreConfig {
        url,
        service_token: SecretString::from(
            value(ENV_CORE_SERVICE_TOKEN).ok_or(ConfigError::Missing(ENV_CORE_SERVICE_TOKEN))?,
        ),
    }))
}

/// All four `LOCKSMITH_ISSUER_ADMIN_*` variables or none (an unset or empty URL means none). The
/// admin client acts on the OIDC issuer, so it needs the `LOCKSMITH_OIDC_*` settings too.
pub(super) fn issuer_admin_from(
    get: &impl Fn(&str) -> Option<String>,
    has_oidc: bool,
) -> Result<Option<IssuerAdminConfig>, ConfigError> {
    let value = |var: &'static str| {
        get(var)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let Some(url) = value(ENV_ISSUER_ADMIN_URL) else {
        return Ok(None);
    };
    if !has_oidc {
        return Err(ConfigError::Missing(ENV_OIDC_ISSUER));
    }
    if !is_http_url(&url) {
        return Err(ConfigError::Invalid(ENV_ISSUER_ADMIN_URL));
    }
    Ok(Some(IssuerAdminConfig {
        url,
        realm: value(ENV_ISSUER_ADMIN_REALM).ok_or(ConfigError::Missing(ENV_ISSUER_ADMIN_REALM))?,
        client_id: value(ENV_ISSUER_ADMIN_CLIENT_ID)
            .ok_or(ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_ID))?,
        client_secret: match (
            value(ENV_ISSUER_ADMIN_CLIENT_SECRET),
            value(ENV_ISSUER_ADMIN_CLIENT_SECRET_FILE),
        ) {
            (Some(secret), _) => SecretString::from(secret),
            (None, Some(file)) => secret_file(std::path::Path::new(&file))
                .ok_or(ConfigError::Invalid(ENV_ISSUER_ADMIN_CLIENT_SECRET_FILE))?,
            (None, None) => return Err(ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_SECRET)),
        },
    }))
}

/// The secret in `path`, after making the file with a new random one (256 bits, base64url) when it is missing.
/// `None` when it cannot be read or made, or holds less than 32 characters.
pub(super) fn secret_file(path: &std::path::Path) -> Option<SecretString> {
    use base64::Engine as _;
    use std::io::Write as _;
    if !path.exists() {
        let random = ls_crypto::SecretKey32::random().ok()?;
        let text = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.expose()),
        );
        // `create_new`: when two starts race, the second reads the first one's file.
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            f.write_all(text.as_bytes()).ok()?;
            f.sync_all().ok()?;
        }
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let secret = text.trim();
    (secret.len() >= 32).then(|| SecretString::from(secret.to_owned()))
}

/// `scheme://host[:port]` with an http(s) scheme and nothing after the authority.
pub(super) fn is_origin(s: &str) -> bool {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .is_some_and(|rest| {
            !rest.is_empty() && !rest.contains(['/', '?', '#', '*', '@', ' ']) && is_http_url(s)
        })
}

/// [`ENV_TERMS_VERSION`] and [`ENV_TERMS_URL`]: both or neither; the version a plain name, the address http(s).
pub(super) fn terms_from(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<crate::terms::Terms>, ConfigError> {
    let read = |k| {
        get(k)
            .map(|v: String| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    match (read(ENV_TERMS_VERSION), read(ENV_TERMS_URL)) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(ConfigError::Missing(ENV_TERMS_URL)),
        (None, Some(_)) => Err(ConfigError::Missing(ENV_TERMS_VERSION)),
        (Some(v), _) if !crate::terms::is_version(&v) => {
            Err(ConfigError::Invalid(ENV_TERMS_VERSION))
        }
        (_, Some(u)) if !is_http_url(&u) => Err(ConfigError::Invalid(ENV_TERMS_URL)),
        (Some(version), Some(url)) => Ok(Some(crate::terms::Terms { version, url })),
    }
}

pub(super) fn is_http_url(s: &str) -> bool {
    s.parse::<http::Uri>()
        .is_ok_and(|u| matches!(u.scheme_str(), Some("http" | "https")) && u.authority().is_some())
}
