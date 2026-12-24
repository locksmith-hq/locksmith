//! Bearer and Basic credentials: the one parser of each and their `WWW-Authenticate` challenges,
//! shared by the control plane, the hub `/mcp` and the gateway.

use axum::http::HeaderValue;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::SecretString;
use zeroize::Zeroizing;

/// The credential of an `Authorization: Bearer <token>` value (scheme case-insensitive,
/// surrounding whitespace trimmed, empty refused). The one bearer parser: the gateway uses it for
/// agent tokens too.
pub fn bearer(value: &[u8]) -> Option<&[u8]> {
    const SCHEME: &[u8] = b"bearer ";
    let (scheme, rest) = value.split_at_checked(SCHEME.len())?;
    scheme
        .eq_ignore_ascii_case(SCHEME)
        .then(|| rest.trim_ascii())
        .filter(|t| !t.is_empty())
}

/// The `WWW-Authenticate` challenge of a refused bearer request: `Bearer`, then
/// `error="invalid_token"` when a token was presented and `resource_metadata="<url>"` when the
/// endpoint publishes protected-resource metadata, joined with `", "`. A value that is not a valid
/// header falls back to the bare scheme. The one builder for the hub and the gateway `/mcp`.
pub fn bearer_challenge(token_presented: bool, resource_metadata: Option<&str>) -> HeaderValue {
    let mut params = Vec::new();
    if token_presented {
        params.push(r#"error="invalid_token""#.to_owned());
    }
    if let Some(url) = resource_metadata {
        params.push(format!(r#"resource_metadata="{url}""#));
    }
    let value = if params.is_empty() {
        "Bearer".to_owned()
    } else {
        format!("Bearer {}", params.join(", "))
    };
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("Bearer"))
}

/// The challenge of an OAuth client the token endpoint refused (RFC 6749 section 5.2).
pub const BASIC_CHALLENGE: HeaderValue = HeaderValue::from_static(r#"Basic realm="locksmith""#);

/// The client id and secret of an OAuth client's `Authorization: Basic` value, each
/// form-urlencoded inside it (RFC 6749 section 2.3.1). `None` when it is not one.
pub fn basic(value: &[u8]) -> Option<(String, SecretString)> {
    const SCHEME: &[u8] = b"basic ";
    let (scheme, rest) = value.split_at_checked(SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let pair = Zeroizing::new(BASE64.decode(rest.trim_ascii()).ok()?);
    let (id, secret) = std::str::from_utf8(&pair).ok()?.split_once(':')?;
    let decode = |s: &str| {
        // One nameless form value, so `+` and `%XX` are undone the way a form does it.
        let escaped = Zeroizing::new(s.replace('&', "%26"));
        let form = Zeroizing::new(format!("={}", escaped.as_str()));
        url::form_urlencoded::parse(form.as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    };
    Some((decode(id)?, SecretString::from(decode(secret)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn basic_reads_an_oauth_clients_urlencoded_pair() {
        let read = |pair: &str| {
            let value = format!("bAsIc {}", BASE64.encode(pair));
            basic(value.as_bytes()).map(|(id, s)| (id, s.expose_secret().to_owned()))
        };
        let pair = |id: &str, secret: &str| Some((id.to_owned(), secret.to_owned()));
        assert_eq!(read("agt_1:lse_a-b"), pair("agt_1", "lse_a-b"));
        assert_eq!(read("a%3Ab:c%2Bd+e:f&g"), pair("a:b", "c+d e:f&g"));
        assert_eq!(read("agt_1:"), pair("agt_1", ""));
        assert_eq!(read("no colon"), None);
        assert!(basic(b"Basic ???").is_none());
        assert!(basic(b"Bearer YTpi").is_none());
        assert!(basic(b"").is_none());
    }

    #[test]
    fn bearer_challenge_is_byte_identical_to_the_old_forms() {
        let u = "https://hub.example/.well-known/oauth-protected-resource";
        // Hub, as built before: with and without a presented token.
        assert_eq!(
            bearer_challenge(true, Some(u)).as_bytes(),
            format!(r#"Bearer error="invalid_token", resource_metadata="{u}""#).as_bytes()
        );
        assert_eq!(
            bearer_challenge(false, Some(u)).as_bytes(),
            format!(r#"Bearer resource_metadata="{u}""#).as_bytes()
        );
        // Gateway, as built before.
        assert_eq!(
            bearer_challenge(true, None).as_bytes(),
            br#"Bearer error="invalid_token""#
        );
        assert_eq!(bearer_challenge(false, None).as_bytes(), b"Bearer");
        // An invalid header value falls back to the bare scheme.
        assert_eq!(bearer_challenge(false, Some("a\nb")).as_bytes(), b"Bearer");
    }

    #[test]
    fn bearer_parses_the_scheme_case_insensitively() {
        assert_eq!(bearer(b"Bearer abc"), Some(&b"abc"[..]));
        assert_eq!(bearer(b"bearer  abc "), Some(&b"abc"[..]));
        assert_eq!(bearer(b"Basic abc"), None);
        assert_eq!(bearer(b"Bearer "), None);
        assert_eq!(bearer(b"Bearer"), None);
    }
}
