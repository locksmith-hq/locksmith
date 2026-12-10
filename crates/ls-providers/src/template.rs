//! The manifest's closed templating: `{{ name }}` placeholders, nothing else (no expressions, no filters, no code).
//!
//! Names: `scope.<field>`, `config.<field>`, `auth.<field>`, `key`, `value`, `remote_id` and the built-in
//! `basic_auth` (the `Basic` header value made from `auth.username` and `auth.password`). Where each may appear is
//! checked when a manifest is loaded ([`Var`] and [`Place`]), so a manifest can never put a value or a credential
//! into a URL, where it would end up in access logs.

use std::collections::BTreeSet;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::error::{ManifestError, ProviderError, bad};
use crate::model::{AuthContext, Scope};

/// One parsed placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Var {
    Scope(String),
    Config(String),
    Auth(String),
    Key,
    Value,
    RemoteId,
    BasicAuth,
}

/// Where a template is used, which decides the names it may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `base_url`: only `config.*` (an instance URL).
    BaseUrl,
    /// A request path or query value: no `value`, no credentials.
    Url,
    /// A request header: credentials allowed, no `value`.
    Header,
    /// A request body: anything, `value` included.
    Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Lit(String),
    Var(Var),
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
}

/// The names a manifest declares, to check placeholders against.
#[derive(Debug, Default)]
pub struct Names {
    pub scope: BTreeSet<String>,
    pub config: BTreeSet<String>,
    pub auth: BTreeSet<String>,
}

impl Template {
    pub fn parse(src: &str) -> Result<Self, ManifestError> {
        let mut parts = Vec::new();
        let mut rest = src;
        while let Some(start) = rest.find("{{") {
            if start > 0 {
                parts.push(Part::Lit(rest[..start].to_owned()));
            }
            let after = &rest[start + 2..];
            let end = after
                .find("}}")
                .ok_or_else(|| bad("template has an unclosed {{"))?;
            parts.push(Part::Var(parse_var(after[..end].trim())?));
            rest = &after[end + 2..];
        }
        if rest.contains("}}") {
            return Err(bad("template has a stray }}"));
        }
        if !rest.is_empty() {
            parts.push(Part::Lit(rest.to_owned()));
        }
        Ok(Self { parts })
    }

    pub fn vars(&self) -> impl Iterator<Item = &Var> {
        self.parts.iter().filter_map(|p| match p {
            Part::Var(v) => Some(v),
            Part::Lit(_) => None,
        })
    }

    /// The template is a single placeholder and nothing else.
    pub fn single_var(&self) -> Option<&Var> {
        match self.parts.as_slice() {
            [Part::Var(v)] => Some(v),
            _ => None,
        }
    }

    /// Check every placeholder is declared and allowed in `place`. `per_key` says whether `key` / `remote_id` exist.
    pub fn check(
        &self,
        place: Place,
        names: &Names,
        per_key: bool,
        what: &str,
    ) -> Result<(), ManifestError> {
        for v in self.vars() {
            let ok = match v {
                Var::Scope(n) => names.scope.contains(n) && place != Place::BaseUrl,
                Var::Config(n) => names.config.contains(n),
                Var::Auth(n) => {
                    names.auth.contains(n) && matches!(place, Place::Header | Place::Body)
                }
                Var::BasicAuth => place == Place::Header,
                Var::Key | Var::RemoteId => per_key && place != Place::BaseUrl,
                Var::Value => per_key && place == Place::Body,
            };
            if !ok {
                return Err(bad(format!(
                    "{what}: placeholder {v:?} is unknown or not allowed there"
                )));
            }
        }
        Ok(())
    }

    /// Render. With [`Encoding::Segment`] every substituted text is percent-encoded as one path segment, so a key
    /// with `/` or `?` cannot change the request's shape. The result is zeroized on drop (it may hold a value).
    pub fn render(&self, ctx: &Ctx<'_>, enc: Encoding) -> Result<Zeroizing<String>, ProviderError> {
        let mut out = Zeroizing::new(String::new());
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Var(v) => {
                    let basic;
                    let text: &str = match v {
                        Var::Scope(n) => ctx
                            .scope
                            .fields
                            .get(n)
                            .map(String::as_str)
                            .ok_or(ProviderError::Invalid)?,
                        Var::Config(n) => ctx
                            .scope
                            .config
                            .get(n)
                            .map(String::as_str)
                            .ok_or(ProviderError::Invalid)?,
                        Var::Auth(n) => {
                            ctx.auth.and_then(|a| a.get(n)).ok_or(ProviderError::Auth)?
                        }
                        Var::Key => ctx.key.ok_or(ProviderError::Invalid)?,
                        Var::RemoteId => ctx.remote_id.ok_or(ProviderError::Invalid)?,
                        Var::Value => ctx.value.ok_or(ProviderError::Invalid)?,
                        Var::BasicAuth => {
                            basic = basic_auth(ctx.auth.ok_or(ProviderError::Auth)?)?;
                            basic.as_str()
                        }
                    };
                    if enc == Encoding::Segment {
                        out.extend(utf8_percent_encode(text, SEGMENT));
                    } else {
                        out.push_str(text);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Characters escaped in a path segment or query value (RFC 3986 unreserved stay as they are).
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b'\\')
    .add(b'^')
    .add(b'|')
    .add(b'[')
    .add(b']')
    .add(b';')
    .add(b':')
    .add(b'@')
    .add(b',')
    .add(b'$');

/// How substituted text is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// As is (headers, bodies, query values that the URL builder encodes itself).
    Raw,
    /// Percent-encoded as one URL path segment.
    Segment,
}

/// What a render may substitute.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub scope: &'a Scope,
    pub auth: Option<&'a AuthContext>,
    pub key: Option<&'a str>,
    pub remote_id: Option<&'a str>,
    pub value: Option<&'a str>,
}

impl<'a> Ctx<'a> {
    pub fn new(scope: &'a Scope, auth: Option<&'a AuthContext>) -> Self {
        Self {
            scope,
            auth,
            key: None,
            remote_id: None,
            value: None,
        }
    }
}

fn parse_var(name: &str) -> Result<Var, ManifestError> {
    let field = |p: &str| -> Result<String, ManifestError> {
        let f = &name[p.len()..];
        if f.is_empty() || !f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(bad(format!("bad placeholder name {name:?}")));
        }
        Ok(f.to_owned())
    };
    Ok(match name {
        "key" => Var::Key,
        "value" => Var::Value,
        "remote_id" => Var::RemoteId,
        "basic_auth" => Var::BasicAuth,
        n if n.starts_with("scope.") => Var::Scope(field("scope.")?),
        n if n.starts_with("config.") => Var::Config(field("config.")?),
        n if n.starts_with("auth.") => Var::Auth(field("auth.")?),
        _ => return Err(bad(format!("unknown placeholder {name:?}"))),
    })
}

fn basic_auth(auth: &AuthContext) -> Result<Zeroizing<String>, ProviderError> {
    use base64::Engine as _;
    let user = auth.get("username").ok_or(ProviderError::Auth)?;
    let pass = auth.get("password").unwrap_or("");
    let joined = Zeroizing::new(format!("{user}:{pass}"));
    let encoded =
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(joined.as_bytes()));
    Ok(Zeroizing::new(format!("Basic {}", encoded.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Names {
        Names {
            scope: ["project".to_owned()].into(),
            config: ["instance_url".to_owned()].into(),
            auth: [
                "token".to_owned(),
                "username".to_owned(),
                "password".to_owned(),
            ]
            .into(),
        }
    }

    #[test]
    fn parses_and_renders_with_url_encoding() {
        let t = Template::parse("/v1/projects/{{ scope.project }}/env/{{key}}").unwrap();
        let scope = Scope::new().field("project", "a b/c");
        let mut ctx = Ctx::new(&scope, None);
        ctx.key = Some("K?x=1");
        assert_eq!(
            t.render(&ctx, Encoding::Segment).unwrap().as_str(),
            "/v1/projects/a%20b%2Fc/env/K%3Fx%3D1"
        );
    }

    #[test]
    fn value_only_in_body_and_credentials_never_in_url() {
        let n = names();
        assert!(
            Template::parse("{{value}}")
                .unwrap()
                .check(Place::Body, &n, true, "t")
                .is_ok()
        );
        assert!(
            Template::parse("/x/{{value}}")
                .unwrap()
                .check(Place::Url, &n, true, "t")
                .is_err()
        );
        assert!(
            Template::parse("{{value}}")
                .unwrap()
                .check(Place::Header, &n, true, "t")
                .is_err()
        );
        assert!(
            Template::parse("/x?t={{auth.token}}")
                .unwrap()
                .check(Place::Url, &n, true, "t")
                .is_err()
        );
        assert!(
            Template::parse("Bearer {{auth.token}}")
                .unwrap()
                .check(Place::Header, &n, false, "t")
                .is_ok()
        );
        assert!(
            Template::parse("{{key}}")
                .unwrap()
                .check(Place::Body, &n, false, "t")
                .is_err()
        );
        assert!(
            Template::parse("{{scope.nope}}")
                .unwrap()
                .check(Place::Url, &n, false, "t")
                .is_err()
        );
        assert!(
            Template::parse("{{scope.project}}")
                .unwrap()
                .check(Place::BaseUrl, &n, false, "t")
                .is_err()
        );
    }

    #[test]
    fn rejects_bad_syntax() {
        assert!(Template::parse("{{key").is_err());
        assert!(Template::parse("key}}").is_err());
        assert!(Template::parse("{{ key | upper }}").is_err());
        assert!(Template::parse("{{env.HOME}}").is_err());
    }

    #[test]
    fn basic_auth_header() {
        let scope = Scope::new();
        let auth = AuthContext::new("basic")
            .with("username", Zeroizing::new("Aladdin".into()))
            .with("password", Zeroizing::new("open sesame".into()));
        let t = Template::parse("{{basic_auth}}").unwrap();
        assert_eq!(
            t.render(&Ctx::new(&scope, Some(&auth)), Encoding::Raw)
                .unwrap()
                .as_str(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }
}
