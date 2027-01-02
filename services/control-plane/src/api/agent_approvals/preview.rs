//! What an approver sees of a call that waits.

use super::*;

/// What the query of a held relay call says, as the gateway shows it.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallQuery {
    /// A `name=value` line for each parameter, decoded, with anything named or shaped like a credential cut out
    /// (`[REDACTED]`).
    #[schema(max_length = 2048)]
    pub text: String,
    /// The text is only the start of the query.
    pub truncated: bool,
    /// Something was cut out of the text.
    pub redacted: bool,
}

/// One header an agent sends with a held relay call.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallHeader {
    /// Lower case.
    pub name: String,
    /// The value, or `[REDACTED]` where it is named or shaped like a credential.
    pub text: String,
    /// The value is only its start.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// That there is one: what a query says goes to the person deciding and nowhere else.
impl std::fmt::Debug for CallQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallQuery").finish_non_exhaustive()
    }
}

/// The name only, for the same reason.
impl std::fmt::Debug for CallHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallHeader")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// What the body of a held relay call says, as the gateway shows it.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallBody {
    /// The body as text, with anything named or shaped like a credential cut out (`[REDACTED]`); absent when the body
    /// is not text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(max_length = 4096)]
    pub text: Option<String>,
    /// The whole body's size in bytes.
    pub bytes: u64,
    /// The text is only the start of the body.
    pub truncated: bool,
    /// Something was cut out of the text.
    pub redacted: bool,
}

/// The size only: what a body says goes to the person deciding and nowhere else.
impl std::fmt::Debug for CallBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallBody")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// What a push does to a branch or tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitChange {
    Create,
    /// It adds commits; the ones there stay.
    Update,
    /// It may drop commits: the push does not show that the new commit follows the old one.
    Force,
    Delete,
}

/// One branch or tag a push changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct GitUpdate {
    /// `refs/heads/main`.
    #[serde(rename = "ref")]
    #[schema(max_length = 255)]
    pub name: String,
    /// The commit it is at; absent for a new one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    /// The commit it moves to; absent when it is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    pub change: GitChange,
}

/// What a held action that is not an HTTP call does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HeldAction {
    GitPush {
        /// The ones that remove something first.
        #[schema(max_items = 20)]
        updates: Vec<GitUpdate>,
        /// How many more branches and tags it changes.
        #[serde(default)]
        more: u32,
        /// What the push asks the Git server besides (`git push -o`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(max_items = 20)]
        options: Vec<String>,
    },
    Database {
        #[schema(max_length = 255)]
        database: String,
        /// The database user the agent connects as; absent when one is made for the session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
    },
    CloudCredentials {
        /// `aws`.
        #[schema(max_length = 16)]
        provider: String,
        #[schema(max_length = 512)]
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region: Option<String>,
        duration_secs: u32,
        /// What the credentials may do, a line each; empty: all that the role may.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[schema(max_items = 20)]
        allows: Vec<String>,
    },
    Ssh {
        /// The user on the server.
        #[schema(max_length = 64)]
        user: String,
        port: u16,
    },
}

impl HeldAction {
    fn kind(&self) -> ApprovalKind {
        match self {
            Self::GitPush { .. } => ApprovalKind::GitPush,
            Self::Database { .. } => ApprovalKind::Database,
            Self::CloudCredentials { .. } => ApprovalKind::CloudCredentials,
            Self::Ssh { .. } => ApprovalKind::Ssh,
        }
    }

    fn check(&self) -> Result<(), ApiError> {
        let text = |s: &str, max: usize| {
            !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
        };
        let commit = |c: &Option<String>| {
            c.as_deref().is_none_or(|c| {
                matches!(c.len(), 40 | 64)
                    && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        };
        let lines = |l: &[String]| l.len() <= MAX_LINES && l.iter().all(|s| text(s, MAX_NAME));
        let ok = match self {
            Self::GitPush {
                updates, options, ..
            } => {
                !updates.is_empty()
                    && updates.len() <= MAX_UPDATES
                    && updates
                        .iter()
                        .all(|u| text(&u.name, MAX_NAME) && commit(&u.old) && commit(&u.new))
                    && lines(options)
            }
            Self::Database { database, role } => {
                text(database, MAX_NAME) && role.as_deref().is_none_or(|r| text(r, MAX_NAME))
            }
            Self::CloudCredentials {
                provider,
                role,
                region,
                allows,
                ..
            } => {
                text(provider, 16)
                    && text(role, MAX_PREVIEW_PART)
                    && region.as_deref().is_none_or(|r| text(r, 64))
                    && lines(allows)
            }
            Self::Ssh { user, .. } => text(user, 64),
        };
        if ok {
            Ok(())
        } else {
            Err(ApiError::validation("invalid `preview.action`"))
        }
    }

    /// Whether it removes something, or may.
    fn deletes(&self) -> bool {
        match self {
            Self::GitPush { updates, .. } => updates
                .iter()
                .any(|u| matches!(u.change, GitChange::Force | GitChange::Delete)),
            _ => false,
        }
    }
}

/// How a person may approve something, and whether a user with two-factor authentication enters a fresh code for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Terms {
    /// This one action, once.
    pub(super) once: bool,
    /// The same again for a while.
    pub(super) for_a_while: bool,
    pub(super) code: bool,
}

impl Terms {
    /// `has_target`: the gateway said what an approval for a while would cover. `production`: the key is of a
    /// production environment.
    pub(super) fn of(preview: &CallPreview, has_target: bool, production: bool) -> Self {
        let deletes =
            deletes(&preview.method) || preview.action.as_ref().is_some_and(HeldAction::deletes);
        let kind = preview.kind();
        Self {
            // A client opens connections as it needs them, so one connection is not a unit a person can approve.
            once: !matches!(kind, ApprovalKind::Database | ApprovalKind::Ssh),
            for_a_while: has_target
                && match kind {
                    ApprovalKind::Http => !deletes,
                    ApprovalKind::GitPush => false,
                    ApprovalKind::Database | ApprovalKind::Ssh => true,
                    ApprovalKind::CloudCredentials => !production,
                },
            code: production && (deletes || kind == ApprovalKind::CloudCredentials),
        }
    }
}

/// What the person deciding sees of a held relay call.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CallPreview {
    /// Upper case. `PUSH`, `CONNECT` and `ASSUME` for a push, a database or SSH server, and cloud credentials.
    #[schema(max_length = 16)]
    pub method: String,
    #[schema(max_length = 512)]
    pub host: String,
    /// The path only, with anything shaped like a credential cut out.
    #[schema(max_length = 512)]
    pub path: String,
    /// What is done, when it is not an HTTP call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<HeldAction>,
    /// The host or path is only its start.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// What the query says; absent when the call has none and once the approval is no longer open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<CallQuery>,
    /// The headers the agent sends, by name; an approval of the call covers them. Those that only say who is calling
    /// or how to answer (`User-Agent`, `Accept`, `Accept-Language`, `Idempotency-Key`, `X-Request-Id`, `Traceparent`,
    /// `Tracestate`) are not covered and not listed. Empty once the approval is no longer open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 64)]
    pub headers: Vec<CallHeader>,
    /// The call has more headers than are listed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub headers_truncated: bool,
    /// What the body says; absent when the call has none, once the approval is no longer open, and from a gateway
    /// that does not send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<CallBody>,
}

impl CallPreview {
    pub(super) fn kind(&self) -> ApprovalKind {
        self.action
            .as_ref()
            .map_or(ApprovalKind::Http, HeldAction::kind)
    }

    pub(super) fn check(&self) -> Result<(), ApiError> {
        if let Some(action) = &self.action {
            action.check()?;
        }
        let ok = !self.method.is_empty()
            && self.method.len() <= 16
            && self.method.bytes().all(|b| b.is_ascii_uppercase())
            && !self.host.is_empty()
            && self.host.len() <= MAX_PREVIEW_PART
            && self.path.starts_with('/')
            && self.path.len() <= MAX_PREVIEW_PART
            && !self.path.contains('?')
            && [&self.host, &self.path]
                .iter()
                .all(|s| !s.chars().any(char::is_control));
        if !ok {
            return Err(ApiError::validation(
                "`preview` is an upper-case method, a host and a path (no query), each at most 512 characters",
            ));
        }
        let text_ok = |t: &str, max: usize| {
            t.len() <= max
                && !t
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        };
        if self
            .query
            .as_ref()
            .is_some_and(|q| !text_ok(&q.text, MAX_QUERY_TEXT))
        {
            return Err(ApiError::validation(
                "`preview.query.text` is text of at most 2048 bytes",
            ));
        }
        let headers_len: usize = self
            .headers
            .iter()
            .map(|h| h.name.len() + h.text.len())
            .sum();
        if self.headers.len() > MAX_HEADERS
            || headers_len > MAX_HEADERS_TEXT
            || !self.headers.iter().all(|h| {
                !h.name.is_empty()
                    && text_ok(&h.name, MAX_HEADERS_TEXT)
                    && text_ok(&h.text, MAX_HEADERS_TEXT)
            })
        {
            return Err(ApiError::validation(
                "`preview.headers` is at most 64 headers, 4096 bytes together",
            ));
        }
        match self.body.as_ref().and_then(|b| b.text.as_ref()) {
            Some(t) if !text_ok(t, MAX_BODY_TEXT) => Err(ApiError::validation(
                "`preview.body.text` is text of at most 4096 bytes",
            )),
            _ => Ok(()),
        }
    }
}
