//! When a server's tools change: who is asked, and the exceptions.

use super::*;

/// What a server does with agents' calls to a tool that changed since its review, until someone reviews it again. `hold`
/// makes a call the access rules allow wait for a person (hidden on a plan without per-call approvals); `run` decides
/// as if nothing changed. It holds the agents of owners and admins too, whose calls otherwise need no approval. A
/// changed skill always waits for a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct McpChangePolicy {
    /// The tool's description changed.
    pub description: OnChange,
    /// Its input schema changed so that a call that worked may be refused: a parameter removed, now required, or with
    /// another type or fewer allowed values. A new parameter that need not be sent is no such change.
    pub schema: OnChange,
    /// The server changed, added or removed its read-only or destructive hint.
    pub hints: OnChange,
    /// Who gets something else, one entry per subject. The most specific one decides: agent, then user, then group and
    /// project, then the kind of agent; at one level a hold wins. Empty for a caller who does not run the server.
    pub exceptions: Vec<McpChangeException>,
}

/// What the agents of one subject get when a tool changes, in place of the server's own setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct McpChangeException {
    pub subject_kind: SubjectKind,
    #[schema(required = true)]
    pub subject_id: Option<Uuid>,
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
}

/// The change settings as a client sends them: they replace the stored ones whole.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpChangePolicyBody {
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
    #[schema(max_items = 50)]
    pub exceptions: Vec<McpChangeExceptionBody>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpChangeExceptionBody {
    /// Any kind but `everyone`, whose setting is the server's own.
    pub subject_kind: SubjectKind,
    /// Required for `user`, `group`, `project` and `agent`: the person, group, project or agent's id.
    pub subject_id: Option<String>,
    pub description: OnChange,
    pub schema: OnChange,
    pub hints: OnChange,
}

/// Most change exceptions one server has.
const MAX_CHANGE_EXCEPTIONS: usize = 50;

impl McpChangePolicyBody {
    /// The settings with each subject as a uuid of this org, checked.
    pub(super) async fn resolve(
        self,
        c: &mut PgConnection,
        org_id: Uuid,
        current: &McpChangePolicy,
    ) -> Result<McpChangePolicy, ApiError> {
        let groups = crate::plans::read(c, org_id)
            .await?
            .has(ls_entitlements::Feature::Groups);
        if self.exceptions.len() > MAX_CHANGE_EXCEPTIONS {
            return Err(ApiError::validation(format!(
                "`exceptions` holds at most {MAX_CHANGE_EXCEPTIONS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        let mut exceptions = Vec::with_capacity(self.exceptions.len());
        for e in self.exceptions {
            if e.subject_kind == SubjectKind::Everyone {
                return Err(ApiError::validation(
                    "an exception is for some agents: everyone gets the server's own setting",
                ));
            }
            if e.subject_kind.takes_id() != e.subject_id.is_some() {
                return Err(ApiError::validation(
                    "`subject_id` is required for user, group, project and agent, and taken by no other kind",
                ));
            }
            let subject_id = subject_uuid(c, e.subject_kind, e.subject_id.as_deref()).await?;
            require_subject(c, e.subject_kind, subject_id).await?;
            // One kept from before the plan ended may stay.
            let kept = current
                .exceptions
                .iter()
                .any(|k| k.subject_kind == e.subject_kind && k.subject_id == subject_id);
            if e.subject_kind == SubjectKind::Group && !groups && !kept {
                return Err(plan_groups());
            }
            if !seen.insert((e.subject_kind.as_str(), subject_id)) {
                return Err(ApiError::validation(
                    "`exceptions` names the same subject twice",
                ));
            }
            exceptions.push(McpChangeException {
                subject_kind: e.subject_kind,
                subject_id,
                description: e.description,
                schema: e.schema,
                hints: e.hints,
            });
        }
        Ok(McpChangePolicy {
            description: self.description,
            schema: self.schema,
            hints: self.hints,
            exceptions,
        })
    }
}

impl McpChangePolicy {
    /// The settings as the evaluator reads them.
    pub(super) fn eval(&self) -> Result<mcp_access::ChangePolicy, ApiError> {
        Ok(mcp_access::ChangePolicy {
            everyone: mcp_access::ChangeActions {
                description: self.description,
                schema: self.schema,
                hints: self.hints,
            },
            exceptions: self
                .exceptions
                .iter()
                .map(|e| {
                    Ok::<_, ApiError>((
                        subject_of(e.subject_kind, e.subject_id)?,
                        mcp_access::ChangeActions {
                            description: e.description,
                            schema: e.schema,
                            hints: e.hints,
                        },
                    ))
                })
                .collect::<Result<_, _>>()?,
        })
    }

    pub(super) fn from_row(r: &PgRow) -> Result<Self, ApiError> {
        let one = |col: &str| -> Result<OnChange, ApiError> {
            let v: String = r.try_get(col)?;
            OnChange::parse(&v).ok_or_else(|| ApiError::bare(Kind::Internal))
        };
        let exceptions: String = r.try_get("change_exceptions")?;
        Ok(Self {
            description: one("on_description_change")?,
            schema: one("on_schema_change")?,
            hints: one("on_hints_change")?,
            exceptions: serde_json::from_str(&exceptions)
                .map_err(|_| ApiError::bare(Kind::Internal))?,
        })
    }
}

/// Replaces a server's change exceptions.
pub(super) async fn save_change_exceptions(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    exceptions: &[McpChangeException],
) -> Result<(), ApiError> {
    sql::query("DELETE FROM mcp_change_exceptions WHERE server_id = $1")
        .bind(server_id)
        .execute(&mut *c)
        .await?;
    for e in exceptions {
        let id_for = |kind: SubjectKind| e.subject_id.filter(|_| e.subject_kind == kind);
        sql::query(
            "INSERT INTO mcp_change_exceptions (org_id, server_id, subject_kind, user_id, group_id, project_id, \
               agent_id, on_description, on_schema, on_hints) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(org_id)
        .bind(server_id)
        .bind(e.subject_kind.as_str())
        .bind(id_for(SubjectKind::User))
        .bind(id_for(SubjectKind::Group))
        .bind(id_for(SubjectKind::Project))
        .bind(id_for(SubjectKind::Agent))
        .bind(e.description.as_str())
        .bind(e.schema.as_str())
        .bind(e.hints.as_str())
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}
