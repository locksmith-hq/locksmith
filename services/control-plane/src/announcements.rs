//! Announcements (migration 0054): notes from whoever runs this Locksmith to its users, shown
//! behind the console's megaphone.
//!
//! This module owns the rows: what a user sees ([`visible`]), and the operator's reads and writes
//! ([`list_all`], [`create`], [`update`], [`remove`]). The public build has no route that writes
//! one; Locksmith Cloud mounts its operator routes on these functions. Removing sets
//! `deleted_at`: nothing is deleted for real.
//!
//! An announcement holds no secret and nothing about a workspace: a title, a short text, an
//! optional https link, the plans that see it, and when it shows.

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection, PgRow, Row};
use crate::problem::ApiError;

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_BODY_CHARS: usize = 2000;
pub const MAX_LINK_CHARS: usize = 2048;
pub const MAX_LINK_LABEL_CHARS: usize = 40;
/// The newest this many are shown to a user; older ones drop off the list.
pub const VISIBLE_LIMIT: i64 = 30;
/// The plans an announcement can be aimed at.
pub const PLANS: [&str; 4] = ["free", "team", "business", "enterprise"];

/// One announcement, as a user sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Announcement {
    pub id: Uuid,
    pub title: String,
    /// Plain text; a blank line starts a new paragraph.
    pub body: String,
    /// An https link to read more, or null.
    #[schema(required = true)]
    pub link_url: Option<String>,
    /// The link's words, or null for the console's default ("Learn more").
    #[schema(required = true)]
    pub link_label: Option<String>,
    /// When it was published.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub publish_at: OffsetDateTime,
}

/// One announcement with what only the operator sees: who it is for, when it ends, and whether
/// it was removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OperatorAnnouncement {
    #[serde(flatten)]
    pub announcement: Announcement,
    /// The plans whose users see it; empty is everyone.
    pub plans: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub deleted_at: Option<OffsetDateTime>,
}

/// What an operator writes: a new announcement, or every field of an existing one.
#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementInput {
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub link_url: Option<String>,
    #[serde(default)]
    pub link_label: Option<String>,
    /// `free`, `team`, `enterprise`; empty or left out is everyone.
    #[serde(default)]
    pub plans: Vec<String>,
    /// Left out: now.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub publish_at: Option<OffsetDateTime>,
    /// Left out: it shows until it is removed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
}

/// An input checked and tidied: text trimmed, empty optional text as none, plans sorted and
/// without repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub title: String,
    pub body: String,
    pub link_url: Option<String>,
    pub link_label: Option<String>,
    pub plans: Vec<String>,
    pub publish_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
}

fn blank_to_none(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

impl AnnouncementInput {
    /// Checks every field the way the table's constraints do, with a sentence that says which
    /// one is wrong (`400`).
    pub fn check(self) -> Result<Checked, ApiError> {
        let title = self.title.trim().to_owned();
        if title.is_empty() {
            return Err(ApiError::validation("title is required"));
        }
        if title.chars().count() > MAX_TITLE_CHARS {
            return Err(ApiError::validation(format!(
                "title is longer than {MAX_TITLE_CHARS} characters"
            )));
        }
        let body = self.body.trim().to_owned();
        if body.chars().count() > MAX_BODY_CHARS {
            return Err(ApiError::validation(format!(
                "body is longer than {MAX_BODY_CHARS} characters"
            )));
        }
        let link_url = blank_to_none(self.link_url);
        if let Some(url) = &link_url {
            let ok = url.len() <= MAX_LINK_CHARS
                && url
                    .strip_prefix("https://")
                    .is_some_and(|rest| !rest.is_empty())
                && !url.chars().any(char::is_whitespace);
            if !ok {
                return Err(ApiError::validation(
                    "link_url must be an https:// address with no spaces",
                ));
            }
        }
        let link_label = blank_to_none(self.link_label);
        if let Some(label) = &link_label {
            if link_url.is_none() {
                return Err(ApiError::validation("link_label needs a link_url"));
            }
            if label.chars().count() > MAX_LINK_LABEL_CHARS {
                return Err(ApiError::validation(format!(
                    "link_label is longer than {MAX_LINK_LABEL_CHARS} characters"
                )));
            }
        }
        let mut plans = self.plans;
        if let Some(bad) = plans.iter().find(|p| !PLANS.contains(&p.as_str())) {
            return Err(ApiError::validation(format!(
                "unknown plan `{bad}`: use free, team or enterprise"
            )));
        }
        plans.sort_by_key(|p| PLANS.iter().position(|k| k == p));
        plans.dedup();
        // Every plan named is the same as everyone.
        if plans.len() == PLANS.len() {
            plans.clear();
        }
        if let (Some(from), Some(to)) = (self.publish_at, self.expires_at)
            && to <= from
        {
            return Err(ApiError::validation("expires_at must be after publish_at"));
        }
        Ok(Checked {
            title,
            body,
            link_url,
            link_label,
            plans,
            publish_at: self.publish_at,
            expires_at: self.expires_at,
        })
    }
}

fn utc(t: OffsetDateTime) -> OffsetDateTime {
    t.to_offset(UtcOffset::UTC)
}

fn public_row(r: &PgRow) -> sql::Result<Announcement> {
    Ok(Announcement {
        id: r.try_get("id")?,
        title: r.try_get("title")?,
        body: r.try_get("body")?,
        link_url: r.try_get("link_url")?,
        link_label: r.try_get("link_label")?,
        publish_at: utc(r.try_get("publish_at")?),
    })
}

fn operator_row(r: &PgRow) -> sql::Result<OperatorAnnouncement> {
    Ok(OperatorAnnouncement {
        announcement: public_row(r)?,
        plans: r.try_get("plans")?,
        expires_at: r
            .try_get::<Option<OffsetDateTime>, _>("expires_at")?
            .map(utc),
        created_at: utc(r.try_get("created_at")?),
        updated_at: utc(r.try_get("updated_at")?),
        deleted_at: r
            .try_get::<Option<OffsetDateTime>, _>("deleted_at")?
            .map(utc),
    })
}

macro_rules! cols {
    () => {
        "id, title, body, link_url, link_label, plans, publish_at, expires_at, created_at, \
         updated_at, deleted_at"
    };
}

/// What a user on `plan` sees now: published, not ended, not removed, for everyone or for their
/// plan; newest first, at most [`VISIBLE_LIMIT`].
pub async fn visible(c: &mut PgConnection, plan: &str) -> sql::Result<Vec<Announcement>> {
    let rows = sql::query(concat!(
        "SELECT ",
        cols!(),
        " FROM announcements \
         WHERE deleted_at IS NULL AND publish_at <= now() \
           AND (expires_at IS NULL OR expires_at > now()) \
           AND (plans = '{}' OR $1 = ANY (plans)) \
         ORDER BY publish_at DESC, id LIMIT $2"
    ))
    .bind(plan)
    .bind(VISIBLE_LIMIT)
    .fetch_all(c)
    .await?;
    rows.iter().map(public_row).collect()
}

/// Every announcement, removed ones too, newest first: the operator's list.
pub async fn list_all(c: &mut PgConnection) -> sql::Result<Vec<OperatorAnnouncement>> {
    let rows = sql::query(concat!(
        "SELECT ",
        cols!(),
        " FROM announcements ORDER BY publish_at DESC, id"
    ))
    .fetch_all(c)
    .await?;
    rows.iter().map(operator_row).collect()
}

/// Adds one.
pub async fn create(c: &mut PgConnection, a: Checked) -> sql::Result<OperatorAnnouncement> {
    let r = sql::query(concat!(
        "INSERT INTO announcements \
             (title, body, link_url, link_label, plans, publish_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, COALESCE($6, now()), $7) RETURNING ",
        cols!()
    ))
    .bind(a.title)
    .bind(a.body)
    .bind(a.link_url)
    .bind(a.link_label)
    .bind(a.plans)
    .bind(a.publish_at)
    .bind(a.expires_at)
    .fetch_one(c)
    .await?;
    operator_row(&r)
}

/// Replaces every field of one that is not removed. `None` when there is none.
pub async fn update(
    c: &mut PgConnection,
    id: Uuid,
    a: Checked,
) -> sql::Result<Option<OperatorAnnouncement>> {
    let r = sql::query(concat!(
        "UPDATE announcements SET title = $2, body = $3, link_url = $4, link_label = $5, \
             plans = $6, publish_at = COALESCE($7, publish_at), expires_at = $8, \
             updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL RETURNING ",
        cols!()
    ))
    .bind(id)
    .bind(a.title)
    .bind(a.body)
    .bind(a.link_url)
    .bind(a.link_label)
    .bind(a.plans)
    .bind(a.publish_at)
    .bind(a.expires_at)
    .fetch_optional(c)
    .await?;
    r.as_ref().map(operator_row).transpose()
}

/// Takes one off every console. The row stays, with `deleted_at` set. `false` when there is
/// none, or it was already removed.
pub async fn remove(c: &mut PgConnection, id: Uuid) -> sql::Result<bool> {
    let done = sql::query(
        "UPDATE announcements SET deleted_at = now(), updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(id)
    .execute(c)
    .await?;
    Ok(done.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(title: &str) -> AnnouncementInput {
        AnnouncementInput {
            title: title.to_owned(),
            body: String::new(),
            link_url: None,
            link_label: None,
            plans: Vec::new(),
            publish_at: None,
            expires_at: None,
        }
    }

    #[test]
    fn a_title_is_required_and_trimmed() {
        assert!(input("  ").check().is_err());
        assert_eq!(input(" New: groups ").check().unwrap().title, "New: groups");
        assert!(input(&"x".repeat(MAX_TITLE_CHARS + 1)).check().is_err());
    }

    #[test]
    fn links_are_https_only() {
        for bad in [
            "http://x.test",
            "javascript:alert(1)",
            "https://",
            "https://a b",
        ] {
            let mut i = input("t");
            i.link_url = Some(bad.to_owned());
            assert!(i.check().is_err(), "{bad}");
        }
        let mut i = input("t");
        i.link_url = Some(" https://locksmith.dev/changelog ".to_owned());
        i.link_label = Some("   ".to_owned());
        let c = i.check().unwrap();
        assert_eq!(
            c.link_url.as_deref(),
            Some("https://locksmith.dev/changelog")
        );
        assert_eq!(c.link_label, None);
    }

    #[test]
    fn a_label_needs_a_link() {
        let mut i = input("t");
        i.link_label = Some("Read".to_owned());
        assert!(i.check().is_err());
    }

    #[test]
    fn plans_are_known_sorted_and_all_means_everyone() {
        let mut i = input("t");
        i.plans = vec!["gold".to_owned()];
        assert!(i.check().is_err());
        let mut i = input("t");
        i.plans = vec![
            "enterprise".to_owned(),
            "team".to_owned(),
            "team".to_owned(),
        ];
        assert_eq!(i.check().unwrap().plans, ["team", "enterprise"]);
        let mut i = input("t");
        i.plans = PLANS.iter().map(|p| (*p).to_owned()).collect();
        assert!(i.check().unwrap().plans.is_empty());
    }

    #[test]
    fn it_must_end_after_it_starts() {
        let mut i = input("t");
        let now = OffsetDateTime::now_utc();
        i.publish_at = Some(now);
        i.expires_at = Some(now);
        assert!(i.check().is_err());
    }
}
