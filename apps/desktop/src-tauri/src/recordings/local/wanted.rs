//! What a search asks for.

use super::*;

/// What is looked for, with the server's rules.
pub(super) struct Wanted<'a> {
    q: String,
    did: Vec<&'a str>,
    agents: Option<Vec<&'a str>>,
    projects: Option<Vec<&'a str>>,
    since: Option<&'a str>,
    secrets: bool,
    conversation: Option<&'a str>,
}

impl<'a> Wanted<'a> {
    pub(super) fn new(l: &'a Looking) -> Result<Self> {
        let given = |v: &'a Option<String>| v.as_deref().filter(|v| !v.is_empty());
        let did: Vec<&str> = given(&l.did).map_or(vec![], |d| d.split(',').collect());
        let q = given(&l.q).unwrap_or_default().trim().to_lowercase();
        if did.iter().any(|d| !KINDS.contains(d)) || q.chars().count() > MOST_WORDS {
            return Err(err(Kind::BadRequest, "This cannot be searched for."));
        }
        Ok(Self {
            q,
            did,
            agents: given(&l.agent).map(|a| a.lines().collect()),
            projects: given(&l.project).map(|p| p.lines().collect()),
            since: given(&l.since),
            secrets: given(&l.secrets) == Some("true"),
            conversation: given(&l.conversation),
        })
    }

    /// What the search found in it, the most frequent first. None when it is not one of them.
    pub(super) fn matches<'k>(
        &self,
        r: &'k Known,
        part: &'k Part,
        title: Option<&str>,
    ) -> Option<Vec<Match<'k>>> {
        let folder = r.folder.trim_end_matches(['/', '\\']);
        let project = folder.rsplit(['/', '\\']).next().unwrap_or_default();
        let one_of = |all: &Option<Vec<&str>>, name: &str| {
            all.as_ref().is_none_or(|all| all.contains(&name))
        };
        let any_secret = || {
            !(part.reads.is_empty() && part.tries.is_empty() && part.blocks.is_empty())
                || !part.others.is_empty()
                || part.of(SENT).next().is_some()
        };
        if !one_of(&self.agents, &r.agent)
            || !one_of(&self.projects, project)
            || self.since.is_some_and(|s| stamp(part.last).as_str() < s)
            || (self.secrets && !any_secret())
            || self.conversation.is_some_and(|c| part.conversation != c)
        {
            return None;
        }
        if self.did.is_empty() && self.q.is_empty() {
            return Some(vec![]);
        }
        if !self.did.is_empty() && !part.finds.keys().any(|(k, _)| self.did.contains(k)) {
            return None;
        }
        // A failure has no name, so words beside it are looked for in everything.
        let everywhere = self.did.is_empty() || self.did.contains(&FAILED);
        let mut hits: Vec<Match<'k>> = part
            .finds
            .iter()
            .filter(|((kind, name), _)| {
                (everywhere || self.did.contains(kind))
                    && !name.is_empty()
                    && (self.q.is_empty() || name.to_lowercase().contains(&self.q))
            })
            .map(|((kind, name), times)| Match {
                kind,
                body: name,
                times: *times,
            })
            .collect();
        let has = |text: &str| text.to_lowercase().contains(&self.q);
        if hits.is_empty() && !self.q.is_empty() && !has(&r.folder) && !title.is_some_and(has) {
            return None;
        }
        hits.sort_by(|a, b| b.times.cmp(&a.times).then(a.body.cmp(b.body)));
        hits.truncate(MOST_MATCHES);
        Some(hits)
    }
}
