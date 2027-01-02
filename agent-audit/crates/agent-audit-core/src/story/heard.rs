//! What the hooks told of an agent's calls.

use super::*;

/// Of a call: whose it is, its words as [`unquoted`] has them, and when it ran. An agent runs its hook before and after a
/// call, but not every agent waits for it, and a hook needs a moment to write. So the times are the ones at which the
/// agent started the hooks.
pub(super) struct Told {
    pub(super) agent: Option<u32>,
    pub(super) words: Vec<String>,
    pub(super) from: u64,
    pub(super) until: Option<u64>,
}

impl Told {
    pub(super) fn runs(&self, at: u64) -> bool {
        self.from <= at && self.until.is_none_or(|u| at <= u)
    }
}

/// The calls that one source told of.
#[derive(Default)]
pub(super) struct Heard {
    pub(super) calls: Vec<Call>,
    /// The hook that told of the answer to each.
    pub(super) answers: Vec<Option<u32>>,
}

impl Heard {
    pub(super) fn add(&mut self, r: &Row) {
        match &r.act {
            Act::Call {
                agent,
                session,
                id,
                tool,
                asks,
                source,
                // An agent with two hooks (the computer's and the person's own) says everything twice.
                ..
            } if id.is_empty()
                || !self
                    .calls
                    .iter()
                    .any(|c| c.id == *id && c.session == *session) =>
            {
                self.calls.push(Call {
                    t: r.t,
                    until: None,
                    agent: agent.clone(),
                    session: session.clone(),
                    id: id.clone(),
                    tool: tool.clone(),
                    asks: asks.clone(),
                    ok: None,
                    pid: r.pid,
                    source: *source,
                });
                self.answers.push(None);
            }
            Act::Answer {
                agent,
                session,
                id,
                tool,
                ok,
                ..
            } => {
                // By its id when the agent gives one, else the oldest open call of that tool.
                let open = self.calls.iter_mut().zip(&mut self.answers).find(|(c, _)| {
                    c.until.is_none()
                        && c.agent == *agent
                        && c.session == *session
                        && if id.is_empty() {
                            c.tool == *tool
                        } else {
                            c.id == *id
                        }
                });
                if let Some((c, answer)) = open {
                    (c.until, c.ok, *answer) = (Some(r.t), *ok, Some(r.pid));
                }
            }
            _ => {}
        }
    }

    /// How a call of `mine` ended, when only this other source knows: it has the same id here, or some agents say another one
    /// to their hooks, and then it is the only call with these words that ran at the time.
    pub(super) fn outcome(&self, c: &Call, mine: &[Call]) -> Option<bool> {
        let id = |a: &Call, b: &Call| a.agent == b.agent && !a.id.is_empty() && a.id == b.id;
        let words = |a: &Call, b: &Call| {
            let ran = |a: &Call, b: &Call| a.until.is_none_or(|u| b.t <= u);
            let sorted = |c: &Call| {
                let mut all = c.asks.clone();
                all.sort();
                all
            };
            a.agent == b.agent
                && !a.asks.is_empty()
                && ran(a, b)
                && ran(b, a)
                && sorted(a) == sorted(b)
        };
        let only = |same: &dyn Fn(&Call, &Call) -> bool| {
            let mut all = self.calls.iter().filter(|x| same(c, x));
            let x = all.next().filter(|_| all.next().is_none())?;
            (mine.iter().filter(|m| same(m, x)).count() == 1).then_some(x)
        };
        only(&id).or_else(|| only(&words))?.ok
    }
}
