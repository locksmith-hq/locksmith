//! Whose a session is, when several agents that run at once keep theirs in one database, as `OpenCode` does.
//!
//! Nothing in such a database says which process a session belongs to. So a call from it goes into the recording of the
//! agent that is proven to have made it: its hook or its model told of the same id, or only it did what the call asks while
//! the call ran. The rest of the session is that agent's too. What cannot be proven is in no recording.
//!
//! The database can be ahead of what the system told: macOS and Windows hand their events over seconds later. So a call waits
//! until everything is known that happened before it, which includes who else opened the database.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::{Act, Row, Source, story};

/// How much is remembered of what each agent did. A call is settled within seconds.
const LAST: usize = 2000;
/// The times in a session are in milliseconds.
const MS: u64 = 1_000_000;
/// The clock of an agent and that of the system's events are not quite the same. Nobody starts and makes a call in this time.
const APART: u64 = 1_000 * MS;

#[derive(Default)]
pub struct Shared {
    agents: HashMap<u32, One>,
    sessions: HashMap<String, Whose>,
    /// When the last agent ended that had this database open.
    alone: HashMap<String, u64>,
}

#[derive(Default)]
struct One {
    /// The programs it started and the files it opened itself.
    did: VecDeque<(u64, String)>,
    /// The calls its hooks and its model told of.
    ids: HashSet<String>,
    /// The databases it has open, and what each told that is not known to be this agent's.
    waiting: HashMap<String, Vec<(u64, Act)>>,
    /// The calls that are.
    own: HashSet<String>,
    /// When it ended itself. Its recording goes on for as long as a program that it left behind runs.
    over: Option<u64>,
}

#[derive(Default)]
struct Whose {
    agent: Option<u32>,
    /// Another agent had the database open too.
    shared: bool,
    /// Until then it was the session of an agent that is gone.
    gone: u64,
}

impl Shared {
    /// This agent keeps its session in this database.
    pub fn joins(&mut self, agent: u32, file: &str) {
        let one = self.agents.entry(agent).or_default();
        one.waiting.entry(file.to_owned()).or_default();
    }

    /// A row of an agent's recording.
    pub fn did(&mut self, agent: u32, row: &Row) {
        let Some(one) = self.agents.get_mut(&agent) else {
            return;
        };
        let what = match &row.act {
            Act::Call { id, source, .. } if *source != Source::Log => {
                one.ids.insert(id.clone());
                return;
            }
            Act::End { .. } if row.pid == agent => {
                one.over = Some(row.t);
                return;
            }
            Act::Args { args } => args.join(" "),
            Act::Read { path } | Act::Create { path, .. } | Act::OpenWrite { path, .. }
                if row.pid == agent =>
            {
                path.clone()
            }
            _ => return,
        };
        if one.did.len() >= LAST {
            one.did.pop_front();
        }
        one.did.push_back((row.t, what));
    }

    /// What the database newly told, read for this agent.
    pub fn told(&mut self, agent: u32, file: &str, acts: impl IntoIterator<Item = (u64, Act)>) {
        self.joins(agent, file);
        let waiting = self.agents.get_mut(&agent).map(|o| &mut o.waiting);
        if let Some(w) = waiting.and_then(|w| w.get_mut(file)) {
            w.extend(acts);
        }
    }

    /// What is known to be this agent's by now. `seen`: everything that happened before is known. `over`: this one ended.
    pub fn take(&mut self, agent: u32, file: &str, seen: u64, over: bool) -> Vec<(u64, Act)> {
        let has = |(a, o): (&u32, &One)| *a != agent && o.waiting.contains_key(file);
        let others = self.agents.iter().any(has);
        let alone = self.alone.get(file).copied().unwrap_or(0);
        let one = self.agents.get_mut(&agent);
        let Some(all) = one.and_then(|o| o.waiting.get_mut(file)) else {
            return vec![];
        };
        // After its end nothing is its own.
        let known = if over {
            seen.saturating_add(APART)
        } else {
            seen.saturating_sub(MS)
        };
        let waiting: Vec<_> = all.extract_if(.., |(t, _)| *t <= known).collect();
        let answers: HashMap<&str, u64> = waiting
            .iter()
            .filter_map(|(t, a)| match a {
                Act::Answer { id, .. } => Some((id.as_str(), *t)),
                _ => None,
            })
            .collect();
        // First whose the sessions are, then the calls of each: the last one may be what proves it for the others.
        let mut proofs: HashMap<&str, Option<u32>> = HashMap::new();
        for (t, act) in &waiting {
            let Act::Call {
                session, id, asks, ..
            } = act
            else {
                continue;
            };
            let w = self.sessions.entry(session.clone()).or_default();
            w.shared |= others || *t <= alone;
            if *t <= w.gone {
                continue;
            }
            if !w.shared || w.agent.is_none() && !others && *t > alone {
                w.agent.get_or_insert(agent);
            } else if let Some(until) = answers.get(id.as_str()) {
                let by = proven(&self.agents, id, asks, *t, *until);
                proofs.insert(id, by);
                w.agent = w.agent.or(by);
            }
        }
        let mut mine: HashMap<String, Option<bool>> = HashMap::new();
        for (t, act) in &waiting {
            let Act::Call { session, id, .. } = act else {
                continue;
            };
            let w = &self.sessions[session];
            let settled = !w.shared || over || answers.contains_key(id.as_str());
            let lives = |a: &u32| {
                let over = self.agents.get(a).and_then(|o| o.over);
                over.is_none_or(|over| *t <= over.saturating_add(APART))
            };
            let by = proofs.get(id.as_str()).copied().flatten();
            let by = by.or(w.agent.filter(lives));
            let is = if *t <= w.gone {
                Some(false)
            } else if settled {
                by.map(|b| b == agent).or(over.then_some(false))
            } else {
                None
            };
            mine.insert(id.clone(), is);
        }
        let one = self.agents.entry(agent).or_default();
        let still = one.waiting.entry(file.to_owned()).or_default();
        let mut out = vec![];
        for (t, act) in waiting {
            let id = match &act {
                Act::Call { id, .. } | Act::Answer { id, .. } => id.clone(),
                _ => continue,
            };
            match mine.get(&id).copied() {
                Some(None) => still.push((t, act)),
                Some(Some(true)) => {
                    one.own.insert(id);
                    out.push((t, act));
                }
                // The answer to a call that was settled before it came.
                None if one.own.contains(&id) => out.push((t, act)),
                _ => {}
            }
        }
        out
    }

    /// This agent's recording is over at `t`. Another agent may go on with its session, and may have long done so: a busy
    /// computer tells of an end minutes later.
    pub fn ended(&mut self, agent: u32, t: u64) {
        let Some(one) = self.agents.remove(&agent) else {
            return;
        };
        let t = one.over.unwrap_or(t);
        self.alone.extend(one.waiting.into_keys().map(|f| (f, t)));
        for w in self.sessions.values_mut() {
            if w.agent == Some(agent) {
                (w.agent, w.gone, w.shared) = (None, t, true);
            }
        }
        if self.agents.is_empty() {
            self.sessions.clear();
            self.alone.clear();
        }
    }
}

/// The only agent that can have made this call.
fn proven(
    agents: &HashMap<u32, One>,
    id: &str,
    asks: &[String],
    from: u64,
    until: u64,
) -> Option<u32> {
    let only = |is: &dyn Fn(&One) -> bool| {
        let mut all = agents.iter().filter(|(_, o)| is(o)).map(|(a, _)| *a);
        all.next().filter(|_| all.next().is_none())
    };
    let ran = from.saturating_sub(MS)..=until + MS;
    let did = |o: &One| {
        o.did
            .iter()
            .filter(|d| ran.contains(&d.0))
            .any(|d| asks.iter().any(|a| story::says(&d.1, a)))
    };
    only(&|o| o.ids.contains(id)).or_else(|| only(&did))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: &str = "/h/opencode.db";
    const S: u64 = 1_000_000_000;

    fn call(t: u64, session: &str, id: &str, ask: &str) -> (u64, Act) {
        let act = Act::Call {
            agent: "x".into(),
            session: session.into(),
            id: id.into(),
            tool: "bash".into(),
            asks: vec![ask.into()],
            source: Source::Log,
            sub: Default::default(),
        };
        (t, act)
    }

    fn answer(t: u64, session: &str, id: &str) -> (u64, Act) {
        let act = Act::Answer {
            agent: "x".into(),
            session: session.into(),
            id: id.into(),
            tool: "bash".into(),
            ok: Some(true),
            bytes: 1,
            source: Source::Log,
        };
        (t, act)
    }

    fn row(t: u64, pid: u32, act: Act) -> Row {
        Row {
            t,
            pid,
            ppid: 1,
            linked: false,
            act,
        }
    }

    fn runs(s: &mut Shared, agent: u32, t: u64, command: &str) {
        let args = command.split(' ').map(Into::into).collect();
        s.did(agent, &row(t, agent + 1000, Act::Args { args }));
    }

    fn ids(acts: &[(u64, Act)]) -> Vec<&str> {
        acts.iter()
            .map(|(_, a)| match a {
                Act::Call { id: i, .. } | Act::Answer { id: i, .. } => i.as_str(),
                _ => "",
            })
            .collect()
    }

    /// Two agents that see the same database.
    fn both(s: &mut Shared, acts: &[(u64, Act)]) {
        for a in [1, 2] {
            s.joins(a, DB);
            s.told(a, DB, acts.to_vec());
        }
    }

    #[test]
    fn an_agent_alone_has_what_the_database_tells_at_once() {
        let mut s = Shared::default();
        s.told(1, DB, [call(S, "a", "1", "ls")]);
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), ["1"]);
        s.told(1, DB, [answer(2 * S, "a", "1")]);
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), ["1"]);
    }

    #[test]
    fn a_session_is_the_agents_that_did_what_it_asks() {
        let mut s = Shared::default();
        let (ran, not) = (
            call(S, "a", "1", "npm test"),
            call(4 * S, "a", "2", "think"),
        );
        both(&mut s, &[ran, answer(3 * S, "a", "1"), not]);
        runs(&mut s, 2, 2 * S, "npm test");
        // The same words, but not while the call ran.
        runs(&mut s, 1, 9 * S, "npm test");
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), [""; 0]);
        // The second call still runs.
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), ["1", "1"]);
        s.told(2, DB, [answer(5 * S, "a", "2")]);
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), ["2", "2"]);
        assert_eq!(ids(&s.take(1, DB, 99 * S, true)), [""; 0]);
    }

    #[test]
    fn what_both_did_at_once_is_nobodys_until_something_tells_them_apart() {
        let mut s = Shared::default();
        both(&mut s, &[call(S, "a", "1", "ls"), answer(3 * S, "a", "1")]);
        runs(&mut s, 1, 2 * S, "ls");
        runs(&mut s, 2, 2 * S, "ls");
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), [""; 0]);
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), [""; 0]);
        // Its hook tells of the same call.
        let (_, mut hook) = call(S, "h", "1", "ls");
        if let Act::Call { source, .. } = &mut hook {
            *source = Source::Hook;
        }
        s.did(1, &row(S, 50, hook));
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), ["1", "1"]);
        assert_eq!(ids(&s.take(2, DB, 99 * S, true)), [""; 0]);
    }

    #[test]
    fn a_call_is_the_other_agents_in_a_session_that_both_go_on_with() {
        let mut s = Shared::default();
        let first = [call(S, "a", "1", "ls"), answer(3 * S, "a", "1")];
        let second = [call(4 * S, "a", "2", "pwd"), answer(6 * S, "a", "2")];
        both(&mut s, &[first, second].concat());
        runs(&mut s, 1, 2 * S, "ls");
        runs(&mut s, 2, 5 * S, "pwd");
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), ["1", "1"]);
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), ["2", "2"]);
    }

    #[test]
    fn a_session_goes_on_in_another_agent_after_the_first_ended() {
        let mut s = Shared::default();
        let old = [call(S, "a", "1", "ls"), answer(2 * S, "a", "1")];
        s.told(1, DB, old.clone());
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), ["1", "1"]);
        s.joins(2, DB);
        s.ended(1, 3 * S);
        // The first one's calls are not the second one's, the new ones are.
        let new = [call(4 * S, "a", "2", "pwd"), answer(5 * S, "a", "2")];
        s.told(2, DB, [old, new].concat());
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), ["2", "2"]);
    }

    #[test]
    fn what_an_agent_left_behind_makes_no_call_of_the_next_one() {
        let mut s = Shared::default();
        let old = [call(S, "a", "1", "ls"), answer(2 * S, "a", "1")];
        s.told(1, DB, old.clone());
        assert_eq!(ids(&s.take(1, DB, 3 * S, false)), ["1", "1"]);
        s.did(1, &row(3 * S, 1, Act::End { code: 0, signal: 0 }));
        // A program of the first one still runs while the second one goes on with its session.
        let new = [call(6 * S, "a", "2", "think"), answer(7 * S, "a", "2")];
        s.told(2, DB, [&old[..], &new].concat());
        s.told(1, DB, new);
        assert_eq!(ids(&s.take(1, DB, 9 * S, false)), [""; 0]);
        assert_eq!(ids(&s.take(2, DB, 9 * S, false)), [""; 0]);
        assert_eq!(ids(&s.take(1, DB, 20 * S, true)), [""; 0]);
        s.ended(1, 20 * S);
        assert_eq!(ids(&s.take(2, DB, 21 * S, false)), ["2", "2"]);
    }

    #[test]
    fn what_nothing_proves_is_in_no_recording() {
        let mut s = Shared::default();
        both(
            &mut s,
            &[call(S, "a", "1", "think"), answer(2 * S, "a", "1")],
        );
        assert_eq!(ids(&s.take(1, DB, 99 * S, true)), [""; 0]);
        assert_eq!(ids(&s.take(1, DB, 99 * S, true)), [""; 0]);
    }

    #[test]
    fn the_agents_own_reading_of_a_file_proves_a_call_and_another_programs_does_not() {
        let mut s = Shared::default();
        let path = "/w/README.md";
        both(&mut s, &[call(S, "a", "1", path), answer(3 * S, "a", "1")]);
        let read = || Act::Read { path: path.into() };
        s.did(1, &row(2 * S, 900, read()));
        s.did(2, &row(2 * S, 2, read()));
        assert_eq!(ids(&s.take(2, DB, 99 * S, false)), ["1", "1"]);
        assert_eq!(ids(&s.take(1, DB, 99 * S, false)), [""; 0]);
    }

    #[test]
    fn a_call_waits_until_it_is_known_who_else_has_the_database_open() {
        let mut s = Shared::default();
        // The first agent reads it before the system told what the second one did.
        s.told(
            1,
            DB,
            [call(4 * S, "a", "1", "ls"), answer(6 * S, "a", "1")],
        );
        assert_eq!(ids(&s.take(1, DB, 3 * S, false)), [""; 0]);
        s.joins(2, DB);
        s.told(
            2,
            DB,
            [call(4 * S, "a", "1", "ls"), answer(6 * S, "a", "1")],
        );
        // The answer may still have a program before it.
        assert_eq!(ids(&s.take(1, DB, 5 * S, false)), [""; 0]);
        runs(&mut s, 2, 5 * S, "ls");
        assert_eq!(ids(&s.take(1, DB, 7 * S, false)), [""; 0]);
        assert_eq!(ids(&s.take(2, DB, 7 * S, false)), ["1", "1"]);
    }

    #[test]
    fn what_is_in_the_database_after_an_agents_end_is_not_its_own() {
        let mut s = Shared::default();
        let later = [call(9 * S, "a", "2", "ls"), answer(10 * S, "a", "2")];
        s.told(1, DB, [call(S, "a", "1", "ls"), answer(2 * S, "a", "1")]);
        s.told(1, DB, later);
        assert_eq!(ids(&s.take(1, DB, 3 * S, true)), ["1", "1"]);
    }

    #[test]
    fn who_looks_after_the_other_one_ended_needs_a_proof_for_what_was_before() {
        let mut s = Shared::default();
        s.joins(1, DB);
        s.joins(2, "/other/opencode.db");
        s.ended(1, 5 * S);
        s.ended(3, 6 * S);
        let acts = |session| {
            [
                call(S, session, session, "ls"),
                answer(2 * S, session, session),
            ]
        };
        s.told(2, DB, acts("a"));
        assert_eq!(ids(&s.take(2, DB, 9 * S, true)), [""; 0]);
        // A database that nobody else had.
        s.told(2, "/other/opencode.db", acts("b"));
        let got = s.take(2, "/other/opencode.db", 9 * S, true);
        assert_eq!(ids(&got), ["b", "b"]);
    }
}
