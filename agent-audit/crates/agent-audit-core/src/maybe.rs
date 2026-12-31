//! Which secrets may have left the computer, where what is sent cannot be read (encrypted, on macOS and Windows). A program
//! that had a secret and then reaches a site may have sent it there. This is no proof, and the row says so.
//!
//! A program had a secret when
//! - it read the file itself: `curl -d @.env`, a script;
//! - it was started with it: `curl -H "Authorization: $(cat key)"`;
//! - a program beside it in a pipe read the file: `cat .env | base64 | curl -d @-`.
use crate::row::Left;
use std::collections::{HashMap, HashSet};

/// So long after a program read a secret, a site it reaches is told. A server reads its keys as it starts, and reaches
/// sites all day.
const SOON: u64 = 60_000_000_000;
/// The programs of a pipe start this close to each other. Others of one parent have nothing to do with each other: a server in
/// the background, and the next command.
const PIPE: u64 = 1_000_000_000;
/// So many are remembered.
const MOST: usize = 10_000;

struct Reader {
    pid: u32,
    /// And when it started.
    parent: Option<(u32, u64)>,
    at: u64,
    ended: Option<u64>,
    file: String,
}

#[derive(Default)]
pub struct Maybe {
    readers: Vec<Reader>,
    /// The parent of each program and when it started.
    began: HashMap<u32, (u32, u64)>,
    /// The secrets a program was started with.
    given: HashMap<u32, Vec<Left>>,
    /// By site and file: once in a recording is enough.
    told: HashSet<(String, String)>,
}

impl Maybe {
    pub fn started(&mut self, parent: u32, child: u32, t: u64) {
        self.given.remove(&child);
        if self.began.len() < MOST {
            self.began.insert(child, (parent, t));
        }
    }

    pub fn read(&mut self, pid: u32, t: u64, file: &str) {
        self.readers
            .retain(|r| r.at + SOON >= t && (r.pid != pid || r.file != file));
        if self.readers.len() < MOST {
            self.readers.push(Reader {
                pid,
                parent: self.began.get(&pid).copied(),
                at: t,
                ended: None,
                file: file.to_owned(),
            });
        }
    }

    pub fn given(&mut self, pid: u32, secrets: Vec<Left>) {
        if secrets.is_empty() {
            self.given.remove(&pid);
        } else if self.given.len() < MOST {
            self.given.insert(pid, secrets);
        }
    }

    pub fn ended(&mut self, pid: u32, t: u64) {
        self.began.remove(&pid);
        self.given.remove(&pid);
        for r in self.readers.iter_mut().filter(|r| r.pid == pid) {
            r.ended.get_or_insert(t);
        }
    }

    /// This program reaches a site: the files whose secrets it had, and the secrets it was started with. Each file is told
    /// once for each site. `agent`: the agent itself, whose programs are no pipe.
    pub fn reaches(
        &mut self,
        agent: u32,
        pid: u32,
        t: u64,
        site: &str,
    ) -> (Vec<String>, Vec<Left>) {
        let me = self.began.get(&pid).copied();
        let had = |r: &&Reader| {
            let soon = r.at <= t && t - r.at <= SOON;
            let itself = r.pid == pid && r.ended.is_none();
            let beside = me
                .zip(r.parent)
                .is_some_and(|((parent, born), (of, began))| {
                    parent != agent
                        && parent == of
                        && born.abs_diff(began) < PIPE
                        && r.pid != pid
                        && r.ended.is_none_or(|e| e >= born)
                });
            soon && (itself || beside)
        };
        let mut files: Vec<String> = self
            .readers
            .iter()
            .filter(had)
            .map(|r| r.file.clone())
            .collect();
        files.sort();
        files.dedup();
        let mut given = self.given.get(&pid).cloned().unwrap_or_default();
        let told = &mut self.told;
        let mut new =
            |file: &str| told.len() < MOST && told.insert((site.to_owned(), file.to_owned()));
        files.retain(|f| new(f));
        let mut from: Vec<String> = given.iter().map(|g| g.from.clone()).collect();
        from.sort();
        from.dedup();
        from.retain(|f| !files.contains(f) && new(f));
        given.retain(|g| from.contains(&g.from));
        (files, given)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str = "/p/.env";
    const S: u64 = 1_000_000_000;

    fn files(m: &mut Maybe, pid: u32, t: u64) -> Vec<String> {
        m.reaches(1, pid, t, "a.test").0
    }

    #[test]
    fn a_program_that_read_a_secret_may_have_sent_it_soon_after_and_is_told_once() {
        let mut m = Maybe::default();
        m.started(2, 5, S);
        assert!(files(&mut m, 5, S).is_empty());
        m.read(5, 2 * S, ENV);
        // Before it had it, and another program that has nothing to do with it.
        assert!(files(&mut m, 5, S).is_empty());
        assert!(files(&mut m, 9, 3 * S).is_empty());
        assert_eq!(files(&mut m, 5, 3 * S), [ENV]);
        assert!(files(&mut m, 5, 3 * S).is_empty());
        assert_eq!(m.reaches(1, 5, 4 * S, "b.test").0, [ENV]);
        assert!(m.reaches(1, 5, 63 * S, "c.test").0.is_empty());
        // The number belongs to another program now.
        m.ended(5, 5 * S);
        m.started(2, 5, 6 * S);
        assert!(m.reaches(1, 5, 7 * S, "d.test").0.is_empty());
    }

    #[test]
    fn a_pipe_passes_it_on_and_one_command_after_another_does_not() {
        let mut m = Maybe::default();
        // `cat .env | curl`, both started by the shell 2.
        m.started(2, 5, S);
        m.started(2, 6, S + 1);
        m.read(5, S + 2, ENV);
        m.ended(5, S + 3);
        assert_eq!(files(&mut m, 6, 2 * S), [ENV]);
        // `cat .env; curl`
        let mut m = Maybe::default();
        m.started(2, 5, S);
        m.read(5, S + 2, ENV);
        m.ended(5, S + 3);
        m.started(2, 6, S + 4);
        assert!(files(&mut m, 6, 2 * S).is_empty());
        // `npm run dev & sleep 5; cat .env`
        let mut m = Maybe::default();
        m.started(2, 6, S);
        m.started(2, 5, 6 * S);
        m.read(5, 6 * S + 2, ENV);
        assert!(files(&mut m, 6, 7 * S).is_empty());
        // Two tools that the agent runs at once.
        let mut m = Maybe::default();
        m.started(1, 5, S);
        m.started(1, 6, S);
        m.read(5, S + 2, ENV);
        assert!(files(&mut m, 6, 2 * S).is_empty());
    }

    #[test]
    fn a_program_that_was_started_with_a_secret_may_have_sent_that_one() {
        let one = Left {
            name: "API_KEY".into(),
            from: ENV.into(),
            ..Left::default()
        };
        let mut m = Maybe::default();
        m.given(5, vec![one.clone()]);
        assert_eq!(m.reaches(1, 5, 900 * S, "a.test").1, [one]);
        assert!(m.reaches(1, 5, 900 * S, "a.test").1.is_empty());
        m.given(5, vec![]);
        assert!(m.reaches(1, 5, 900 * S, "b.test").1.is_empty());
    }
}
