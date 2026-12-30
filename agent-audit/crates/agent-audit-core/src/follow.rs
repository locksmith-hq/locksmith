//! Which processes belong to an agent, for the platforms that report the whole computer (macOS and Windows). On Linux
//! the kernel part does the same, so nothing else ever reaches this program.
use crate::again::Told;
use crate::agents::{Agents, SCRIPT_AMONG, runs};
use crate::row::{Act, Row};
use std::collections::{HashMap, HashSet};

/// One recording: the process id of the agent it began with.
pub type Root = u32;
/// How long a process that ended is remembered, in nanoseconds.
const LATE: u64 = 60_000_000_000;

/// Sources of one system do not have quite the same clock: what a program did may have a time just after its end.
const APART: u64 = 20_000_000;

/// What came out of one event.
#[derive(Debug, PartialEq)]
pub enum Out {
    /// A new agent: open a recording for it.
    Begin {
        root: Root,
        agent: String,
        t: u64,
    },
    Row(Root, Row),
    /// Its last process ended.
    End(Root),
}

#[derive(Clone, Copy)]
struct Member {
    root: Root,
    linked: bool,
}

/// A process that is not an agent's.
#[derive(Clone, Default)]
struct Other {
    started: u64,
    program: String,
    /// The first ones: enough to know the script it runs.
    args: Vec<String>,
}

/// Whether this is our own hook, which an agent runs before and after a tool call.
fn is_hook(args: &[String]) -> bool {
    let ours = |a: &String| a.contains("locksmith-agent-audit");
    args.first().is_some_and(ours) && args.get(1).is_some_and(|a| a == "hook")
}

/// Programs that are not there any more although nobody told of their end. It can be on its way, with what they did last,
/// so one is only given up when it was missing before too, and all that was told meanwhile was handled.
#[derive(Default)]
pub struct Missing(HashSet<u32>);

impl Missing {
    /// Of those that are missing now, the ones to give up. Call it only when everything from before the last call is handled.
    pub fn again(&mut self, now: HashSet<u32>) -> Vec<u32> {
        let twice = now.intersection(&self.0).copied().collect();
        self.0 = now;
        twice
    }

    /// A program started with this number, which is not the one that was missing.
    pub fn started(&mut self, pid: u32) {
        self.0.remove(&pid);
    }
}

pub struct Follow {
    agents: Agents,
    /// Follow agents as they start (always-on), or only the process `adopt` names.
    watch: bool,
    own: u32,
    members: HashMap<u32, Member>,
    alive: HashMap<Root, u32>,
    /// Files an agent wrote: which process, and when.
    wrote: HashMap<String, (u32, Root, u64)>,
    others: HashMap<u32, Other>,
    /// Processes that ended lately, and when: the network is told by another source, sometimes later than the end.
    ended: HashMap<u32, (Member, u64)>,
    /// When each process was last said to read a file.
    read: HashMap<u32, HashMap<String, Told>>,
    /// What each process writes now. It is told once until the file is saved.
    writes: HashMap<u32, HashSet<String>>,
    /// When those that ended too long ago were last forgotten.
    tidied: u64,
}

impl Follow {
    pub fn new(agents: Agents, watch: bool, own: u32) -> Self {
        Self {
            agents,
            watch,
            own,
            members: HashMap::new(),
            alive: HashMap::new(),
            wrote: HashMap::new(),
            others: HashMap::new(),
            ended: HashMap::new(),
            read: HashMap::new(),
            writes: HashMap::new(),
            tidied: 0,
        }
    }

    /// Record this process and everything it starts.
    pub fn adopt(&mut self, pid: u32, agent: &str, t: u64) -> Out {
        self.join(pid, pid, false);
        Out::Begin {
            root: pid,
            agent: agent.into(),
            t,
        }
    }

    fn join(&mut self, pid: u32, root: Root, linked: bool) {
        self.ended.remove(&pid);
        if self.members.insert(pid, Member { root, linked }).is_none() {
            *self.alive.entry(root).or_default() += 1;
        }
    }

    pub fn root_of(&self, pid: u32) -> Option<Root> {
        self.members.get(&pid).map(|m| m.root)
    }

    /// The recording of what a process did at this time, also when its end was told first.
    pub fn root_at(&self, pid: u32, t: u64) -> Option<Root> {
        self.member_at(pid, t).map(|m| m.root)
    }

    fn member_at(&self, pid: u32, t: u64) -> Option<Member> {
        let late = || {
            let (m, end) = self.ended.get(&pid)?;
            (t <= *end + APART && self.alive.contains_key(&m.root)).then_some(*m)
        };
        self.members.get(&pid).copied().or_else(late)
    }

    /// A program that was there before anybody looked, told once the events have begun. One that these told of already is
    /// the same one, and not a new program with its number. Windows calls this a rundown.
    pub fn runs(
        &mut self,
        t: u64,
        pid: u32,
        ppid: u32,
        path: String,
        args: Vec<String>,
    ) -> Vec<Out> {
        if self.members.contains_key(&pid)
            || self.ended.contains_key(&pid)
            || self.others.contains_key(&pid)
        {
            return vec![];
        }
        let mut out = self.see(t, ppid, 0, Act::Start { child: pid });
        out.extend(self.see(t, pid, ppid, Act::Program { path }));
        out.extend(self.see(t, pid, ppid, Act::Args { args }));
        out
    }

    /// Processes still running in a recording.
    pub fn alive(&self, root: Root) -> u32 {
        self.alive.get(&root).copied().unwrap_or(0)
    }

    pub fn roots(&self) -> Vec<Root> {
        self.alive.keys().copied().collect()
    }

    /// Every process being recorded.
    pub fn members(&self) -> Vec<u32> {
        self.members.keys().copied().collect()
    }

    /// A process that is not there any more, and whose end nobody reported.
    pub fn gone(&mut self, pid: u32) -> Vec<Out> {
        let mut out = Vec::new();
        if let Some(root) = self.root_of(pid) {
            // When it ended is not known, so nothing that comes later is taken for its doing.
            self.leave(pid, root, 0, &mut out);
        }
        out
    }

    /// One event of the computer, in the order it happened.
    pub fn see(&mut self, t: u64, pid: u32, ppid: u32, act: Act) -> Vec<Out> {
        let mut out = Vec::new();
        if pid == self.own {
            return out;
        }
        let at = match act {
            Act::Program { .. } | Act::Args { .. } | Act::End { .. } => {
                self.members.get(&pid).copied()
            }
            _ => self.member_at(pid, t),
        };
        let Some(Member { root, linked }) = at else {
            self.outside(t, pid, ppid, act, &mut out);
            return out;
        };
        let row = |act| {
            Out::Row(
                root,
                Row {
                    t,
                    pid,
                    ppid,
                    linked,
                    act,
                },
            )
        };
        match act {
            Act::Start { child } => {
                out.push(row(Act::Start { child }));
                self.over(child, &mut out);
                self.join(child, root, linked);
                self.others.remove(&child);
            }
            Act::End { .. } => {
                out.push(row(act));
                self.leave(pid, root, t, &mut out);
            }
            Act::Program { .. } => {
                self.forget(pid);
                out.push(row(act));
            }
            Act::Read { ref path } => {
                let of = self.read.entry(pid).or_default();
                if of.entry(path.clone()).or_default().again(t) {
                    out.push(row(act));
                }
            }
            Act::Create { ref path } | Act::OpenWrite { ref path } => {
                self.left(path, pid, root, t);
                if self.writes.entry(pid).or_default().insert(path.clone()) {
                    out.push(row(act));
                }
            }
            Act::Saved { ref path, .. } => {
                self.left(path, pid, root, t);
                if let Some(of) = self.writes.get_mut(&pid) {
                    of.remove(path);
                }
                out.push(row(act));
            }
            Act::Rename { ref from, ref path } => {
                if let Some(w) = self.wrote.remove(from) {
                    self.wrote.insert(path.clone(), w);
                }
                out.push(row(act));
            }
            Act::Args { ref args } => {
                // An agent tells of a tool call. A file that it read before is read anew for this one.
                if is_hook(args) {
                    let members = &self.members;
                    let others = |pid: &u32| members.get(pid).is_none_or(|m| m.root != root);
                    self.read.retain(|pid, _| others(pid));
                    self.writes.retain(|pid, _| others(pid));
                }
                out.push(row(act));
            }
            act => out.push(row(act)),
        }
        out
    }

    /// Remembers a file the agent wrote, so that a program that runs it later is known. A device is not a file: every
    /// program opens `/dev/null`.
    fn left(&mut self, path: &str, pid: u32, root: Root, t: u64) {
        if !path.starts_with("/dev/") {
            self.wrote.insert(path.to_owned(), (pid, root, t));
        }
    }

    /// What this process reads and writes from now on is told anew.
    fn forget(&mut self, pid: u32) {
        self.read.remove(&pid);
        self.writes.remove(&pid);
    }

    /// A process id that starts anew: whoever had it is gone, also when nobody told of that end.
    fn over(&mut self, pid: u32, out: &mut Vec<Out>) {
        if let Some(root) = self.root_of(pid) {
            self.leave(pid, root, 0, out);
        }
    }

    fn leave(&mut self, pid: u32, root: Root, t: u64, out: &mut Vec<Out>) {
        // Not at each end: a build starts and ends a thousand programs a second.
        if t > self.tidied + LATE / 10 {
            self.tidied = t;
            self.ended.retain(|_, e| e.1 + LATE > t);
        }
        if let Some(m) = self.members.remove(&pid).filter(|_| t > 0) {
            self.ended.insert(pid, (m, t));
        }
        self.forget(pid);
        let left = self.alive.get_mut(&root).map(|n| {
            *n -= 1;
            *n
        });
        if left == Some(0) {
            self.alive.remove(&root);
            self.wrote.retain(|_, w| w.1 != root);
            self.ended.retain(|_, e| e.0.root != root);
            out.push(Out::End(root));
        }
    }

    /// A process no recording has.
    fn outside(&mut self, t: u64, pid: u32, ppid: u32, act: Act, out: &mut Vec<Out>) {
        match act {
            Act::Start { child } => {
                self.over(child, out);
                self.ended.remove(&child);
                let was = self.others.get(&pid).cloned().unwrap_or_default();
                self.others.insert(child, Other { started: t, ..was });
            }
            Act::End { .. } => {
                self.others.remove(&pid);
            }
            Act::Program { path } => {
                // A shell may turn into the program of its last command without a new process.
                let o = Other {
                    started: t,
                    program: path.clone(),
                    args: vec![],
                };
                self.others.insert(pid, o);
                if self.wrote.contains_key(&path) {
                    self.pick_up(t, pid, ppid, &path, out);
                }
            }
            Act::Args { args } => {
                let o = self.others.entry(pid).or_default();
                o.args = args.iter().take(1 + SCRIPT_AMONG).cloned().collect();
                if !self.watch {
                    return;
                }
                let program = o.program.clone();
                if let Some(agent) = self.agents.of(&program, &args).map(str::to_owned) {
                    self.others.remove(&pid);
                    out.push(self.adopt(pid, &agent, t));
                    let row = |act| {
                        Out::Row(
                            pid,
                            Row {
                                t,
                                pid,
                                ppid,
                                linked: false,
                                act,
                            },
                        )
                    };
                    out.push(row(Act::Program { path: program }));
                    out.push(row(Act::Args { args }));
                }
            }
            Act::Read { path } => {
                let Some(&(_, _, when)) = self.wrote.get(&path) else {
                    return;
                };
                // One that was already running has its script: it was there before the agent.
                let script = self
                    .others
                    .get(&pid)
                    .is_some_and(|o| o.started > when && runs(&o.program, &o.args, &path));
                if script {
                    self.pick_up(t, pid, ppid, &path, out);
                }
            }
            _ => {}
        }
    }

    /// A program outside the agent's tree runs a file the agent wrote (a scheduled job, a file watcher's build): what it
    /// does is the agent's doing, so it is followed. One that only reads such a file is not, and nothing is said of it:
    /// that is the person's editor, their prompt's `git`, the search index or a backup, and not ours to record.
    fn pick_up(&mut self, t: u64, pid: u32, ppid: u32, path: &str, out: &mut Vec<Out>) {
        let Some(&(by, root, _)) = self.wrote.get(path) else {
            return;
        };
        if !self.alive.contains_key(&root) {
            return;
        }
        let program = self.others.remove(&pid).unwrap_or_default().program;
        let act = Act::PickedUp {
            path: path.to_owned(),
            written_by: by,
            program,
            followed: true,
        };
        out.push(Out::Row(
            root,
            Row {
                t,
                pid,
                ppid,
                linked: true,
                act,
            },
        ));
        self.join(pid, root, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> String {
        x.into()
    }
    fn acts(o: Vec<Out>) -> Vec<String> {
        o.into_iter()
            .map(|o| match o {
                Out::Begin { root, agent, .. } => format!("begin {root} {agent}"),
                Out::End(r) => format!("end {r}"),
                Out::Row(r, row) => format!(
                    "{r}:{}:{}{}",
                    row.pid,
                    row.act.name(),
                    if row.linked { " linked" } else { "" }
                ),
            })
            .collect()
    }
    fn watching() -> Follow {
        Follow::new(Agents::new(&[]), true, 99)
    }

    #[test]
    fn a_program_is_given_up_when_it_is_missing_twice() {
        let mut m = Missing::default();
        assert!(
            m.again([5, 6, 7].into()).is_empty(),
            "its end can be on its way"
        );
        // The end of 5 was told meanwhile, and 6 is another program now.
        m.started(6);
        assert_eq!(m.again([6, 7].into()), [7]);
        assert_eq!(m.again([6].into()), [6]);
        assert!(m.again([].into()).is_empty() && m.again([6].into()).is_empty());
    }

    #[test]
    fn an_agent_is_followed_from_its_start_to_its_last_child() {
        let mut f = watching();
        assert!(f.see(1, 10, 1, Act::Start { child: 20 }).is_empty());
        assert!(
            f.see(
                2,
                20,
                10,
                Act::Program {
                    path: s("/bin/codex")
                }
            )
            .is_empty()
        );
        assert_eq!(
            acts(f.see(
                2,
                20,
                10,
                Act::Args {
                    args: vec![s("codex")]
                }
            )),
            ["begin 20 Codex", "20:20:program", "20:20:args"]
        );
        assert_eq!(
            acts(f.see(3, 20, 10, Act::Start { child: 21 })),
            ["20:20:start"]
        );
        assert_eq!(
            acts(f.see(4, 21, 20, Act::Create { path: s("/a") })),
            ["20:21:create"]
        );
        assert_eq!(
            acts(f.see(5, 20, 10, Act::End { code: 0, signal: 0 })),
            ["20:20:end"]
        );
        assert_eq!(
            acts(f.see(6, 21, 1, Act::Delete { path: s("/a") })),
            ["20:21:delete"]
        );
        assert_eq!(
            acts(f.see(7, 21, 1, Act::End { code: 0, signal: 0 })),
            ["20:21:end", "end 20"]
        );
        assert!(
            f.see(8, 21, 1, Act::Delete { path: s("/a") }).is_empty(),
            "the process id is free again"
        );
    }

    #[test]
    fn a_process_id_that_starts_again_has_left_its_first_agent() {
        let mut f = watching();
        let agent = |f: &mut Follow, pid| {
            let args = vec![s("codex")];
            let path = s("/bin/codex");
            f.see(1, pid, 1, Act::Program { path });
            f.see(1, pid, 1, Act::Args { args });
        };
        agent(&mut f, 20);
        agent(&mut f, 30);
        f.see(2, 20, 1, Act::Start { child: 21 });
        // Nobody told of the end of 21.
        f.see(3, 30, 1, Act::Start { child: 21 });
        assert_eq!((f.root_of(21), f.alive(20), f.alive(30)), (Some(30), 1, 2));
        f.see(4, 7, 1, Act::Start { child: 21 });
        assert_eq!((f.root_of(21), f.alive(30)), (None, 1));
        assert!(f.see(5, 21, 7, Act::Delete { path: s("/a") }).is_empty());
    }

    #[test]
    fn everybody_else_is_left_alone() {
        let mut f = watching();
        f.see(
            1,
            5,
            1,
            Act::Program {
                path: s("/bin/vim"),
            },
        );
        assert!(
            f.see(
                1,
                5,
                1,
                Act::Args {
                    args: vec![s("vim"), s("codex")]
                }
            )
            .is_empty()
        );
        for act in [
            Act::Create { path: s("/diary") },
            Act::Read { path: s("/diary") },
            Act::Lookup {
                name: s("bank.test"),
            },
        ] {
            assert!(f.see(2, 5, 1, act).is_empty());
        }
    }

    #[test]
    fn what_the_network_says_after_the_end_of_a_program_is_still_its_doing() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        let to = |to: &str| Act::Connect {
            to: s(to),
            proto: s("tcp"),
            host: s(""),
        };
        f.adopt(1, "a", 0);
        f.see(1, 1, 0, Act::Start { child: 2 });
        f.see(5, 2, 1, Act::End { code: 0, signal: 0 });
        assert_eq!(acts(f.see(4, 2, 1, to("192.0.2.1:443"))), ["1:2:connect"]);
        assert_eq!(
            (f.root_at(2, 5 + APART), f.root_at(2, 6 + APART)),
            (Some(1), None)
        );
        // Later than its end it is another program with the same number, which a new start says too.
        let late = f.see(6 + APART, 2, 1, to("192.0.2.1:443"));
        assert!(late.is_empty());
        // What it did to files too: a hook lives for a few milliseconds only.
        let saved = Act::Saved {
            path: s("/calls"),
            size: None,
        };
        assert_eq!(acts(f.see(6, 2, 1, saved)), ["1:2:saved"]);
        f.see(7, 50, 1, Act::Start { child: 2 });
        assert!(f.see(4, 2, 1, to("192.0.2.1:443")).is_empty());
        // A closed recording takes nothing more.
        f.see(8, 1, 0, Act::Start { child: 3 });
        f.see(9, 3, 1, Act::End { code: 0, signal: 0 });
        f.see(10, 1, 0, Act::End { code: 0, signal: 0 });
        assert!(f.see(9, 3, 1, to("192.0.2.1:443")).is_empty());
    }

    // The next four are cases of `tracker.rs` of AgentSight (MIT, see `THIRD_PARTY.md`), in the words of this file.

    #[test]
    fn a_program_that_was_told_to_run_already_is_no_new_one_with_its_number() {
        let mut f = watching();
        f.adopt(20, "a", 5);
        let runs = |f: &mut Follow, pid, ppid| {
            acts(f.runs(6, pid, ppid, s("/bin/codex"), vec![s("codex")]))
        };
        // This one ended the recording of `run` on Windows at its first moment.
        assert!(runs(&mut f, 20, 1).is_empty());
        assert_eq!(f.alive(20), 1);
        // One that started between the first event and the look, and one that is over by now.
        start(&mut f, 7, 30, "codex");
        assert!(runs(&mut f, 30, 50).is_empty());
        f.see(8, 20, 1, Act::Start { child: 21 });
        f.see(9, 21, 20, Act::End { code: 0, signal: 0 });
        assert!(runs(&mut f, 21, 20).is_empty());
        // A real new one with that number is another program.
        assert_eq!(acts(f.see(9, 1, 0, Act::Start { child: 20 })), ["end 20"]);
        assert!(f.see(10, 20, 1, Act::Read { path: s("/x") }).is_empty());
    }

    #[test]
    fn programs_under_an_agent_that_runs_already_are_its_own() {
        let mut f = watching();
        let args = |a: &str| a.split(' ').map(str::to_owned).collect();
        assert_eq!(
            acts(f.runs(1, 20, 1, s("/bin/codex"), args("codex"))),
            ["begin 20 Codex", "20:20:program", "20:20:args"]
        );
        assert_eq!(
            acts(f.runs(1, 21, 20, s("/bin/sh"), args("sh -c x"))),
            ["20:20:start", "20:21:program", "20:21:args"]
        );
        assert_eq!(f.alive(20), 2);
    }

    #[test]
    fn the_start_of_a_program_told_after_the_end_of_the_one_that_started_it() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        f.see(1, 1, 0, Act::Start { child: 2 });
        f.see(50, 2, 1, Act::End { code: 0, signal: 0 });
        assert_eq!(
            acts(f.see(49, 2, 1, Act::Start { child: 3 })),
            ["1:2:start"]
        );
        assert_eq!(
            acts(f.see(60, 3, 2, Act::Read { path: s("/x") })),
            ["1:3:read"]
        );
    }

    #[test]
    fn a_program_with_the_number_of_one_that_ended_starts_nothing_for_the_agent() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        f.see(1, 1, 0, Act::Start { child: 2 });
        f.see(50, 2, 1, Act::End { code: 0, signal: 0 });
        // Somebody else's, and what it starts.
        assert!(f.see(51, 900, 0, Act::Start { child: 2 }).is_empty());
        assert!(f.see(52, 2, 900, Act::Start { child: 3 }).is_empty());
        assert!(f.see(53, 3, 2, Act::Read { path: s("/x") }).is_empty());
        assert_eq!(f.alive(1), 1);
    }

    #[test]
    fn two_agents_have_two_recordings() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        f.adopt(2, "b", 0);
        assert_eq!(
            acts(f.see(1, 1, 0, Act::Read { path: s("/x") })),
            ["1:1:read"]
        );
        assert_eq!(
            acts(f.see(1, 2, 0, Act::Read { path: s("/x") })),
            ["2:2:read"]
        );
    }

    /// A process that nobody's agent started: its start, its program and its arguments.
    fn start(f: &mut Follow, t: u64, pid: u32, line: &str) -> Vec<Out> {
        let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let mut out = f.see(t, 50, 1, Act::Start { child: pid });
        let path = args[0].clone();
        out.extend(f.see(t, pid, 50, Act::Program { path }));
        out.extend(f.see(t, pid, 50, Act::Args { args }));
        out
    }
    fn read(f: &mut Follow, t: u64, pid: u32, path: &str) -> Vec<String> {
        acts(f.see(t, pid, 50, Act::Read { path: s(path) }))
    }

    #[test]
    fn a_script_handed_to_a_program_that_starts_later_is_followed() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        let (from, path) = (s("/job.tmp"), s("/job.sh"));
        f.see(5, 1, 0, Act::Create { path: from.clone() });
        f.see(6, 1, 0, Act::Rename { from, path });
        assert!(start(&mut f, 7, 51, "/bin/sh /job.sh").is_empty());
        assert!(read(&mut f, 8, 51, "/etc/profile").is_empty());
        assert_eq!(read(&mut f, 8, 51, "/job.sh"), ["1:51:picked_up linked"]);
        assert_eq!(
            acts(f.see(9, 51, 50, Act::Delete { path: s("/y") })),
            ["1:51:delete linked"]
        );
    }

    #[test]
    fn a_program_the_agent_built_is_followed_when_somebody_else_starts_it() {
        let mut f = watching();
        f.adopt(1, "a", 0);
        f.see(5, 1, 0, Act::Create { path: s("/w/app") });
        assert_eq!(
            acts(start(&mut f, 7, 51, "/w/app --port 80")),
            ["1:51:picked_up linked", "1:51:args linked"]
        );
    }

    /// As seen on a Mac: every program opens `/dev/dtracehelper` when it starts, the terminal's prompt asks git, and the
    /// search index reads what is new. All of them were recorded, and the recording never ended.
    #[test]
    fn programs_that_only_read_what_the_agent_wrote_are_not_recorded() {
        let mut f = watching();
        f.adopt(1, "a", 0);
        for path in ["/dev/dtracehelper", "/dev/null", "/dev/tty", "/w/a.rs"] {
            f.see(5, 1, 0, Act::OpenWrite { path: s(path) });
        }
        for (pid, line) in [
            (51, "/usr/bin/git diff /w/a.rs"),
            (52, "/System/Library/mdworker_shared -s mdworker"),
            (53, "/bin/zsh -l"),
            (54, "/usr/bin/python3 lint.py /w/a.rs"),
        ] {
            assert!(start(&mut f, 7, pid, line).is_empty(), "{line}");
            for path in ["/dev/dtracehelper", "/dev/null", "/dev/tty", "/w/a.rs"] {
                assert!(read(&mut f, 8, pid, path).is_empty(), "{line} {path}");
            }
            let path = s("/private");
            assert!(f.see(9, pid, 50, Act::Create { path }).is_empty(), "{line}");
        }
        assert_eq!(
            acts(f.see(10, 1, 0, Act::End { code: 0, signal: 0 })),
            ["1:1:end", "end 1"]
        );
    }

    #[test]
    fn a_program_that_was_already_running_is_left_alone() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        start(&mut f, 1, 51, "node /w/server.js");
        f.adopt(1, "a", 2);
        let path = s("/w/server.js");
        f.see(5, 1, 0, Act::Create { path });
        assert!(read(&mut f, 6, 51, "/w/server.js").is_empty());
    }

    #[test]
    fn a_file_read_again_at_once_is_one_row_until_the_program_changes() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        let read = || Act::Read { path: s("/x") };
        assert_eq!(f.see(1, 1, 0, read()).len(), 1);
        assert_eq!(f.see(2, 1, 0, read()).len(), 0);
        f.see(
            3,
            1,
            0,
            Act::Program {
                path: s("/bin/cat"),
            },
        );
        assert_eq!(f.see(4, 1, 0, read()).len(), 1);
        // For another tool call, of which nothing told yet.
        assert_eq!(f.see(5_000_000_000, 1, 0, read()).len(), 1);
    }

    #[test]
    fn a_file_is_told_again_for_each_tool_call_that_reads_it() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(1, "a", 0);
        let read = || Act::Read { path: s("/x") };
        let runs = |f: &mut Follow, args: &[&str]| {
            f.see(2, 1, 0, Act::Start { child: 2 });
            let args = args.iter().map(|a| s(a)).collect();
            f.see(3, 2, 1, Act::Args { args });
        };
        assert_eq!(f.see(1, 1, 0, read()).len(), 1);
        runs(&mut f, &["/usr/bin/git", "hook"]);
        assert_eq!(f.see(4, 1, 0, read()).len(), 0);
        runs(
            &mut f,
            &["/usr/local/bin/locksmith-agent-audit", "hook", "opencode"],
        );
        assert_eq!(f.see(5, 1, 0, read()).len(), 1);
        assert_eq!(f.see(6, 1, 0, read()).len(), 0);
    }

    #[test]
    fn the_recorder_never_records_itself() {
        let mut f = Follow::new(Agents::new(&[]), false, 99);
        f.adopt(99, "me", 0);
        assert!(f.see(1, 99, 0, Act::Read { path: s("/x") }).is_empty());
    }

    #[test]
    fn a_process_whose_end_was_lost_does_not_keep_a_recording_open() {
        let mut f = Follow::new(Agents::new(&[]), false, 1);
        f.adopt(5, "x", 1);
        f.see(2, 5, 1, Act::Start { child: 6 });
        assert_eq!(f.gone(5), []);
        assert_eq!(f.members(), [6]);
        assert_eq!(f.gone(6), [Out::End(5)]);
        assert_eq!(f.gone(6), []);
    }
}
