//! What the recorder's index answers, as it is read.

use super::*;

/// What one recording has of one conversation, in the server's words. `changed_at` and `cut_at` are never set: only a copy that is somewhere else can prove that a file was changed.
#[derive(Serialize, Debug)]
pub(super) struct Recording<'a> {
    pub(super) id: &'a str,
    pub(super) name: String,
    pub(super) agent: &'a str,
    pub(super) folder: &'a str,
    pub(super) computer: &'static str,
    pub(super) computer_id: &'a str,
    pub(super) conversation: Option<Conversation<'a>>,
    /// What the agent calls the conversation, or the user. None when the agent does not write it down.
    pub(super) title: Option<&'a str>,
    pub(crate) account: &'a str,
    pub(super) secret_reads: &'a [String],
    pub(super) secret_tries: &'a [String],
    pub(crate) secret_blocks: &'a [String],
    pub(super) secret_sent_to: Vec<&'a str>,
    /// Among `secret_reads`: the temporary files into which a secret was copied and that were deleted since.
    pub(crate) secret_temporary: Vec<&'a str>,
    /// The files whose secrets were sent to those sites, each with where it went.
    pub(super) secret_sent: &'a [Sent],
    pub(super) secret_others: &'a [Others],
    pub(super) calls: u64,
    /// Events that are not in it, because the computer was too busy.
    pub(crate) lost: u64,
    pub(super) lines: u64,
    pub(super) ended: bool,
    /// Whether the agent is still open. None when the recorder is from before it told.
    pub(super) open: Option<bool>,
    /// Whether it works on what the user asked, by what the agent says itself. None when it does not say.
    pub(super) working: Option<bool>,
    pub(crate) changed_at: Option<()>,
    pub(super) cut_at: Option<()>,
    pub(super) began_at: String,
    pub(super) last_at: String,
    /// Commands the agent called a tool for. None when it does not say which tools it calls.
    pub(super) commands: Option<usize>,
    pub(super) files: usize,
    pub(super) files_read: usize,
    pub(super) sites: usize,
    /// Which sites, the ones it reached most often first.
    pub(super) site_names: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) matches: Vec<Match<'a>>,
}

/// What a program did with secrets that the agent installed and did not start: an app that was opened after it, or a
/// script that a schedule runs. It is told apart, never left out, or an agent could hide what it reads that way.
#[derive(Serialize, Debug, Default)]
pub(super) struct Others {
    pub(super) by: String,
    pub(super) reads: Vec<String>,
    pub(super) tries: Vec<String>,
    pub(super) blocks: Vec<String>,
}

/// A file whose secrets left the computer, and the sites they went to.
#[derive(Serialize, Debug)]
pub(super) struct Sent {
    pub(super) from: String,
    pub(super) to: Vec<String>,
}

#[derive(Serialize, Debug)]
pub(super) struct Conversation<'a> {
    pub(super) body: &'a str,
    pub(super) count: usize,
}

#[derive(Serialize, Debug)]
pub(super) struct Match<'a> {
    pub(super) kind: &'static str,
    pub(super) body: &'a str,
    pub(super) times: i64,
}

/// What one recording has of one conversation. `id` is the conversation's, and the recording's when the agent did not say.
#[derive(Serialize, Debug)]
pub(super) struct Recorded<'a> {
    pub(super) id: &'a str,
    pub(super) agent: &'a str,
    pub(super) folder: &'a str,
    pub(super) began: u64,
    pub(super) last: u64,
    pub(super) secrets: &'a [Deed],
}

/// What is known of one recording, as far as it was read.
#[derive(Default)]
pub struct Known {
    /// Whole lines, in bytes.
    pub(super) read: u64,
    pub(super) lines: u64,
    pub agent: String,
    pub folder: String,
    pub(super) account: String,
    pub(super) ended: bool,
    pub(super) open: Option<bool>,
    /// What it has of each conversation, and which of them the next lines are of.
    pub(super) parts: Vec<Part>,
    pub now: usize,
    /// The secrets that its agent left in temporary files.
    pub temporary: Temporary,
    /// The processes of programs that the agent installed and did not start, by the name of the program.
    pub(super) others: HashMap<u64, String>,
    /// The names of conversations, by the agent's own id, and when each was told. An agent can name one that it worked on
    /// in an earlier recording.
    pub(super) titles: HashMap<String, (u64, String)>,
}

#[derive(Default)]
pub(super) struct Part {
    /// By the agent's own id; empty while it did not say.
    pub(super) conversation: String,
    pub(super) reads: Vec<String>,
    pub(super) tries: Vec<String>,
    pub(super) blocks: Vec<String>,
    pub(super) others: Vec<Others>,
    /// The temporary files into which a secret was copied, among `reads`.
    pub(super) temporary: Vec<String>,
    /// What was deleted, as in `changed`. The recorder can tell of a file with a secret after it is gone.
    pub(super) deleted: HashSet<u64>,
    /// The files whose secrets were sent out, and where to.
    pub(super) sent: Vec<Sent>,
    /// What the user asked and which tools the agent called.
    pub(super) calls: u64,
    pub(super) lost: u64,
    pub(super) deeds: Vec<Deed>,
    pub(super) turn: Turn,
    /// In nanoseconds since 1970.
    pub(super) began: u64,
    pub(super) last: u64,
    pub(super) finds: Found,
    /// The files it changed and read, as numbers made from their names: a long recording has more than [`MOST_NAMES`].
    pub(super) changed: HashSet<u64>,
    pub(super) read: HashSet<u64>,
    pub(super) called: Called,
}

/// The tool calls that ran a command, by who told of them: a call that the agent's hook and its session file both tell is
/// one. As in `changed`, numbers, because a recording that goes on in a new file has some calls again.
#[derive(Default)]
pub(super) struct Called {
    /// Whether anything told of a call, of any tool.
    any: bool,
    hook: HashSet<u64>,
    log: HashSet<u64>,
    model: HashSet<u64>,
}

impl Called {
    pub(super) fn follow(&mut self, row: &Value) {
        self.any = true;
        if !runs_commands(row["tool"].as_str().unwrap_or_default()) {
            return;
        }
        let id = row["id"].as_str().unwrap_or_default();
        // Without an id, its moment tells it from the others.
        let id = if id.is_empty() {
            row["t"].to_string()
        } else {
            id.to_owned()
        };
        let of = match row["source"].as_str() {
            Some("log") => &mut self.log,
            Some("model") => &mut self.model,
            _ => &mut self.hook,
        };
        of.insert(number(&id));
    }

    /// The one that knows most, and what went to a model only when there is nothing else (`sources` in the window).
    pub(super) fn count(all: &[&Self]) -> Option<usize> {
        let count = |of: fn(&Self) -> &HashSet<u64>| {
            all.iter().flat_map(|c| of(c)).collect::<HashSet<_>>().len()
        };
        let known = count(|c| &c.hook).max(count(|c| &c.log));
        all.iter().any(|c| c.any).then(|| {
            if known > 0 {
                known
            } else {
                count(|c| &c.model)
            }
        })
    }
}

/// Whether an agent calls its tool that runs a command this: `Bash`, `run_shell_command`, `exec_command`.
fn runs_commands(tool: &str) -> bool {
    const TOOLS: [&str; 15] = [
        "bash",
        "exec",
        "execcommand",
        "executebash",
        "executecommand",
        "localshell",
        "powershell",
        "runcommand",
        "runcommands",
        "runinterminal",
        "runshellcommand",
        "runterminalcmd",
        "runterminalcommand",
        "shell",
        "shellcommand",
    ];
    let name = tool.replace('_', "").to_ascii_lowercase();
    TOOLS.contains(&name.as_str())
}

/// What the agent said of its own work.
#[derive(Default)]
pub(super) struct Turn {
    /// When it last began or was done, and which of both. Not every agent says so.
    told: Option<(u64, bool)>,
    /// The tools it waits for, and those that answered: the agent's hook and its session file both tell, one of them late.
    waits: HashSet<String>,
    done: HashSet<String>,
}

impl Turn {
    pub(super) fn follow(&mut self, row: &Value) {
        let t = row["t"].as_u64().unwrap_or_default();
        let id = row["id"].as_str().unwrap_or_default();
        let over = self.told.is_some_and(|(at, open)| !open && t <= at);
        match row["do"].as_str() {
            Some("turn") if self.told.is_none_or(|(at, _)| t >= at) => {
                self.told = Some((t, row["open"] == true));
                self.forget();
            }
            // What it still waited for was given up.
            Some("prompt") => self.forget(),
            Some("call") if !over && !id.is_empty() && !self.done.contains(id) => {
                self.waits.insert(id.to_owned());
            }
            Some("answer") => {
                self.waits.remove(id);
                self.done.insert(id.to_owned());
            }
            _ => {}
        }
    }

    fn forget(&mut self) {
        self.waits.clear();
        self.done.clear();
    }

    pub(super) fn working(&self) -> Option<bool> {
        if self.waits.is_empty() {
            self.told.map(|(_, open)| open)
        } else {
            Some(true)
        }
    }
}
