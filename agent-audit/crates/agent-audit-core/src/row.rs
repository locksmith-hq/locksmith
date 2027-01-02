//! One line of a recording.
use serde::{Deserialize, Serialize};

/// One thing that happened, with who did it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// Nanoseconds since 1970, UTC.
    pub t: u64,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ppid: u32,
    /// The program was not started by the agent: it is here because it ran something the agent wrote.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub linked: bool,
    #[serde(flatten)]
    pub act: Act,
}

/// The sub-agent that made a call, and the one that the call starts. Ids and names only: what one was told to do is not
/// here, because a call can go to the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sub {
    /// The agent's own id for it. Empty for a call of the agent itself.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// What the agent calls it, mostly its kind.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// What the one is called that this call starts.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub starts: String,
}

impl Sub {
    pub(crate) fn is_none(&self) -> bool {
        *self == Self::default()
    }
}

/// How the recorder knows of a tool call. A hook has to be set up. The other two need nothing from the user or the agent.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    #[default]
    Hook,
    /// What the agent keeps of its session.
    Log,
    /// What went between the agent and its model.
    Model,
}

impl Source {
    // Serde gives a reference.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_hook(&self) -> bool {
        *self == Self::Hook
    }
}

fn is_zero<N: Default + PartialEq>(n: &N) -> bool {
    *n == N::default()
}

/// What is known of a secret in a temporary file. Never its value, nor anything made from that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Left {
    /// What the file it came from calls it, or else this one: `STRIPE_KEY`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Which kind of key it is, when its form says so: `github-token`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// The file it was copied from.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    /// Where it is in the file it came from, or else in this one, from 1. Not said of a file that is only known by its copy.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub line: u32,
}

/// What happened. Program output is never here. Of a conversation there is its name, how each
/// prompt begins and the last answer. What files and connections held is only in
/// [`Act::Content`], without its secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum Act {
    /// The first row: which agent this is and how it is being recorded.
    Recording {
        agent: String,
        platform: String,
        version: String,
        /// The folder it was started in, which is the project mostly. Empty when that is not known.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        folder: String,
        /// The computer's account it runs as. Empty when that is not known.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        user: String,
    },
    /// A program started another one.
    Start {
        child: u32,
    },
    /// The program file a process now runs.
    Program {
        path: String,
    },
    Args {
        args: Vec<String>,
    },
    /// The agent started this program for this tool call: it said so in the program's environment.
    ForCall {
        id: String,
    },
    End {
        code: i64,
        #[serde(default)]
        signal: u32,
    },
    Read {
        path: String,
    },
    /// After its [`Act::Read`]: the file has secrets in it. Or it was not read, because that was refused.
    SecretRead {
        path: String,
        /// The program that did it, by name.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        program: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        refused: bool,
        /// Who refused it, when that was not the system: Locksmith's own hook. `path` is then what it kept back, which
        /// may have no file ("the GitHub token").
        #[serde(default, skip_serializing_if = "String::is_empty")]
        by: String,
        /// The conversation in which that hook refused it, by the agent's own id.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        session: String,
        /// Only what was in it, or where that came from, says so: a temporary file, which has no name that tells of it and
        /// is mostly gone soon after.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        temporary: bool,
    },
    /// This temporary file has secrets in it, or had them when it was gone before anybody could look. Told once it was
    /// written, and again only when more is found in it.
    LeftSecrets {
        path: String,
        /// The program that did it, by name.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        program: String,
        secrets: Vec<Left>,
    },
    Create {
        path: String,
    },
    OpenWrite {
        path: String,
    },
    /// A file that was open for writing was closed.
    Saved {
        path: String,
        size: Option<u64>,
    },
    Delete {
        path: String,
    },
    Rename {
        from: String,
        path: String,
    },
    Mkdir {
        path: String,
    },
    Rmdir {
        path: String,
    },
    Link {
        path: String,
    },
    Symlink {
        path: String,
    },
    Mknod {
        path: String,
    },
    /// Permissions, owner or length changed.
    Change {
        path: String,
        what: Vec<String>,
    },
    Connect {
        to: String,
        proto: String,
        /// The name the address was looked up by.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
    },
    Send {
        to: String,
        proto: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
    },
    /// This program had secrets and then reached a site, and what it sent there could not be read: they may have been in it.
    /// See [`crate::maybe`].
    MaySend {
        to: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
        /// The files those are in.
        holds: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secrets: Vec<Left>,
    },
    /// What a file or one direction of a connection held, with secrets taken out.
    Content {
        /// `read`, `saved`, `sent` or `received`.
        of: String,
        /// The file, or the other side's name and address.
        name: String,
        bytes: u64,
        /// The beginning. Empty when it was encrypted and could not be read inside the program.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        text: String,
        /// The files whose secrets were in what was sent.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        holds: Vec<String>,
        /// The secrets that were in it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secrets: Vec<Left>,
        /// The file was changed again before the recorder could look at it, or so close to it that this may be its text
        /// after that.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        later: bool,
    },
    Listen {
        to: String,
        proto: String,
    },
    Bind {
        to: String,
        proto: String,
    },
    Lookup {
        name: String,
    },
    /// A signal sent to another process.
    Signal {
        target: u32,
        signal: u32,
    },
    /// What a program did with files of a folder, as numbers. One that goes through very many has only the first in rows of
    /// their own: an install writes a hundred thousand. The names of the others are packed in here.
    ManyFiles {
        path: String,
        /// Made or opened for writing.
        #[serde(default, skip_serializing_if = "is_zero")]
        files: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        deleted: u64,
        /// Renamed, saved, new folders and new permissions.
        #[serde(default, skip_serializing_if = "is_zero")]
        other: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        read: u64,
        /// See [`crate::listed`]. A file that very many programs read is named once in a recording.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        names: String,
    },
    /// A program the agent did not start opened a file the agent wrote.
    PickedUp {
        path: String,
        written_by: u32,
        program: String,
        followed: bool,
    },
    /// This program is the Locksmith app itself, by its signature. It looks for keys left in files, and those reads are not
    /// told as [`Act::SecretRead`].
    Ours {
        path: String,
    },
    /// This program of the agent works on this conversation from here on. The id is the agent's own: it is the same when the
    /// conversation goes on in another run, and a new one begins inside a run when the user asks for that.
    Session {
        agent: String,
        session: String,
    },
    /// What the agent calls a conversation, as its own list of them shows it. It can come long after the conversation
    /// began, change, and be told in the recording of another one. The newest counts.
    Title {
        agent: String,
        session: String,
        title: String,
    },
    /// The agent asked for a tool.
    Call {
        agent: String,
        session: String,
        id: String,
        tool: String,
        asks: Vec<String>,
        #[serde(default, skip_serializing_if = "Source::is_hook")]
        source: Source,
        #[serde(default, skip_serializing_if = "Sub::is_none")]
        sub: Sub,
    },
    /// The tool answered. `ok` is `None` when the agent does not say.
    Answer {
        agent: String,
        session: String,
        id: String,
        tool: String,
        ok: Option<bool>,
        bytes: u64,
        #[serde(default, skip_serializing_if = "Source::is_hook")]
        source: Source,
    },
    /// The person wrote to the agent: how long it is and how it begins. The words stay on this computer ([`Act::words`]).
    Prompt {
        agent: String,
        session: String,
        chars: u64,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        text: String,
        /// The agent's own program wrote it, such as to say that something in the background is done.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        automatic: bool,
    },
    /// What the agent answered at the end. The words stay on this computer ([`Act::words`]).
    Reply {
        agent: String,
        session: String,
        text: String,
    },
    /// The agent began to work on what the person asked, or is done with it and waits for the person. Only from agents that
    /// write that down.
    Turn {
        agent: String,
        session: String,
        open: bool,
    },
    /// Rows were lost here, because the computer was faster than the recorder.
    Gap {
        lost: u64,
    },
    /// The last row. A recording without one was cut off.
    Summary {
        rows: u64,
        lost: u64,
        still_running: u64,
    },
}

impl Act {
    /// What the person and the agent wrote to each other, which no server gets.
    pub fn words(&self) -> Option<&str> {
        match self {
            Act::Prompt { text, .. } | Act::Reply { text, .. } if !text.is_empty() => Some(text),
            _ => None,
        }
    }

    /// The file a row is about.
    pub fn path(&self) -> Option<&str> {
        match self {
            Act::Program { path }
            | Act::Read { path }
            | Act::SecretRead { path, .. }
            | Act::LeftSecrets { path, .. }
            | Act::Ours { path }
            | Act::Create { path }
            | Act::OpenWrite { path }
            | Act::Saved { path, .. }
            | Act::Delete { path }
            | Act::Rename { path, .. }
            | Act::Mkdir { path }
            | Act::Rmdir { path }
            | Act::Link { path }
            | Act::Symlink { path }
            | Act::Mknod { path }
            | Act::Change { path, .. }
            | Act::ManyFiles { path, .. }
            | Act::PickedUp { path, .. } => Some(path),
            _ => None,
        }
    }

    /// The row's name in the file (`open_write`).
    pub fn name(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v["do"].as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    /// Whether the row changes a file or a folder.
    pub fn changes_a_file(&self) -> bool {
        matches!(
            self,
            Act::Create { .. }
                | Act::OpenWrite { .. }
                | Act::Saved { .. }
                | Act::Delete { .. }
                | Act::Rename { .. }
                | Act::Mkdir { .. }
                | Act::Rmdir { .. }
                | Act::Link { .. }
                | Act::Symlink { .. }
                | Act::Mknod { .. }
                | Act::Change { .. }
        )
    }
}
