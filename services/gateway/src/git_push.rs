//! What a push does, read from the start of its body (roadmap docs/design/agent-approvals-part-2.md, A3): the
//! branches and tags it changes, and whether it may drop commits from one. A push that the agent's limits hold is
//! shown to a person with these, and an approval covers exactly them.
//!
//! The body of `git-receive-pack` is a list of pkt-lines (`<old> <new> <ref>`, the client's capabilities after a NUL),
//! a flush, the push options when the client uses them, and a pack. Only the start is read; it is kept and sent on
//! before the rest, unchanged. What can't be read is refused, never guessed.
//!
//! A push says that it is forced to nobody. That it only adds commits is proven from the pack: the commits in it are
//! hashed, and the new one must lead back to the old one through them. A push that can't be proven to add only (the
//! commits are already on the server, or the pack starts with more than is read here) counts as one that may drop
//! commits.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use axum::body::BodyDataStream;
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt as _;
use serde::Serialize;

/// Most bytes of ref updates and push options read.
const MAX_COMMANDS: usize = 1024 * 1024;
/// Most bytes of the pack read to find its commits, which come first.
const MAX_PACK_START: usize = 4 * 1024 * 1024;
/// Most bytes its objects may take once inflated, all together.
const MAX_INFLATED: u64 = 32 * 1024 * 1024;
/// Most branches and tags sent in a preview (the control plane's limit), and most push options.
const MAX_SHOWN: usize = 20;

/// Why a push can't be read. Fixed words for the logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// The body ended early, or could not be received.
    Cut,
    /// Not the pkt-lines of a push.
    Malformed,
    TooLarge,
    /// A signed push: what it changes is inside the certificate.
    Signed,
}

impl Unreadable {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cut => "push_cut_short",
            Self::Malformed => "push_malformed",
            Self::TooLarge => "push_too_large",
            Self::Signed => "push_signed",
        }
    }
}

/// What a push does to a branch or tag. In the order a person is shown them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Delete,
    /// It may drop commits.
    Force,
    /// It adds commits only.
    Update,
    Create,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub name: String,
    /// `None`: it is new.
    pub old: Option<String>,
    /// `None`: it is removed.
    pub new: Option<String>,
    pub change: Change,
}

/// A push as its first bytes describe it.
#[derive(Debug, Default)]
pub struct Push {
    pub updates: Vec<Update>,
    pub options: Vec<String>,
    /// The client reads how each ref went.
    report: bool,
    /// The client reads messages beside the answer.
    side_band: bool,
}

impl Push {
    /// It changes nothing: the empty request Git sends first to see that a large push is let in.
    pub fn is_probe(&self) -> bool {
        self.updates.is_empty()
    }

    /// It removes a branch or tag, or may drop commits from one.
    pub fn deletes(&self) -> bool {
        self.updates
            .iter()
            .any(|u| matches!(u.change, Change::Delete | Change::Force))
    }

    /// The hash an approval of this push to `host`/`repo` covers: every update and option, in order.
    pub fn sha256(&self, host: &str, repo: &str) -> String {
        let count = self.updates.len().to_string();
        let mut parts: Vec<&[u8]> = vec![host.as_bytes(), repo.as_bytes(), count.as_bytes()];
        for u in &self.updates {
            for p in [
                u.old.as_deref().unwrap_or(""),
                u.new.as_deref().unwrap_or(""),
                &u.name,
            ] {
                parts.push(p.as_bytes());
            }
        }
        parts.extend(self.options.iter().map(|o| o.as_bytes()));
        crate::approvals::digest(b"locksmith.git-push.v1", parts)
    }

    /// What the person deciding sees (the control plane's `HeldAction`), what removes something first.
    pub fn preview(&self) -> serde_json::Value {
        use crate::approvals::shown_name;
        let mut updates: Vec<&Update> = self.updates.iter().collect();
        updates.sort_by_key(|u| u.change);
        let shown: Vec<_> = updates
            .iter()
            .take(MAX_SHOWN)
            .map(|u| {
                let mut one = serde_json::json!({"ref": shown_name(&u.name), "change": u.change});
                if let Some(old) = &u.old {
                    one["old"] = old.as_str().into();
                }
                if let Some(new) = &u.new {
                    one["new"] = new.as_str().into();
                }
                one
            })
            .collect();
        let mut options: Vec<String> = self.options.iter().map(|o| shown_name(o)).collect();
        if options.len() > MAX_SHOWN {
            let more = options.len() - (MAX_SHOWN - 1);
            options.truncate(MAX_SHOWN - 1);
            options.push(format!("and {more} more"));
        }
        serde_json::json!({
            "kind": "git_push",
            "updates": shown,
            "more": updates.len() - shown.len(),
            "options": options,
        })
    }

    /// The answer that Git shows the person at the agent as a refusal of every ref, with `line` as the server's words.
    /// `None` when the client reads no such answer.
    pub fn refusal(&self, line: &str) -> Option<Vec<u8>> {
        if !self.report {
            return None;
        }
        let mut report = Vec::new();
        pkt(&mut report, b"unpack ok\n");
        for u in &self.updates {
            // Beside the server's words the reason is short; alone it says it all.
            let why = if self.side_band {
                "needs approval"
            } else {
                line
            };
            pkt(&mut report, format!("ng {} {why}\n", u.name).as_bytes());
        }
        report.extend_from_slice(b"0000");
        if !self.side_band {
            return Some(report);
        }
        let mut out = Vec::new();
        band(&mut out, 2, format!("{line}\n").as_bytes());
        band(&mut out, 1, &report);
        out.extend_from_slice(b"0000");
        Some(out)
    }
}

/// Longest payload of one pkt-line sent: what every client takes.
const MAX_PKT: usize = 995;

fn pkt(out: &mut Vec<u8>, line: &[u8]) {
    out.extend_from_slice(format!("{:04x}", line.len() + 4).as_bytes());
    out.extend_from_slice(line);
}

/// `data` on a side band, in as many pkt-lines as it takes.
fn band(out: &mut Vec<u8>, number: u8, data: &[u8]) {
    for chunk in data.chunks(MAX_PKT) {
        let mut line = vec![number];
        line.extend_from_slice(chunk);
        pkt(out, &line);
    }
}

/// The body of a push whose start was read.
pub struct Body {
    start: BytesMut,
    rest: BodyDataStream,
}

impl Body {
    /// The whole body, as it came.
    pub fn into_stream(
        self,
    ) -> impl futures_util::Stream<Item = Result<Bytes, axum::Error>> + Send {
        futures_util::stream::iter([Ok(self.start.freeze())]).chain(self.rest)
    }

    /// Receive and drop the rest, so that the client gets to read the answer.
    pub async fn drain(mut self) {
        while let Some(Ok(_)) = self.rest.next().await {}
    }

    /// Receive until `n` bytes are here; `false` when the body ends before.
    async fn fill(&mut self, n: usize) -> Result<bool, Unreadable> {
        while self.start.len() < n {
            match self.rest.next().await {
                Some(Ok(chunk)) => self.start.extend_from_slice(&chunk),
                Some(Err(_)) => return Err(Unreadable::Cut),
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    /// The pkt-line at `at`, moving past it; `None` for a flush.
    async fn line(&mut self, at: &mut usize) -> Result<Option<Vec<u8>>, Unreadable> {
        if !self.fill(*at + 4).await? {
            return Err(Unreadable::Cut);
        }
        let digits = &self.start[*at..*at + 4];
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(Unreadable::Malformed);
        }
        let len = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| usize::from_str_radix(d, 16).ok())
            .ok_or(Unreadable::Malformed)?;
        if len == 0 {
            *at += 4;
            return Ok(None);
        }
        // 1 to 3 are marks of another protocol version, 4 an empty line; a push has neither.
        if len <= 4 {
            return Err(Unreadable::Malformed);
        }
        if *at + len > MAX_COMMANDS {
            return Err(Unreadable::TooLarge);
        }
        if !self.fill(*at + len).await? {
            return Err(Unreadable::Cut);
        }
        let line = self.start[*at + 4..*at + len].to_vec();
        *at += len;
        Ok(Some(line))
    }
}

/// A commit's name: 40 hexadecimal digits, or 64 in a SHA-256 repository. All zeros stand for none.
fn commit(s: &str) -> Result<Option<String>, Unreadable> {
    if !matches!(s.len(), 40 | 64) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Unreadable::Malformed);
    }
    Ok((!s.bytes().all(|b| b == b'0')).then(|| s.to_ascii_lowercase()))
}

/// Read what a push does from the start of `body`.
pub async fn read(body: axum::body::Body) -> Result<(Push, Body), Unreadable> {
    let mut body = Body {
        start: BytesMut::new(),
        rest: body.into_data_stream(),
    };
    let mut at = 0;
    let mut push = Push::default();
    let mut with_options = false;
    while let Some(line) = body.line(&mut at).await? {
        let line = String::from_utf8(line).map_err(|_| Unreadable::Malformed)?;
        let (command, capabilities) = match line.split_once('\0') {
            Some((command, c)) => (command, c),
            None => (line.as_str(), ""),
        };
        for c in capabilities.split_ascii_whitespace() {
            // Git reads a capability with or without a value (`push-options=x`), and so does this.
            match c.split_once('=').map_or(c, |(name, _)| name) {
                "report-status" | "report-status-v2" => push.report = true,
                "side-band" | "side-band-64k" => push.side_band = true,
                "push-options" => with_options = true,
                _ => {}
            }
        }
        let command = command.strip_suffix('\n').unwrap_or(command);
        if command.starts_with("push-cert") {
            return Err(Unreadable::Signed);
        }
        // Where the history of a shallow clone ends: changes no ref.
        if let Some(at) = command.strip_prefix("shallow ") {
            commit(at)?;
            continue;
        }
        let mut words = command.splitn(3, ' ');
        let (Some(old), Some(new), Some(name)) = (words.next(), words.next(), words.next()) else {
            return Err(Unreadable::Malformed);
        };
        if name.is_empty() || name.chars().any(|c| c.is_control() || c == ' ') {
            return Err(Unreadable::Malformed);
        }
        let (old, new) = (commit(old)?, commit(new)?);
        push.updates.push(Update {
            name: name.to_owned(),
            change: match (&old, &new) {
                (_, None) => Change::Delete,
                (None, Some(_)) => Change::Create,
                (Some(_), Some(_)) => Change::Force,
            },
            old,
            new,
        });
    }
    if with_options {
        while let Some(line) = body.line(&mut at).await? {
            let line = String::from_utf8(line).map_err(|_| Unreadable::Malformed)?;
            let option = line.strip_suffix('\n').unwrap_or(&line);
            if option.chars().any(char::is_control) {
                return Err(Unreadable::Malformed);
            }
            push.options.push(option.to_owned());
        }
    }
    // The pack comes next, or nothing after deletes alone. Anything else is something this reading missed, which the
    // server might act on.
    let packed = body.fill(at + 4).await?;
    if !(body.start.len() == at || packed && body.start[at..].starts_with(b"PACK")) {
        return Err(Unreadable::Malformed);
    }
    if push.updates.iter().any(|u| u.change == Change::Force) {
        body.fill(at + MAX_PACK_START).await?;
        let end = body.start.len().min(at + MAX_PACK_START);
        let parents = commits(&body.start[at..end]);
        for u in &mut push.updates {
            if let (Some(old), Some(new)) = (&u.old, &u.new)
                && follows(&parents, new, old)
            {
                u.change = Change::Update;
            }
        }
    }
    Ok((push, body))
}

/// Whether `new` leads back to `old` through the commits of the pack.
fn follows(parents: &HashMap<String, Vec<String>>, new: &str, old: &str) -> bool {
    let (mut next, mut seen) = (vec![new], HashSet::new());
    while let Some(at) = next.pop() {
        if at == old {
            return true;
        }
        if seen.insert(at)
            && let Some(p) = parents.get(at)
        {
            next.extend(p.iter().map(String::as_str));
        }
    }
    false
}

/// The commits at the start of a pack with their parents, each named by the hash of what it says, so that nothing
/// about them is taken on trust. Commits stored as a difference from another are left out.
fn commits(pack: &[u8]) -> HashMap<String, Vec<String>> {
    let mut found = HashMap::new();
    let Some(mut left) = pack
        .strip_prefix(b"PACK\0\0\0\x02")
        .and_then(|p| p.get(4..))
    else {
        return found;
    };
    let mut inflated = 0;
    // An object starts with its kind and size, 7 bits of the size to a byte after the first.
    while let Some((&first, mut data)) = left.split_first() {
        let mut more = first & 0x80 != 0;
        while more {
            let Some((&b, tail)) = data.split_first() else {
                return found;
            };
            more = b & 0x80 != 0;
            data = tail;
        }
        let kind = (first >> 4) & 7;
        match kind {
            // A commit, a tag.
            1 | 4 => {}
            // A difference from an object further back: how far, then the data.
            6 => {
                let Some(end) = data.iter().position(|b| b & 0x80 == 0) else {
                    return found;
                };
                data = &data[end + 1..];
            }
            // A difference from an object by name.
            7 => {
                let Some(tail) = data.get(20..) else {
                    return found;
                };
                data = tail;
            }
            // Trees and files: the commits are over.
            _ => return found,
        }
        let mut says = Vec::new();
        let mut z = flate2::bufread::ZlibDecoder::new(data);
        let budget = MAX_INFLATED - inflated;
        match z.by_ref().take(budget).read_to_end(&mut says) {
            Ok(n) if (n as u64) < budget => inflated += n as u64,
            _ => return found,
        }
        left = z.into_inner();
        if kind == 1 {
            let mut named = format!("commit {}\0", says.len()).into_bytes();
            named.extend_from_slice(&says);
            let id = digest(&SHA1_FOR_LEGACY_USE_ONLY, &named);
            let id = id.as_ref().iter().map(|b| format!("{b:02x}")).collect();
            found.insert(id, parents(&says));
        }
    }
    found
}

/// The parents a commit names: the lines right after its tree.
fn parents(says: &[u8]) -> Vec<String> {
    says.split(|b| *b == b'\n')
        .skip(1)
        .map_while(|line| line.strip_prefix(b"parent "))
        .filter_map(|id| String::from_utf8(id.to_vec()).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const NONE: &str = "0000000000000000000000000000000000000000";

    fn lines(lines: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in lines {
            pkt(&mut out, l.as_bytes());
        }
        out.extend_from_slice(b"0000");
        out
    }

    /// Reads `body` one byte at a time, as a slow client sends it.
    async fn read_bytes(body: &[u8]) -> Result<Push, Unreadable> {
        let chunks: Vec<Result<Bytes, std::io::Error>> =
            body.iter().map(|b| Ok(Bytes::from(vec![*b]))).collect();
        let stream = axum::body::Body::from_stream(futures_util::stream::iter(chunks));
        let (push, kept) = read(stream).await?;
        let sent: Vec<Bytes> = kept.into_stream().map(Result::unwrap).collect().await;
        assert_eq!(sent.concat(), body, "the push goes on as it came");
        Ok(push)
    }

    /// A pack of these commits, each `(parent, message)`, and their names.
    fn pack(commits: &[(Option<&str>, &str)]) -> (Vec<u8>, Vec<String>) {
        use std::io::Write as _;
        let mut out = b"PACK\0\0\0\x02\0\0\0\x09".to_vec();
        let mut names = Vec::new();
        for (parent, message) in commits {
            let parent = parent.map_or(String::new(), |p| format!("parent {p}\n"));
            let says = format!("tree {A}\n{parent}author x\n\n{message}\nparent {B}\n");
            let id = digest(
                &SHA1_FOR_LEGACY_USE_ONLY,
                format!("commit {}\0{says}", says.len()).as_bytes(),
            );
            names.push(id.as_ref().iter().map(|b| format!("{b:02x}")).collect());
            out.extend_from_slice(&[0x90 | (says.len() & 15) as u8, (says.len() >> 4) as u8]);
            let mut z = flate2::write::ZlibEncoder::new(&mut out, Default::default());
            z.write_all(says.as_bytes()).unwrap();
            z.finish().unwrap();
        }
        // A file: the commits are over.
        out.push(0x30);
        (out, names)
    }

    #[tokio::test]
    async fn what_a_push_changes_is_read_from_its_start() {
        let mut body = lines(&[
            &format!("shallow {B}"),
            &format!(
                "{A} {B} refs/heads/main\0 report-status-v2 side-band-64k push-options agent=git/2\n"
            ),
            &format!("{NONE} {B} refs/heads/new"),
            &format!("{A} {NONE} refs/heads/old"),
        ]);
        body.extend(lines(&["ci.skip"]));
        let push = read_bytes(&body).await.unwrap();
        let changes: Vec<_> = push
            .updates
            .iter()
            .map(|u| (u.name.as_str(), u.change))
            .collect();
        assert_eq!(
            changes,
            [
                ("refs/heads/main", Change::Force),
                ("refs/heads/new", Change::Create),
                ("refs/heads/old", Change::Delete),
            ]
        );
        assert_eq!(push.options, ["ci.skip"]);
        assert!(push.deletes() && !push.is_probe());
        let shown = push.preview();
        assert_eq!(shown["updates"][0]["ref"], "refs/heads/old");
        assert_eq!(shown["updates"][0]["change"], "delete");
        assert_eq!(shown["updates"][0].get("new"), None);
        assert_eq!(shown["options"][0], "ci.skip");

        // Another ref, commit, option or repository is another push.
        let hash = push.sha256("github.com", "acme/widgets");
        assert_ne!(hash, push.sha256("github.com", "acme/tools"));
        let mut other = push;
        other.options = vec!["ci.skip=1".into()];
        assert_ne!(hash, other.sha256("github.com", "acme/widgets"));

        assert!(read_bytes(b"0000").await.unwrap().is_probe());

        // Git takes the capability with a value too.
        let first = format!("{NONE} {B} refs/heads/new\0report-status push-options=x");
        let mut body = lines(&[&first]);
        body.extend(lines(&["ci.skip"]));
        body.extend(pack(&[]).0);
        assert_eq!(read_bytes(&body).await.unwrap().options, ["ci.skip"]);
    }

    #[tokio::test]
    async fn a_push_that_cant_be_read_is_not_guessed() {
        let long = "x".repeat(60_000);
        let many: Vec<String> = (0..20)
            .map(|i| format!("{NONE} {A} refs/heads/{i}{long}"))
            .collect();
        let create = format!("{NONE} {B} refs/heads/new\0report-status");
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for (body, why) in [
            (b"".to_vec(), Unreadable::Cut),
            (b"00".to_vec(), Unreadable::Cut),
            (b"0032aaaa".to_vec(), Unreadable::Cut),
            (b"+032".to_vec(), Unreadable::Malformed),
            (b"0001".to_vec(), Unreadable::Malformed),
            (b"0004".to_vec(), Unreadable::Malformed),
            (lines(&["push-cert\0report-status"]), Unreadable::Signed),
            (lines(&[&format!("{A} {B}")]), Unreadable::Malformed),
            (lines(&["a b refs/heads/x"]), Unreadable::Malformed),
            (lines(&[&format!("{A} {B} a\nb")]), Unreadable::Malformed),
            (lines(&many), Unreadable::TooLarge),
            // Options nothing announced, and what is neither a pack nor the end.
            (
                [lines(&[&create]), lines(&["ci.skip"])].concat(),
                Unreadable::Malformed,
            ),
            (
                [lines(&[&create]), b"PA".to_vec()].concat(),
                Unreadable::Malformed,
            ),
        ] {
            assert_eq!(
                read_bytes(&body).await.unwrap_err(),
                why,
                "{}",
                why.as_str()
            );
        }
    }

    #[tokio::test]
    async fn only_a_push_proven_to_add_commits_is_an_update() {
        let (_, first) = pack(&[(Some(A), "one")]);
        let (both, names) = pack(&[(Some(A), "one"), (Some(&first[0]), "two")]);
        for (old, new, pack, change) in [
            (A, names[1].as_str(), &both, Change::Update),
            (A, names[0].as_str(), &both, Change::Update),
            // `B` is named as a parent only in the message.
            (B, names[1].as_str(), &both, Change::Force),
            // The commit is not in the pack, or there is none.
            (A, B, &both, Change::Force),
            (A, names[1].as_str(), &Vec::new(), Change::Force),
            // The pack is cut inside the second commit.
            (
                A,
                names[1].as_str(),
                &both[..both.len() / 2].to_vec(),
                Change::Force,
            ),
        ] {
            let mut body = lines(&[&format!("{old} {new} refs/heads/main\0report-status")]);
            body.extend_from_slice(pack);
            let push = read_bytes(&body).await.unwrap();
            assert_eq!(push.updates[0].change, change, "{old} {new}");
        }
    }

    #[tokio::test]
    async fn a_refusal_is_written_as_git_reads_it() {
        let command =
            |capabilities: &str| lines(&[&format!("{NONE} {A} refs/heads/x\0{capabilities}")]);
        let plain = read_bytes(&command("report-status")).await.unwrap();
        assert_eq!(
            plain.refusal("no").unwrap(),
            b"000eunpack ok\n0017ng refs/heads/x no\n0000"
        );
        let banded = read_bytes(&command("report-status side-band-64k"))
            .await
            .unwrap();
        let answer = String::from_utf8(banded.refusal("waits").unwrap()).unwrap();
        assert!(answer.starts_with("000b\u{2}waits\n"), "{answer:?}");
        assert!(answer.ends_with("needs approval\n00000000"), "{answer:?}");
        assert_eq!(read_bytes(&command("")).await.unwrap().refusal("no"), None);
    }
}
