//! What commits added, for `smith scan --since` and `--history`. A key that a later commit removed is still in the
//! repository, so these read every commit rather than the files as they are now.

use crate::Fail;
use ls_core::ExitCode;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

/// The lines one commit added to one file.
#[derive(Default)]
pub struct Added {
    pub commit: String,
    /// From the top of the repository.
    pub path: String,
    pub text: Vec<u8>,
    /// The line number in the file of each line of `text`.
    pub lines: Vec<usize>,
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

fn answer(dir: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

/// The commits to read, as `git log` arguments: those after `since`, or all of them.
pub fn commits(dir: &Path, since: Option<&str>) -> Result<Vec<String>, Fail> {
    let shallow = answer(dir, &["rev-parse", "--is-shallow-repository"])
        .ok_or_else(|| fail("not a git repository"))?
        == "true";
    let hint = "this clone holds only the latest commits; fetch them all first (`git fetch --unshallow`, or `fetch-depth: 0` in actions/checkout)";
    if let Some(since) = since {
        let spec = format!("{since}^{{commit}}");
        let Some(id) = answer(
            dir,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &spec,
            ],
        ) else {
            return Err(fail(if shallow {
                format!("commit {since} is not here: {hint}")
            } else {
                format!("no commit {since} in this repository")
            }));
        };
        return Ok(vec!["HEAD".into(), format!("^{id}")]);
    }
    if shallow {
        return Err(fail(hint));
    }
    Ok(["--branches", "--remotes", "--tags", "HEAD"]
        .map(String::from)
        .to_vec())
}

/// Of `@@ -1,2 +3,4 @@`: how many parents it compares with, and the start and length of the new side. A merge has more
/// parents and one more `@` for each: `@@@ -1,2 -1,2 +3,4 @@@`.
fn hunk(line: &str) -> Option<(usize, usize, usize)> {
    let parents = line
        .bytes()
        .take_while(|b| *b == b'@')
        .count()
        .checked_sub(1)?;
    let new = line.split(' ').nth(parents + 1)?.strip_prefix('+')?;
    let (at, len) = new.split_once(',').unwrap_or((new, "1"));
    Some((parents, at.parse().ok()?, len.parse().ok()?))
}

/// Calls `each` with what every commit added, oldest first. `limit`: the most bytes kept of one file.
pub fn read(
    dir: &Path,
    commits: &[String],
    limit: usize,
    mut each: impl FnMut(Added),
) -> Result<(), Fail> {
    let mut git = Command::new("git")
        .arg("-C")
        .arg(dir)
        // Nothing in the user's git settings may change what is printed or run a program.
        .args([
            "-c",
            "core.quotePath=false",
            "log",
            "--reverse",
            "--format=%x00%H",
            "--no-show-signature",
        ])
        .args([
            "-p",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--find-renames",
        ])
        .args(["--src-prefix=a/", "--dst-prefix=b/", "--submodule=short"])
        // Of a merge, only what is in none of its parents: a key typed while solving a conflict is in no other commit.
        .args(["--cc", "--no-notes"])
        .args(commits)
        .arg("--")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| fail(format!("cannot run git: {e}")))?;
    let mut out = BufReader::new(
        git.stdout
            .take()
            .ok_or_else(|| fail("git gave no output"))?,
    );
    let mut now = Added::default();
    let (mut parents, mut at, mut left) = (1, 0, 0);
    let mut line = Vec::new();
    let mut flush = |now: &mut Added| {
        if !now.lines.is_empty() {
            each(Added {
                commit: now.commit.clone(),
                path: now.path.clone(),
                text: std::mem::take(&mut now.text),
                lines: std::mem::take(&mut now.lines),
            });
        }
    };
    loop {
        line.clear();
        if out
            .read_until(b'\n', &mut line)
            .map_err(|e| fail(e.to_string()))?
            == 0
        {
            break;
        }
        // The header of a hunk says how many lines follow, so a line that looks like a header is still content.
        if left > 0 {
            let marks = &line[..parents.min(line.len())];
            if marks.contains(&b'-') || marks.starts_with(b"\\") {
                continue;
            }
            if marks.iter().all(|m| *m == b'+') && now.text.len() <= limit {
                now.text.extend_from_slice(&line[parents..]);
                now.lines.push(at);
            }
            left -= 1;
            at += 1;
            continue;
        }
        match line.first() {
            Some(0) => {
                flush(&mut now);
                now.commit = String::from_utf8_lossy(&line[1..]).trim().to_owned();
            }
            Some(b'd') => flush(&mut now),
            Some(b'+') => {
                let name = String::from_utf8_lossy(&line);
                let name = name.trim_end_matches(['\n', '\t']);
                let name = name.strip_prefix("+++ ").unwrap_or(name).trim_matches('"');
                now.path = name.strip_prefix("b/").unwrap_or(name).to_owned();
            }
            Some(b'@') => {
                if let Some(h) = hunk(&String::from_utf8_lossy(&line)) {
                    (parents, at, left) = h;
                }
            }
            _ => {}
        }
    }
    flush(&mut now);
    let status = git.wait().map_err(|e| fail(e.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(fail("git could not read the commits"))
    }
}

#[cfg(test)]
mod tests {
    use super::hunk;

    #[test]
    fn hunk_headers() {
        assert_eq!(hunk("@@ -0,0 +1,3 @@\n"), Some((1, 1, 3)));
        assert_eq!(hunk("@@ -4 +5 @@ fn main() {\n"), Some((1, 5, 1)));
        assert_eq!(hunk("@@@ -1,2 -1,3 +7,4 @@@\n"), Some((2, 7, 4)));
        assert_eq!(hunk("@@ nonsense"), None);
    }
}
