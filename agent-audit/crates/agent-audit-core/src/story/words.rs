//! The words of a command, and what they say of it.

/// What a command line and the words of a call have in common, however a shell needed them quoted.
pub(super) fn unquoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for w in s
        .replace(['"', '\'', '`', '\\', '^'], "")
        .split_whitespace()
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}

/// A command as a person writes it: `git status` for `"C:\Program Files\Git\bin\git.exe" status`, and `npm test` for the
/// program of Node that npm is. Windows tells of programs in this way, and some agents there give their shell the command
/// where nobody sees it, so only what the shell then starts has the words.
pub(super) fn as_written(command: &str) -> Option<String> {
    let all = slashes(command).replace('"', "");
    let (program, rest) = if all.get(1..3) == Some(":/") {
        all.split_at(all.find(".exe")? + 4)
    } else {
        all.split_at(all.find(' ')?)
    };
    let name = program.rsplit('/').next()?.trim_end_matches(".exe");
    for tool in ["npm", "npx"] {
        if let ("node", Some((_, more))) = (name, rest.split_once(&format!("/{tool}-cli.js"))) {
            return Some(unquoted(&format!("{tool}{more}")));
        }
    }
    Some(unquoted(&format!("{name}{rest}")))
}

pub(super) fn without_exe(words: &str) -> Option<String> {
    let (program, rest) = words.split_at(words.find(' ').unwrap_or(words.len()));
    let at = program.len().checked_sub(4)?;
    let exe = program.get(at..)?.eq_ignore_ascii_case(".exe");
    exe.then(|| format!("{}{rest}", &program[..at]))
}

/// Whether these words are in the command as whole words: `ls` is not in `npm run tools`.
fn has_words(command: &str, words: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
    let (first, last) = (words.starts_with(part), words.ends_with(part));
    command.match_indices(words).any(|(i, _)| {
        let before = command[..i].chars().next_back();
        let after = command[i + words.len()..].chars().next();
        !(first && before.is_some_and(part))
            && !(last && after.is_some_and(|c| part(c) || c == '/'))
    })
}

/// Looks for the words of a call in a command.
pub(super) fn in_command(command: &str) -> impl Fn(&str) -> bool + use<> {
    let (given, written) = (unquoted(command), as_written(command));
    move |words| {
        // On Windows a person may write `curl.exe` or `curl`.
        let bare = || without_exe(words).unwrap_or_else(|| words.to_owned());
        has_words(&given, words) || written.as_ref().is_some_and(|w| has_words(w, &bare()))
    }
}

/// What a call asks, as [`in_command`] looks for it.
pub(super) fn words_of(ask: &str) -> Option<String> {
    // In brackets is what only describes the call.
    let words = unquoted(ask.trim().trim_end_matches('…'));
    (!ask.starts_with('(') && words.len() > 1).then_some(words)
}

/// Whether this command, or the name of this file, is what a call asks.
pub(crate) fn says(command: &str, ask: &str) -> bool {
    words_of(ask).is_some_and(|w| in_command(command)(&w))
}

/// Windows writes names with the other slash, and agents there with either.
pub(super) fn slashes(name: &str) -> String {
    name.replace('\\', "/")
}

/// Cline runs a script of its own for each hook, which is a program of Node on Windows.
pub(super) fn is_hook_script(command: &str) -> bool {
    let all = slashes(command);
    all.contains("/.cline/hooks/") || all.contains("/.clinerules/hooks/")
}

/// Whether a command line starts a shell. On Windows its name can have spaces: `C:\Program Files\Git\bin\bash.exe -c x`.
pub(super) fn is_shell(command: &str) -> bool {
    let all = slashes(command).replace('"', "").to_ascii_lowercase();
    let exe = all.get(1..3) == Some(":/");
    let end = all.find(if exe { ".exe" } else { " " });
    let name = all[..end.unwrap_or(all.len())].rsplit('/').next();
    let shells = [
        "sh",
        "bash",
        "dash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "bash.exe",
        "sh.exe",
    ];
    name.is_some_and(|n| shells.contains(&n))
}
