//! How one found key is taken out of its file. Only a change that cannot break the file is offered: a whole
//! `NAME=value` line goes, and a quoted value in JSON, TOML or YAML becomes empty. Any other place is left to the user.

use std::ops::Range;

const MASK: &str = "••••••••";

/// The key to move and the change that removes it. Offsets into the file's text.
#[derive(Debug, PartialEq, Eq)]
pub struct Place {
    /// A name for the secret, from the name it has in the file.
    pub name: String,
    pub value: Range<usize>,
    /// What is taken out of the text.
    pub cut: Range<usize>,
    /// The line as it is, with the value masked.
    pub before: String,
    /// What is left of it; none when the whole line goes.
    pub after: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    /// One `NAME=value` a line: `.env`, `.npmrc`, `.aws/credentials`.
    Lines,
    /// The same, run by a shell.
    Shell,
    Json,
    /// TOML or YAML.
    Quoted,
}

/// A shell reads this file when it starts.
pub fn is_shell(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    [
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".envrc",
    ]
    .contains(&name)
}

fn format(path: &str) -> Option<Format> {
    if is_shell(path) {
        return Some(Format::Shell);
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.starts_with(".env")
        || name.ends_with(".env")
        || name == ".npmrc"
        || path.ends_with(".aws/credentials")
    {
        return Some(Format::Lines);
    }
    match name.rsplit_once('.')?.1 {
        "json" => Some(Format::Json),
        "toml" | "yaml" | "yml" => Some(Format::Quoted),
        _ => None,
    }
}

/// `authToken`, `//registry.npmjs.org/:_authToken` and `auth-token` all become `AUTH_TOKEN`.
fn variable(key: &str) -> String {
    let last = key.rsplit(['/', ':', '.']).next().unwrap_or(key);
    let mut out = String::new();
    let mut small = false;
    for c in last.chars() {
        if c.is_ascii_alphanumeric() {
            if small && c.is_ascii_uppercase() {
                out.push('_');
            }
            out.push(c.to_ascii_uppercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
        small = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    out.trim_end_matches('_').to_owned()
}

/// The part of `whole` to move for a key found at `hit`: all of it, so nothing is lost, but for the scheme of an
/// `Authorization` value, which is no part of the key.
fn value(text: &str, whole: Range<usize>, hit: &Range<usize>) -> Range<usize> {
    let scheme = text[whole.start..hit.start].trim_end();
    if hit.end == whole.end
        && ["bearer", "token", "basic"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        hit.clone()
    } else {
        whole
    }
}

/// Where the key at `hit` can be taken out of `text`, the content of `path`.
pub fn place(path: &str, text: &str, hit: &Range<usize>) -> Option<Place> {
    let start = text[..hit.start].rfind('\n').map_or(0, |i| i + 1);
    let end = text[start..].find('\n').map_or(text.len(), |i| start + i);
    if hit.end > end {
        return None;
    }
    match format(path)? {
        Format::Json => quoted(text, start..end, hit, true),
        Format::Quoted => quoted(text, start..end, hit, false),
        f => assignment(text, start..end, hit, f == Format::Shell),
    }
}

fn assignment(text: &str, at: Range<usize>, hit: &Range<usize>, shell: bool) -> Option<Place> {
    let line = text[at.clone()].trim_end_matches('\r');
    // A line that goes on, or that may be the only one of a shell's `if`, cannot just go.
    if line.ends_with('\\')
        || text[..at.start]
            .trim_end_matches(['\n', '\r'])
            .ends_with('\\')
        || (shell && line.starts_with([' ', '\t']))
    {
        return None;
    }
    // A line switched off by a `#` holds the key all the same.
    let body = line.trim_start_matches(['#', ' ', '\t']);
    let body = body.strip_prefix("export ").unwrap_or(body).trim_start();
    let (key, rest) = body.split_once('=')?;
    let key = key.trim_end();
    if key.is_empty() || key.contains(char::is_whitespace) || key.contains(['"', '\'', '$', '(']) {
        return None;
    }
    let raw = rest.trim_start();
    let from = at.start + (line.len() - raw.len());
    let quote = raw.chars().next().filter(|c| matches!(c, '"' | '\''));
    let (whole, tail) = match quote {
        Some(q) => {
            let inner = raw[1..].find(q)?;
            (from + 1..from + 1 + inner, &raw[inner + 2..])
        }
        None => {
            let len = raw.find(char::is_whitespace).unwrap_or(raw.len());
            (from..from + len, &raw[len..])
        }
    };
    let v = &text[whole.clone()];
    // Text the reader of the file would change first is not the key's own.
    let read_as_is = quote == Some('\'')
        || !(v.contains(['$', '`', '\\'])
            || (quote.is_none() && v.contains(['"', '\'']))
            || (shell && quote.is_none() && v.contains([';', '&', '|', '<', '>', '(', ')'])));
    let tail_is_comment = tail.trim().is_empty() || tail.trim_start().starts_with('#');
    if !read_as_is || !tail_is_comment || !(whole.start <= hit.start && hit.end <= whole.end) {
        return None;
    }
    let before = format!("{}{MASK}", &text[at.start..whole.start]);
    let next = (at.end + 1).min(text.len());
    Some(Place {
        name: variable(key),
        value: value(text, whole, hit),
        cut: at.start..next,
        before: match quote {
            Some(q) => format!("{before}{q}"),
            None => before,
        },
        after: None,
    })
}

/// The quoted strings of a line, without their quotes.
fn strings(line: &str, json: bool) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut open: Option<(usize, u8)> = None;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        match open {
            _ if escaped => escaped = false,
            Some((_, b'"')) if b == b'\\' => escaped = true,
            Some((from, q)) if b == q => {
                out.push(from..i);
                open = None;
            }
            None if b == b'"' || (b == b'\'' && !json) => open = Some((i + 1, b)),
            _ => {}
        }
    }
    out
}

fn quoted(text: &str, at: Range<usize>, hit: &Range<usize>, json: bool) -> Option<Place> {
    let line = &text[at.clone()];
    let hit_in = hit.start - at.start..hit.end - at.start;
    let all = strings(line, json);
    let i = all
        .iter()
        .position(|s| s.start <= hit_in.start && hit_in.end <= s.end)?;
    let whole = all[i].clone();
    if line[whole.clone()].contains('\\') {
        return None;
    }
    // Only a value with a name of its own: an item of a list may be needed for the ones after it.
    let left = line[..whole.start - 1].trim_end();
    let left = left
        .strip_suffix(':')
        .or_else(|| left.strip_suffix('=').filter(|_| !json))?;
    let left = left.trim_end();
    let key = match i.checked_sub(1).map(|k| &all[k]) {
        Some(k) if k.end + 1 == left.len() => k.start - 1..left.len(),
        _ if json => return None,
        _ => {
            let from = left.rfind([' ', '\t', '{', ',']).map_or(0, |i| i + 1);
            from..left.len()
        }
    };
    let right = line[whole.end + 1..].trim_start();
    if key.is_empty() || !(right.is_empty() || right.starts_with([',', '}', ']', '#'])) {
        return None;
    }
    let value = value(text, at.start + whole.start..at.start + whole.end, hit);
    let kept = &text[at.start + whole.start..value.start];
    let quote = &line[whole.end..=whole.end];
    let named = &line[key.start..whole.start];
    Some(Place {
        name: variable(line[key].trim_matches(['"', '\''])),
        cut: value.clone(),
        value,
        before: format!("{named}{kept}{MASK}{quote}"),
        after: Some(format!("{named}{kept}{quote}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "Zt7kQ2mLw9Rb4XcV";

    /// The place of [`KEY`] in `text`, and the text without it.
    fn cut(path: &str, text: &str) -> Option<(String, String, String)> {
        let from = text.find(KEY).unwrap();
        let p = place(path, text, &(from..from + KEY.len()))?;
        assert!(!p.before.contains(KEY) && p.before.contains(MASK));
        let left = format!("{}{}", &text[..p.cut.start], &text[p.cut.end..]);
        assert!(!left.contains(KEY));
        Some((p.name, text[p.value].to_owned(), left))
    }

    #[test]
    fn a_line_that_only_sets_the_key_goes() {
        for (path, line, name) in [
            ("a/.env", format!("STRIPE_KEY={KEY}"), "STRIPE_KEY"),
            (
                "a/.env.local",
                format!("STRIPE_KEY=\"{KEY}\" # live"),
                "STRIPE_KEY",
            ),
            ("a/.env", format!("# OLD_KEY={KEY}"), "OLD_KEY"),
            (".zshrc", format!("export GH_TOKEN='{KEY}'"), "GH_TOKEN"),
            (
                ".npmrc",
                format!("//registry.npmjs.org/:_authToken={KEY}"),
                "AUTH_TOKEN",
            ),
            (
                ".aws/credentials",
                format!("aws_secret_access_key = {KEY}"),
                "AWS_SECRET_ACCESS_KEY",
            ),
        ] {
            for end in ["\n", "\r\n"] {
                let text = format!("A=1{end}{line}{end}B=2{end}");
                let (n, value, left) = cut(path, &text).expect(&line);
                assert_eq!((n.as_str(), value.as_str()), (name, KEY), "{line}");
                assert_eq!(left, format!("A=1{end}B=2{end}"), "{line}");
            }
        }
        // The last line, with no line break after it.
        assert_eq!(cut(".env", &format!("A=1\nK={KEY}")).unwrap().2, "A=1\n");
    }

    #[test]
    fn a_connection_string_moves_whole_and_a_scheme_stays_out() {
        let url = format!("postgres://app:{KEY}@db.internal/app?a=1&b=2");
        assert_eq!(
            cut(".env", &format!("DATABASE_URL={url}\n")).unwrap().1,
            url
        );
        assert_eq!(
            cut(".env", &format!("AUTH=\"Bearer {KEY}\"\n")).unwrap().1,
            KEY
        );
        assert_eq!(
            cut(".env", &format!("K=prefix-{KEY}\n")).unwrap().1,
            format!("prefix-{KEY}")
        );
    }

    #[test]
    fn a_quoted_value_becomes_empty_and_the_file_stays_valid() {
        let text = format!(r#"{{"env": {{"apiKey": "{KEY}", "B": "2"}}, "c": 3}}"#);
        let (name, value, left) = cut(".mcp.json", &text).unwrap();
        assert_eq!((name.as_str(), value.as_str()), ("API_KEY", KEY));
        let left: serde_json::Value = serde_json::from_str(&left).unwrap();
        assert_eq!(left["env"]["apiKey"], "");
        assert_eq!(left["env"]["B"], "2");
        let header = format!("  \"Authorization\": \"Bearer {KEY}\"\n");
        let (name, value, left) = cut("mcp.json", &header).unwrap();
        assert_eq!((name.as_str(), value.as_str()), ("AUTHORIZATION", KEY));
        assert_eq!(left, "  \"Authorization\": \"Bearer \"\n");
        let toml = format!("env = {{ TOKEN = '{KEY}' }}\n");
        assert_eq!(
            cut("config.toml", &toml).unwrap().2,
            "env = { TOKEN = '' }\n"
        );
        let yaml = format!("api_key: \"{KEY}\"\n");
        assert_eq!(cut("a.yaml", &yaml).unwrap().2, "api_key: \"\"\n");
    }

    #[test]
    fn a_change_that_could_break_the_file_is_not_offered() {
        for (path, text) in [
            (".zshrc", format!("if x; then\n  export K={KEY}\nfi\n")),
            (".zshrc", format!("export K={KEY}; run\n")),
            (
                ".zshrc",
                format!("curl -H \"Authorization: Bearer {KEY}\" x\n"),
            ),
            (".zshrc", format!("export K={KEY} J=1\n")),
            (".zshrc", format!("run \\\nK={KEY}\n")),
            (".env", format!("K={KEY}\\\nmore\n")),
            (".env", format!("K=\"{KEY}$HOME\"\n")),
            (".env", format!("K=\"{KEY}\n")),
            (".env", format!("K=a{KEY}\"b\"\n")),
            (".env", format!("{KEY}\n")),
            (".mcp.json", format!("[\"--token\", \"{KEY}\"]\n")),
            (".mcp.json", format!("{{\"a\": \"x\\n{KEY}\"}}\n")),
            ("a.yml", format!("token: {KEY}\n")),
            ("a.toml", format!("k = \"\"\"{KEY}\"\"\"\n")),
            ("server.pem", format!("{KEY}\n")),
        ] {
            assert_eq!(cut(path, &text), None, "{text}");
        }
        // A key over several lines.
        let text = "K=\"-----BEGIN\nabc\"\n";
        assert_eq!(place(".env", text, &(3..text.len() - 2)), None);
    }
}
