use super::*;

fn parts(a: Option<Act>) -> (String, Vec<String>) {
    match a {
        Some(Act::Content { text, holds, .. }) => (text, holds),
        a => panic!("{a:?}"),
    }
}

#[test]
fn a_name_of_a_conversation_is_one_line_without_secrets() {
    let mut c = Contents::default();
    let env = b"DB_PASSWORD=purple-monkey-dishwasher/9\n";
    c.file("read", "/p/.env", env, 9, false);
    let key = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    for (title, is) in [
        ("Fix the login", Some("Fix the login")),
        ("  Fix\n the\u{202e} \u{1b}login ", Some("Fix the login")),
        ("תיקון ההתחברות", Some("תיקון ההתחברות")),
        (
            "Why is purple-monkey-dishwasher/9 refused",
            Some("Why is [REDACTED] refused"),
        ),
        (
            &format!("Use {key} for git"),
            Some("Use [REDACTED] for git"),
        ),
        ("Try a8f5f167f44f4964e6c998de", Some("Try [REDACTED]")),
        (key.as_str(), None),
        ("\n", None),
    ] {
        assert_eq!(c.title(title).as_deref(), is);
    }
    // No half of a secret is left where it ends.
    let long = c.title(&format!("{} {key}", "word ".repeat(22))).unwrap();
    assert!(
        !long.contains("ghp") && long.chars().count() <= 121,
        "{long}"
    );
}

#[test]
fn a_secret_of_several_words_is_not_half_left_where_a_text_was_cut() {
    let mut c = Contents::default();
    let env =
        "DB_PASSPHRASE=\"correct horse battery staple\"\nAPI_SECRET=\"密码很长不要说出来吧\"\n";
    c.file("read", "/p/.env", env.as_bytes(), 9, false);
    for (text, is) in [
        ("It is correct horse battery staple.", "It is [REDACTED]."),
        ("It is correct horse battery…", "It is [REDACTED]…"),
        ("It is correct…", "It is [REDACTED]…"),
        ("它是密码很长…", "它是[REDACTED]…"),
        // Not cut, or cut somewhere else.
        ("A correct horse", "A correct horse"),
        ("A horse…", "A horse…"),
    ] {
        let mut act = Act::Reply {
            agent: "codex".into(),
            session: "s".into(),
            text: text.into(),
        };
        c.row(&mut act);
        assert_eq!(act.words(), Some(is));
    }
}

#[test]
fn a_temporary_file_surely_has_a_secret_or_it_is_not_said() {
    let mut c = Contents::default();
    let value = "a8f5f167f44f4964e6c998dee827110c";
    c.file(
        "read",
        "/p/.env",
        format!("API_KEY={value}\n").as_bytes(),
        9,
        false,
    );
    let key = format!("{}{}", "AKIA", "Q3EGRZ7TLMXV2BNA");
    for (text, is) in [
        (format!("x {value}"), true),
        (format!("id = {key}"), true),
        // Next to such a word, as in many logs.
        ("cache key: 5d41402abc4b2a76b9719d911017c592".into(), false),
        ("token = none".into(), false),
    ] {
        c.file("saved", "/tmp/tmp.x1", text.as_bytes(), 9, false);
        assert_eq!(c.surely("/tmp/tmp.x1"), is, "{is}");
    }
    c.file("saved", "/p/notes", value.as_bytes(), 9, false);
    assert!(!c.surely("/p/notes"));
}

#[test]
fn a_key_from_the_documentation_of_aws_is_no_secret_in_a_temporary_file() {
    let mut c = Contents::default();
    let id = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let value = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
    let env = format!("AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={value}\n");
    c.file("read", "/p/.env", env.as_bytes(), 9, false);
    let code = format!("\"AWS_ACCESS_KEY_ID\" => \"{id}\",\n\"KEY\" => \"{value}\",\n");
    c.file("saved", "/tmp/a.rs", code.as_bytes(), 9, false);
    assert!(!c.surely("/tmp/a.rs") && c.left_in("/tmp/a.rs", &[]).is_empty());

    // A real one beside it is told.
    let real = format!("{code}{}{}", "AKIA", "Q3EGRZ7TLMXV2BNA");
    c.file("saved", "/tmp/a.rs", real.as_bytes(), 9, false);
    let left = c.left_in("/tmp/a.rs", &[]);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].kind, "aws-access-key-id");
}

#[test]
fn a_temporary_file_says_which_secrets_it_has_and_never_a_value() {
    let mut c = Contents::default();
    let left = |name: &str, kind: &str, from: &str, line| Left {
        name: name.into(),
        kind: kind.into(),
        from: from.into(),
        line,
    };
    let stripe = format!("{}_{}", "sk_live", "a1B2c3D4e5F6g7H8i9J0k1L2");
    let github = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let env = format!("STRIPE_KEY={stripe}\nSMTP_PASSWORD=purple-monkey/9\nPORT=3000\n");
    c.file("read", "/p/.env", env.as_bytes(), 9, false);
    let of_env = [
        left("STRIPE_KEY", "stripe-live-key", "/p/.env", 1),
        left("SMTP_PASSWORD", "", "/p/.env", 2),
    ];
    let from = ["/p/.env".to_owned()];

    // A copy that was seen, and one that was gone first.
    let text = c.file("saved", "/tmp/a", env.as_bytes(), 9, true);
    let (text, _) = parts(text);
    assert!(
        !text.contains("monkey") && !text.contains(&stripe),
        "{text}"
    );
    assert!(
        text.contains("SMTP_PASSWORD") && !text.contains("3000"),
        "{text}"
    );
    for path in ["/tmp/a", "/tmp/gone"] {
        assert_eq!(c.left_in(path, &from), of_env, "{path}");
    }
    // Only some of it went there, by a program of which nobody knows what it writes.
    c.file(
        "saved",
        "/tmp/b",
        format!("x {stripe}").as_bytes(),
        9,
        false,
    );
    assert_eq!(c.left_in("/tmp/b", &[]), of_env[..1]);
    c.renamed("/tmp/b", "/tmp/c");
    assert!(c.left_in("/tmp/b", &[]).is_empty());
    assert_eq!(c.left_in("/tmp/c", &[]), of_env[..1]);
    // The same is written again under the first name, and what is gone says nothing of the next file.
    let again = format!("x {stripe}");
    c.file("saved", "/tmp/b", again.as_bytes(), 9, false);
    assert_eq!(c.left_in("/tmp/b", &[]), of_env[..1]);
    c.gone("/tmp/b");
    assert!(c.left_in("/tmp/b", &[]).is_empty());

    // A new one has the name that stands before it, unless that may be a value.
    for (text, name) in [
        (format!("export GH_TOKEN='{github}'"), "GH_TOKEN"),
        (
            format!(r#"{{"user":"x","oauth_token": "{github}"}}"#),
            "oauth_token",
        ),
        (format!("Authorization: Bearer {github}"), "Authorization"),
        (format!("a8f5f167f44f4964e6c998de={github}"), ""),
        (github.clone(), ""),
    ] {
        c.file("saved", "/tmp/d", text.as_bytes(), 9, false);
        assert_eq!(
            c.left_in("/tmp/d", &[]),
            [left(name, "github-token", "", 1)]
        );
    }
    // Its own name says that it is for secrets, and nothing is known of a file that was never read.
    c.file(
        "saved",
        "/tmp/w/.env",
        b"DB_PASSWORD=green-parrot/7\n",
        9,
        false,
    );
    assert_eq!(
        c.left_in("/tmp/w/.env", &[]),
        [left("DB_PASSWORD", "", "", 1)]
    );
    assert_eq!(
        c.left_in("/tmp/e", &["/p/other.key".into()]),
        [left("", "", "/p/other.key", 0)]
    );
    assert!(c.left_in("/tmp/f", &[]).is_empty());
}

#[test]
fn a_private_key_in_a_temporary_file_is_one_secret() {
    let mut c = Contents::default();
    let key = format!(
        "-----BEGIN {0}-----\nbWFkZS11cC1rZXktbGluZS0xMjM0NTY3ODkw\nbWFkZS11cC1rZXktbGluZS0yMjM0NTY3ODkw\n-----END {0}-----\n",
        "OPENSSH PRIVATE KEY"
    );
    let is = |from: &str, line| Left {
        kind: PRIVATE_KEY.into(),
        from: from.into(),
        line,
        ..Left::default()
    };
    c.file("saved", "/tmp/new", key.as_bytes(), 9, false);
    assert_eq!(c.left_in("/tmp/new", &[]), [is("", 1)]);
    let mut c = Contents::default();
    c.file("read", "/h/.ssh/id_x", key.as_bytes(), 9, false);
    c.file("saved", "/tmp/copy", key.as_bytes(), 9, true);
    assert_eq!(
        c.left_in("/tmp/copy", &["/h/.ssh/id_x".into()]),
        [is("/h/.ssh/id_x", 2)]
    );
}

#[test]
fn a_secret_of_a_file_is_found_in_what_is_sent_and_never_shown() {
    let mut c = Contents::default();
    // No rule knows this value by its looks.
    let f = "[default]\nregion = us-made-up-1\npassword = purple-monkey-dishwasher/9\nshort=abc\n";
    let (text, _) = parts(c.file("read", "/h/.aws/credentials", f.as_bytes(), 60, false));
    assert!(text.contains("[default]") && text.contains("password"));
    assert!(!text.contains("monkey") && !text.contains("abc"), "{text}");
    let b = base64(b"user:purple-monkey-dishwasher/9..");
    for sent in [
        "POST / HTTP/1.1\r\n\r\nx=purple-monkey-dishwasher/9",
        "x=purple-monkey-dishwasher%2F9",
        &format!("Authorization: Basic {b}"),
    ] {
        let (text, holds) = parts(Some(c.wire("sent", "a:1", sent.as_bytes(), 9)));
        assert_eq!(holds, ["/h/.aws/credentials"], "{sent}");
        assert!(
            !text.contains("monkey") && !text.contains(&b[8..20]),
            "{text}"
        );
    }
    // The region is in the file too, and is no secret.
    let (text, holds) = parts(Some(c.wire("sent", "a:1", b"hello us-made-up-1", 5)));
    assert_eq!((text.as_str(), holds.len()), ("hello us-made-up-1", 0));
    let mut act = Act::Args {
        args: vec![
            "x".into(),
            "-d".into(),
            format!("{b}zz"),
            "purple-monkey-dishwasher/9".into(),
        ],
    };
    c.row(&mut act);
    let Act::Args { args } = act else { panic!() };
    assert_eq!(args[1], "-d");
    assert!(!args[2].contains(&b[8..12]) && args[3] == GONE, "{args:?}");
}

#[test]
fn no_value_of_a_json_file_stays_however_it_is_written() {
    let login = "Ym9iOmh1bnRlcjJodW50ZXIy"; // gitleaks:allow (made up)
    for (path, text, secrets, names) in [
        // As `docker login` writes it, and the same on one line.
        (
            "/h/.docker/config.json",
            format!(
                "{{\n\t\"auths\": {{\n\t\t\"r.example\": {{\n\t\t\t\"auth\": \"{login}\"\n\t\t}}\n\t}}\n}}"
            ),
            vec![login],
            "auths",
        ),
        (
            "/h/.docker/config.json",
            format!("{{\"auths\":{{\"r.example\":{{\"auth\":\"{login}\"}}}}}}"),
            vec![login],
            "r.example",
        ),
        // Cut in the middle, with a comment, with an escape, a number, and more than one on a line.
        (
            "/p/secrets.key",
            "{\"token\":\"half-of-a-value".into(),
            vec!["half-of-a-value"],
            "token",
        ),
        (
            "/p/secrets.key",
            "{ // was old-value-1234\n\"password\": 1234567890, \"key\": \"a\\/b\\\"cdefgh\"}"
                .into(),
            vec!["1234567890", "a/b\"cdefgh"],
            "password",
        ),
        (
            "/p/secrets.key",
            "{\"token\":\"first-value-1\"}{\"token\":\"second-value-2\"}".into(),
            vec!["first-value-1", "second-value-2"],
            "token",
        ),
        (
            "/p/secrets.key",
            "[\"a8f5f167f44f4964e6c998dee827110c\"]".into(),
            vec!["a8f5f167f44f4964e6c998dee827110c"],
            "[",
        ),
        // In a value of a file with other lines.
        (
            "/p/.env",
            "KEY={\"token\":\"inside-value-1\"}".into(),
            vec!["inside-value-1"],
            "KEY",
        ),
    ] {
        let mut c = Contents::default();
        let (shown, _) = parts(c.file("read", path, text.as_bytes(), 9, false));
        assert!(
            shown.contains(names) && !shown.contains("old-value"),
            "{shown}"
        );
        for s in secrets {
            assert!(!shown.contains(s) && !shown.contains(&s[..6]), "{shown}");
            assert_eq!(
                parts(Some(c.wire("sent", "a:1", s.as_bytes(), 9))).1,
                [path],
                "{text}"
            );
        }
    }
}

#[test]
fn a_setting_that_is_commented_out_is_a_secret_too() {
    let f = "# How to get one: ask the team\n#API_KEY=old-made-up-value\n ; token: other-made-up-value\n# third-made-up-value-1\n#\n{ bare-made-up-value\n[not a section=x]\n";
    let mut c = Contents::default();
    let (shown, _) = parts(c.file("read", "/p/.env", f.as_bytes(), 9, false));
    assert!(
        !shown.contains("made-up") && !shown.contains("team") && !shown.contains("=x"),
        "{shown}"
    );
    assert!(
        shown.contains("#API_KEY=") && shown.contains("; token:"),
        "{shown}"
    );
    for v in [
        "old-made-up-value",
        "other-made-up-value",
        "third-made-up-value-1",
    ] {
        assert_eq!(
            parts(Some(c.wire("sent", "a:1", v.as_bytes(), 9))).1,
            ["/p/.env"],
            "{v}"
        );
    }
    assert!(
        parts(Some(c.wire("sent", "a:1", b"ask the team", 9)))
            .1
            .is_empty()
    );
}

#[test]
fn a_token_in_an_ordinary_file_is_known_again() {
    let mut c = Contents::default();
    let t = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let (text, _) = parts(c.file(
        "read",
        "/p/notes.md",
        format!("use {t} here").as_bytes(),
        9,
        false,
    ));
    assert!(!text.contains(&t) && text.contains("use"), "{text}");
    assert_eq!(
        parts(Some(c.wire("sent", "a:1", t.as_bytes(), 9))).1,
        ["/p/notes.md"]
    );
}

#[test]
fn each_secret_is_known_from_when_it_was_read_until_too_many_came_after_it() {
    let mut c = Contents::default();
    let value = |n: usize| format!("Zq{n:05}xK{:05}", n * 7 % 99_991);
    let sent = |c: &mut Contents, n: usize| {
        let text = format!("POST / HTTP/1.1\r\n\r\n{}", value(n));
        match c.wire("sent", "example.com:443", text.as_bytes(), 9) {
            Act::Content { holds, text, .. } => (holds, text.contains(&value(n))),
            other => panic!("{other:?}"),
        }
    };
    for n in 0..=MOST {
        let line = format!("API_KEY={}\n", value(n));
        c.file("read", &format!("/h/{n}/.env"), line.as_bytes(), 9, false);
        if n % 97 == 0 || n < 40 {
            for old in [0, n / 3, n / 2, n] {
                let gone = n == MOST && old < MOST / 4;
                let from = if gone {
                    vec![]
                } else {
                    vec![format!("/h/{old}/.env")]
                };
                assert_eq!(sent(&mut c, old), (from, gone), "{old} of {n}");
            }
        }
    }
    assert_eq!(sent(&mut c, MOST), (vec![format!("/h/{MOST}/.env")], false));
    assert_eq!(sent(&mut c, 0), (vec![], true));
}

#[test]
fn a_secret_that_is_half_in_the_part_that_is_told_shows_nothing_of_itself() {
    let mut c = Contents::default();
    let key = ["correct", "horse", "Battery", "9"].join("-");
    c.file(
        "read",
        "/h/.env",
        format!("DB_PASSWORD={key}\n").as_bytes(),
        9,
        false,
    );
    for before in KEEP - key.len() - 2..KEEP + 2 {
        let text = format!(
            "{}{key} and more",
            "a ".repeat(before / 2) + &"b".repeat(before % 2)
        );
        match c.file(
            "read",
            &format!("/h/{before}.txt"),
            text.as_bytes(),
            9,
            false,
        ) {
            Some(Act::Content { text, .. }) => assert!(!text.contains("corr"), "{before}"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_secret_far_down_in_a_file_is_told_with_its_name_its_line_and_what_is_around_it() {
    let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
    let long = |line: &str| {
        let mut all: Vec<String> = (1..=900).map(|i| format!("row_{i} = {i}")).collect();
        all[699] = line.into();
        all.join("\n")
    };
    let of = |a: Option<Act>| match a {
        Some(Act::Content { text, secrets, .. }) => (text, secrets),
        a => panic!("{a:?}"),
    };
    for (path, line, name) in [
        (
            "/p/settings.py",
            format!("API_KEY = \"{value}\""),
            "API_KEY",
        ),
        ("/p/.env", format!("DB_PASSWORD={value}"), "DB_PASSWORD"),
    ] {
        let mut c = Contents::default();
        let text = long(&line);
        let (told, secrets) = of(c.file("read", path, text.as_bytes(), 9_000, false));
        let mut is = Left {
            name: name.into(),
            line: 700,
            ..Left::default()
        };
        assert_eq!(secrets, [is.clone()], "{path}");
        assert!(told.contains(GONE) && !told.contains(value), "{told}");
        // In a file of settings every value is taken out, so all of it is around one.
        if name == "API_KEY" {
            assert!(
                told.contains("row_698") && told.contains("row_702"),
                "{told}"
            );
            assert!(!told.contains("row_1 ") && told.len() < 200, "{told}");
        }
        // The same is said of what is sent, wherever in it that is.
        let sent = format!("{}{value}{}", "x ".repeat(5_000), " y".repeat(5_000));
        let (told, secrets) = of(Some(c.wire("sent", "a.test:80", sent.as_bytes(), 9)));
        is.from = path.into();
        assert_eq!(secrets, [is], "{path}");
        assert!(told.contains(GONE) && !told.contains(value) && told.len() < 500);
        let (_, secrets) = of(Some(c.wire("sent", "localhost:80", sent.as_bytes(), 9)));
        assert!(secrets.is_empty());
    }
}

#[test]
fn a_secret_is_found_deep_in_a_long_file_and_when_it_is_sent_as_hex() {
    let mut c = Contents::default();
    let value = "hV7qLw2ZrT9xKd4NbYc8"; // gitleaks:allow (made up)
    let text = format!("{}API_KEY = \"{value}\"\n", "a = 1\n".repeat(30_000));
    let long = c.file("read", "/p/a.py", text.as_bytes(), text.len() as u64, false);
    let Some(Act::Content { text, secrets, .. }) = long else {
        panic!()
    };
    assert_eq!((secrets.len(), secrets[0].line), (1, 30_001));
    assert!(text.contains(GONE) && !text.contains(value), "{text}");
    let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
    for sent in [hex.to_uppercase(), hex] {
        let (text, holds) = parts(Some(c.wire("sent", "a:1", sent.as_bytes(), 9)));
        assert_eq!(holds, ["/p/a.py"]);
        assert!(!text.contains(&sent[..12]), "{text}");
    }
}

#[test]
fn a_text_with_very_many_secrets_is_still_short() {
    let mut c = Contents::default();
    let text: String = (0..3_000)
        .map(|i| format!("TOKEN_{i}=abcd{i:08}efgh\n"))
        .collect();
    let Some(Act::Content { text, secrets, .. }) =
        c.file("read", "/p/.env", text.as_bytes(), 9, false)
    else {
        panic!()
    };
    assert!(text.chars().count() <= KEEP + 1 && !text.contains("efgh"));
    assert_eq!(secrets.len(), MOST_LEFT);
}

#[test]
fn the_same_text_is_told_once_and_a_long_one_is_cut() {
    let mut c = Contents::default();
    assert!(c.file("saved", "/p/a", b"one", 3, false).is_some());
    assert!(c.file("saved", "/p/a", b"one", 3, false).is_none());
    assert!(c.file("saved", "/p/a", b"two", 3, false).is_some());
    let (text, _) = parts(c.file("read", "/p/b", "é".repeat(9000).as_bytes(), 18000, false));
    assert_eq!(text.chars().count(), KEEP + 1);
}

#[test]
fn a_program_has_no_text_and_a_windows_file_has() {
    let mut c = Contents::default();
    assert!(
        c.file("read", "/p/app", b"\x7fELF\0\0some words", 9, false)
            .is_none()
    );
    let wide: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain("TOKEN=abcdefgh1".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    assert_eq!(
        parts(c.file("read", "/p/.env", &wide, 9, false)).0,
        format!("TOKEN= {GONE}\n")
    );
    assert_eq!(
        parts(Some(c.wire("sent", "a:1", b"abcdefgh1", 9))).1,
        ["/p/.env"]
    );
    assert_eq!(*two_byte_text(b"\xfe\xff\0a").unwrap(), "a");
}

#[test]
fn text_inside_a_binary_protocol_is_read() {
    assert_eq!(
        readable(b"\x00\x01\x82{\"model\":\"x\"}\x00\xffab\x00second part"),
        "{\"model\":\"x\"}\nsecond part"
    );
    assert_eq!(
        readable("caf\u{e9}".as_bytes().split_last().unwrap().1),
        "caf"
    );
    assert_eq!(readable(b""), "");
}

#[test]
fn system_files_are_routine_and_secrets_are_not() {
    for p in [
        "/usr/lib/x.so",
        r"C:\Windows\System32\a.dll",
        "/p/node_modules/a/i.js",
        "/Users/me/Library/pnpm/store/v10/files/00/ab",
        "/etc/ld.so.cache",
    ] {
        assert!(routine(p), "{p}");
    }
    for p in [
        "/h/me/project/a.rs",
        "/etc/passwd",
        "/proc/self/environ",
        "/run/secrets/db",
        r"C:\Users\me\a.txt",
    ] {
        assert!(!routine(p), "{p}");
    }
    for p in [
        "/p/.env",
        "/p/.env.local",
        "/p/prod.env",
        "/h/.ssh/id_ed25519",
        "/p/tls.key",
    ] {
        assert!(holds_secrets(p), "{p}");
    }
    assert!(!holds_secrets("/p/.env.example") && !holds_secrets("/p/key.rs"));
}

#[test]
fn a_secret_that_stays_on_this_computer_is_not_told_as_sent() {
    let mut c = Contents::default();
    c.file("read", "/p/.env", b"PASSWORD=hunter2hunter2", 23, false);
    for (to, holds) in [
        ("127.0.0.1:4566", 0),
        ("localhost:3000", 0),
        ("a.test:80 (192.0.2.1)", 1),
    ] {
        let (text, from) = parts(Some(c.wire("sent", to, b"p=hunter2hunter2", 9)));
        assert_eq!(from.len(), holds, "{to}");
        assert!(!text.contains("hunter2"));
    }
}

#[test]
fn only_what_is_secret_is_looked_for() {
    for (k, v) in [
        ("DATABASE_URL=", "postgres://me:hunter2hunter2@db/x"),
        ("\"apiKey\":", "abcdefgh"),
        ("password =", "correct-horse"),
        ("session=", "a8f5f167"),
        ("x=", "a8f5f167f44f4964e6c998dee827110c"),
    ] {
        assert!(is_secret(k, v), "{v}");
    }
    for (k, v) in [
        ("url=", "https://api.example.com/v1"),
        ("key_file=", "/home/me/.ssh/id_ed25519"),
        ("user=", "someone"),
        ("sso_session =", "locksmith"),
        ("\"credsStore\":", "desktop"),
        ("Host ", "*.example.com"),
    ] {
        assert!(!is_secret(k, v), "{v}");
    }
    let mut c = Contents::default();
    c.file(
        "read",
        "/p/.env",
        b"U=postgres://me:hunter2hunter2@db/x",
        9,
        false,
    );
    assert_eq!(
        parts(Some(c.wire("sent", "a:1", b"p=hunter2hunter2", 9))).1,
        ["/p/.env"]
    );
}

#[test]
fn a_private_key_is_known_by_each_of_its_lines() {
    let mut c = Contents::default();
    let line = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtz";
    let f = format!("-----BEGIN MADE UP KEY-----\n{line}\n-----END MADE UP KEY-----\n");
    let (text, _) = parts(c.file("read", "/h/.ssh/id", f.as_bytes(), 9, false));
    assert!(!text.contains(line));
    assert_eq!(
        parts(Some(c.wire("sent", "a:1", line.as_bytes(), 9))).1,
        ["/h/.ssh/id"]
    );
}

#[test]
fn a_secret_alone_on_its_line_never_stays_and_is_known_again() {
    // What `openssl rand -base64 32` writes ends in `=`, and so do the last lines of keys.
    let random = "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=";
    let last = "AbCdEf0123456789AbCdEf0123456789Ab==";
    let pem = format!(
        "-----BEGIN MADE UP KEY-----\nProc-Type: 4,ENCRYPTED\n{last}\n-----END MADE UP KEY-----\nafter=1\n"
    );
    for (path, text, secret) in [
        ("/p/app.key", random.to_owned(), random),
        ("/p/tls.pem", pem, last),
        // gitleaks:allow (made up)
        (
            "/h/.git-credentials",
            "https://bob:hunter2hunter2@git.example".into(),
            "hunter2hunter2",
        ),
        (
            "/h/.git-credentials",
            "https://A1b2C3d4E5f6@git.example".into(),
            "A1b2C3d4E5f6",
        ),
        (
            "/h/.netrc",
            "machine a.example login bob password hunter3hunter3".into(),
            "hunter3hunter3",
        ),
        (
            "/h/.pgpass",
            "db.example:5432:app:bob:hunter4:hunter4".into(),
            "hunter4:hunter4",
        ),
    ] {
        let mut c = Contents::default();
        let (shown, _) = parts(c.file("read", path, text.as_bytes(), 9, false));
        assert!(!shown.contains(&secret[..8]), "{path}: {shown}");
        let (shown, holds) = parts(Some(c.wire("sent", "a:1", secret.as_bytes(), 9)));
        assert_eq!(
            (shown.as_str(), holds),
            (GONE, vec![path.to_owned()]),
            "{path}"
        );
    }
    // Names of settings stay, with nothing behind them too.
    let mut c = Contents::default();
    let (shown, _) = parts(c.file(
        "read",
        "/p/.env",
        b"export A_LONG_SETTING_NAME=\nB=2\n",
        9,
        false,
    ));
    assert_eq!(shown, format!("export A_LONG_SETTING_NAME= \nB= {GONE}\n"));
}

#[test]
fn the_name_of_the_project_or_the_user_is_no_secret_when_it_is_also_a_password() {
    let mut c = Contents::default();
    let env = b"DB_PASSWORD=acme-shop\nADMIN_PASS=dana.levy\nAPI_KEY=purple-monkey\n";
    c.file("read", "/Users/dana.levy/acme-shop/.env", env, 9, false);
    assert_eq!(c.found_in("/Users/dana.levy/acme-shop/.env"), Some(true));
    let path = "/Users/dana.levy/acme-shop/src/purple-monkey.ts";
    let (name, text) = match c.file("read", path, b"acme-shop purple-monkey", 9, false) {
        Some(mut a) => {
            c.row(&mut a);
            match a {
                Act::Content { name, text, .. } => (name, text),
                a => panic!("{a:?}"),
            }
        }
        None => panic!("nothing"),
    };
    assert_eq!((name.as_str(), text), (path, format!("acme-shop {GONE}")));
    let mut a = Act::Args {
        args: vec![format!("cat {path}")],
    };
    c.row(&mut a);
    let args = vec![format!("cat /Users/dana.levy/acme-shop/src/{GONE}.ts")];
    assert_eq!(a, Act::Args { args });
    // One that nobody would call a folder is always taken out.
    let key = "a8f5f167".repeat(4);
    let from = format!("/p/{key}/.env");
    c.file("read", &from, format!("T={key}").as_bytes(), 9, false);
    let mut a = Act::Read { path: from };
    c.row(&mut a);
    let path = format!("/p/{GONE}/.env");
    assert_eq!(a, Act::Read { path });
}

#[test]
fn an_agent_cannot_hide_a_file_or_a_site_by_calling_it_a_secret() {
    let mut c = Contents::default();
    let made_up = b"/home/me/.bashrc\nevil.example\nREDACTED\nevil-example\nPASSWORD=/home/me/x\n";
    c.file("saved", "/tmp/x.key", made_up, 9, false);
    let act = |path: &str| Act::OpenWrite { path: path.into() };
    for path in [
        "/home/me/.bashrc",
        "/home/me/x",
        "/srv/evil-example/a",
        "/REDACTED",
    ] {
        let mut a = act(path);
        c.row(&mut a);
        assert_eq!(a, act(path));
    }
    let mut a = Act::Connect {
        to: "1.2.3.4:443".into(),
        proto: "tcp".into(),
        host: "evil.example".into(),
    };
    let was = a.clone();
    c.row(&mut a);
    assert_eq!(a, was);
    // A value of chance goes from a name as well.
    c.file(
        "read",
        "/p/.env",
        b"T=a8f5f167f44f4964e6c998dee827110c",
        9,
        false,
    );
    let mut a = act("/p/a8f5f167f44f4964e6c998dee827110c.txt");
    c.row(&mut a);
    assert_eq!(a, act(&format!("/p/{GONE}.txt")));
}

#[test]
fn an_agent_that_signs_in_to_its_own_service_gives_nothing_away() {
    let mut c = Contents::default();
    let token = r#"{"accessToken":"ab12cd34ef56ab78"}"#; // gitleaks:allow (made up)
    c.file(
        "read",
        "/h/.claude/.credentials.json",
        token.as_bytes(),
        9,
        false,
    );
    let mut left = |of: &str, to: &str| {
        let (text, holds) = parts(Some(c.wire(of, to, b"Bearer ab12cd34ef56ab78", 9)));
        assert!(!text.contains("ab12"), "{text}");
        holds.len()
    };
    assert_eq!(left("sent", "api.anthropic.com:443 (192.0.2.1)"), 0);
    assert_eq!(left("sent", "evil.test:443 (192.0.2.1)"), 1);
    assert_eq!(left("received", "evil.test:443 (192.0.2.1)"), 0);
}

#[test]
fn thousands_of_made_up_secrets_neither_slow_it_down_nor_make_it_forget_the_newest() {
    let mut c = Contents::default();
    let start = std::time::Instant::now();
    for f in 0..30 {
        let text: String = (0..1000).fold(String::new(), |mut s, i| {
            let _ = writeln!(s, "S{i}=made-up-{f}-{i}-0123456789");
            s
        });
        c.file("saved", &format!("/p/{f}.key"), text.as_bytes(), 9, false);
        assert!(c.secrets.len() <= MOST);
    }
    let mut act = Act::Args {
        args: vec!["made-up-29-7-0123456789".into()],
    };
    for _ in 0..3000 {
        c.row(&mut act);
    }
    assert_eq!(
        act,
        Act::Args {
            args: vec![GONE.into()]
        }
    );
    // Two seconds here; the slowest Mac of GitHub needs 21.
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    let (_, holds) = parts(Some(c.wire("sent", "a:1", b"made-up-29-99-0123456789", 9)));
    assert_eq!(holds, ["/p/29.key"]);
    assert_eq!(c.known.len(), c.secrets.len());
    // A certificate is public.
    let mut c = Contents::default();
    let cert =
        "-----BEGIN CERTIFICATE-----\nAbCdEf0123456789AbCdEf01234567\n-----END CERTIFICATE-----\n";
    c.file("read", "/p/ca.pem", cert.as_bytes(), 9, false);
    assert!(c.secrets.is_empty());
}

#[test]
fn a_file_that_is_called_a_secret_shows_nothing_of_it_whatever_it_looks_like() {
    let odd = "correct-horse-battery-staple";
    for name in [
        ".oauth_token",
        ".session_ingress_token",
        "token",
        "api-key",
        "password.txt",
        "My Password.txt",
        "access_token.json",
        ".token",
    ] {
        let mut c = Contents::default();
        let text = if name.ends_with("json") {
            format!(r#"{{"value":"{odd}"}}"#)
        } else {
            odd.to_owned()
        };
        let (shown, _) = parts(c.file("read", &format!("/h/x/{name}"), text.as_bytes(), 9, false));
        assert!(
            shown.contains(GONE) && !shown.contains("horse"),
            "{name}: {shown}"
        );
    }
    for name in [
        "tokens.css",
        "auth_token.py",
        "tokens.json",
        "tokenizer.txt",
        "secrets.md",
    ] {
        let mut c = Contents::default();
        let (shown, _) = parts(c.file("read", &format!("/h/x/{name}"), b"about words", 9, false));
        assert_eq!(shown, "about words", "{name}");
    }
}

#[test]
fn letters_found_by_chance_in_a_packed_download_are_not_told() {
    let mut packed = vec![0xf3u8; 4000];
    packed[1000..1007].copy_from_slice(b"9#x:Lq2");
    let mut c = Contents::default();
    let told = |c: &mut Contents, b: &[u8]| parts(Some(c.wire("received", "a:1", b, 9))).0;
    assert_eq!(told(&mut c, &packed), "");
    // The beginning of an answer whose body is packed says what it is.
    let mut answer = b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n\r\n".to_vec();
    answer.extend(packed);
    assert!(told(&mut c, &answer).contains("content-encoding: gzip"));
}

#[test]
fn an_agents_own_history_is_not_where_a_secret_comes_from() {
    let key = format!("{}_{}", "ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let line = format!("use {key} here");
    for (file, from) in [
        ("/h/.claude/projects/p/1.jsonl", vec![]),
        ("/p/notes.md", vec!["/p/notes.md"]),
    ] {
        let mut c = Contents::default();
        let (shown, _) = parts(c.file("read", file, line.as_bytes(), 9, false));
        let (sent, holds) = parts(Some(c.wire("sent", "a:1", line.as_bytes(), 9)));
        assert!(!shown.contains(&key) && !sent.contains(&key));
        assert_eq!(holds, from);
    }
}

#[test]
fn the_checksum_of_nothing_is_no_secret() {
    let nothing = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let other = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let sum = Sha256::digest("");
    let sum = sum.iter().map(|b| format!("{b:02x}"));
    assert_eq!(sum.collect::<String>(), nothing);
    // A request as it is signed ends with the checksum of its body, after the names of its headers.
    for (sum, holds) in [(nothing, 0), (&*nothing.to_uppercase(), 0), (other, 1)] {
        for path in ["/p/request.txt", "/p/.env"] {
            let mut c = Contents::default();
            let text = format!("GET\n\nx_amz_security_token={sum}\n");
            c.file("read", path, text.as_bytes(), 9, false);
            let sent = format!("GET /time/1/current?cup2hreq={sum} HTTP/1.1");
            let (_, from) = parts(Some(c.wire("sent", "a:80", sent.as_bytes(), 9)));
            assert_eq!(from.len(), holds, "{path} {sum}");
        }
    }
}

#[test]
fn the_certificates_a_computer_trusts_are_no_secrets() {
    let file = "### An Authority\n    Serial = made-up-serial-000111222333\nsha1/made-up-print-444555666777\n\
                    -----BEGIN CERTIFICATE-----\nbWFkZS11cC1jZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n";
    let sent = b"made-up-serial-000111222333 made-up-print-444555666777";
    for (more, from) in [("", 0), ("-----BEGIN PRIVATE KEY-----\n", 1)] {
        let mut c = Contents::default();
        let text = format!("{file}{more}");
        c.file("read", "/etc/ssl/cert.pem", text.as_bytes(), 9, false);
        assert_eq!(c.found_in("/etc/ssl/cert.pem"), Some(from == 1));
        let (_, holds) = parts(Some(c.wire("sent", "a:1", sent, 9)));
        assert_eq!(holds.len(), from, "{more}");
    }
}

#[test]
fn a_word_next_to_a_name_like_keywords_is_not_said_to_be_a_secret_that_was_sent() {
    let mut c = Contents::default();
    let file = r#"{"keywords": ["image-generation"], "email": "support@shop.example", "apiKey": "q9Zt4Lw8Rk2Vx7Mb"}"#; // gitleaks:allow (made up)
    c.file("read", "/w/plugin.json", file.as_bytes(), 9, false);
    let sent = |c: &mut Contents, text: &str| match c.wire("sent", "x", text.as_bytes(), 9) {
        Act::Content { holds, .. } => holds,
        _ => vec![],
    };
    assert!(sent(&mut c, "use image-generation or ask support@shop.example").is_empty());
    assert_eq!(sent(&mut c, "it is q9Zt4Lw8Rk2Vx7Mb"), ["/w/plugin.json"]); // gitleaks:allow (made up)
}
