//! e2e for `smith scan`: vault-aware and generic findings, staged vs working tree, and a
//! false-positive corpus. Vault values are `fake_...`; key-shaped strings are built at runtime.

mod common;
use common::*;
use std::process::Output;

const SECRET: &str = "fake_db_password_9f3a1c77";

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn scan(h: &Home, r: &Repo, args: &[&str]) -> Output {
    let mut full = vec!["scan"];
    full.extend_from_slice(args);
    let mut full2 = vec!["--passphrase-stdin"];
    full2.extend(full);
    let mut c = h.cmd(&full2);
    c.current_dir(&r.0);
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    let _ = ch
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    ch.wait_with_output().unwrap()
}

fn ready() -> (Home, Repo) {
    let h = Home::new();
    h.ready();
    assert!(h.add("DATABASE_URL", SECRET).status.success());
    (h, Repo::new())
}

fn token() -> String {
    github(&"A".repeat(30))
}

#[test]
fn vault_value_reports_file_line_key_never_value() {
    let (h, r) = ready();
    r.write(
        "src/db.js",
        &format!("const a = 1;\nconst u = \"{SECRET}\";\n"),
    );
    let o = scan(&h, &r, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(s(&o.stdout).trim(), "src/db.js:2: DATABASE_URL");
    assert!(!s(&o.stdout).contains(SECRET) && !s(&o.stderr).contains(SECRET));
    let j = scan(&h, &r, &["--json"]);
    let v: serde_json::Value = serde_json::from_slice(&j.stdout).unwrap();
    assert_eq!(v["findings"][0]["key"], "DATABASE_URL");
    assert_eq!(v["findings"][0]["line"], 2);
}

#[test]
fn one_file_can_be_scanned_by_its_path() {
    let (h, r) = ready();
    r.write("src/ci.yml", &format!("token: {}\n", token()));
    r.write("other.yml", &format!("token: {}\n", token()));
    let o = scan(&h, &r, &["src/ci.yml"]);
    assert_eq!(o.status.code(), Some(1));
    let out = s(&o.stdout);
    assert!(
        out.contains("src/ci.yml:1:") && !out.contains("other.yml"),
        "{out}"
    );
    let o = scan(&h, &r, &["other.yml"]);
    assert!(s(&o.stdout).starts_with("other.yml:1:"), "{}", s(&o.stdout));
}

#[test]
fn clean_tree_exits_zero() {
    let (h, r) = ready();
    r.write("a.js", "console.log('hi');\n");
    assert_eq!(scan(&h, &r, &[]).status.code(), Some(0));
}

#[test]
fn generic_rule_and_no_vault() {
    let h = Home::new(); // no vault at all
    let r = Repo::new();
    r.write("cfg.txt", &format!("x\ntoken={}\n", token()));
    let o = scan(&h, &r, &[]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(s(&o.stdout).trim(), "cfg.txt:2: github-token");
    let (h2, r2) = ready();
    r2.write("v.txt", SECRET);
    // --no-vault never prompts and ignores vault values
    assert_eq!(scan(&h2, &r2, &["--no-vault"]).status.code(), Some(0));
}

#[test]
fn a_key_known_by_the_name_beside_it_is_found() {
    let h = Home::new();
    let r = Repo::new();
    let key = format!("{}{}", "9f2c4e7a1b3d5068c7e1", "f4a29b8d60357ca1e2f4");
    r.write(".env", &format!("# {key}\nGITEA_TOKEN={key}\n"));
    // One format with a word of a placeholder in it, and without.
    let docker = |body: &str| format!("dckr_{}_{body}\n", "pat");
    r.write("docs.md", &docker("example7Kq2mLw9Rt4Xb6Vc3Zn8"));
    r.write("real.md", &docker("Pz5dYw17Kq2mLw9Rt4Xb6Vc3Zn8"));
    let o = scan(&h, &r, &[]);
    assert_eq!(
        s(&o.stdout),
        ".env:2: gitea-access-token\nreal.md:1: dockerhub-personal-access-token\n"
    );
    assert!(!s(&o.stdout).contains(&key) && !s(&o.stderr).contains(&key));
}

#[test]
fn less_sure_findings_are_counted_and_shown_when_asked_for() {
    let h = Home::new();
    let r = Repo::new();
    let key = &format!("{}{}", "Vb7Qp2xLzT", "9dKe3MwR5s");
    r.write("app.py", &format!("billing_api_key = \"{key}\"\n"));
    r.write("tests/app.py", &format!("billing_api_key = \"{key}\"\n"));
    let o = scan(&h, &r, &[]);
    assert_eq!(s(&o.stdout), "app.py:1: hard-coded-secret\n");
    assert!(
        s(&o.stderr).contains("1 less sure finding(s) not shown"),
        "{}",
        s(&o.stderr)
    );
    let o = scan(&h, &r, &["--confidence", "low", "--json"]);
    assert!(!s(&o.stdout).contains(key));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["findings"][0]["confidence"], "medium");
    assert_eq!(v["findings"][1]["confidence"], "low");
    // Nothing is left to show, so nothing stops the commit.
    let o = scan(&h, &r, &["--confidence", "high", "--json"]);
    assert_eq!(o.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (v["clean"].clone(), v["hidden"].clone()),
        (true.into(), 2.into())
    );
}

#[test]
fn staged_reads_the_index_and_gitignore_is_respected() {
    let (h, r) = ready();
    r.write("a.txt", SECRET);
    r.git(&["add", "a.txt"]);
    r.write("a.txt", "clean now\n"); // working tree is clean, index is not
    assert_eq!(scan(&h, &r, &["--staged"]).status.code(), Some(1));
    assert_eq!(scan(&h, &r, &[]).status.code(), Some(0));
    r.git(&["reset", "-q"]);
    r.write(".gitignore", "ignored/\n");
    r.write("ignored/x.txt", SECRET);
    r.write("bin.dat", &format!("\0{SECRET}"));
    assert_eq!(scan(&h, &r, &[]).status.code(), Some(0)); // ignored dir, binary file
}

#[test]
fn zero_false_positives_on_realistic_corpus() {
    let (h, r) = ready();
    let files: &[(&str, &str)] = &[
        (
            "src/index.ts",
            "import express from 'express';\nconst app = express();\nconst key = process.env.STRIPE_SECRET_KEY;\nconst token = process.env.GITHUB_TOKEN ?? '';\napp.listen(Number(process.env.PORT ?? 3000));\nexport const id = 'a3f5c2d1-7b9e-4c1a-8d2f-0e6b5a4c3d2e';\n",
        ),
        (
            "src/util.js",
            "const crypto = require('crypto');\nmodule.exports.hash = (s) => crypto.createHash('sha256').update(s).digest('hex');\n// sha256 of empty: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n",
        ),
        (
            "app/main.py",
            "import os\nimport hashlib\nAPI_KEY = os.environ['API_KEY']\npassword = os.getenv('DB_PASSWORD', '')\nSECRET_KEY_BASE = 'change-me'\nprint(hashlib.md5(b'x').hexdigest())\n",
        ),
        (
            "src/lib.rs",
            "use std::env;\nfn token() -> Option<String> { env::var(\"AWS_SECRET_ACCESS_KEY\").ok() }\nconst AKIA_PREFIX: &str = \"AKIA\";\n#[test] fn t() { assert_eq!(\"sk_test_placeholder\", \"sk_test_placeholder\"); }\n",
        ),
        (
            "cmd/main.go",
            "package main\n\nimport \"os\"\n\nfunc main() { _ = os.Getenv(\"SLACK_BOT_TOKEN\") }\n",
        ),
        (
            "deploy/ci.yaml",
            "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n      GH: ${{ secrets.GITHUB_TOKEN }}\n    steps:\n      - uses: actions/checkout@v4\n",
        ),
        (
            "package-lock.json",
            "{\n  \"name\": \"x\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"node_modules/left-pad\": {\n      \"version\": \"1.3.0\",\n      \"resolved\": \"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz\",\n      \"integrity\": \"sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA==\"\n    }\n  }\n}\n",
        ),
        (
            "Cargo.lock",
            "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f\"\n",
        ),
        (
            "yarn.lock",
            "left-pad@^1.3.0:\n  version \"1.3.0\"\n  resolved \"https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e\"\n",
        ),
        (
            "README.md",
            "# Demo\n\nSet `DATABASE_URL`, `STRIPE_SECRET_KEY` and `GITHUB_TOKEN` in your environment.\n\n```sh\nexport OPENAI_API_KEY=your-key-here\nnpm_config_registry=https://registry.npmjs.org\n```\n\nKeys look like `sk-...` or `ghp_xxxxxxxx`.\n",
        ),
        (
            ".env.example",
            "DATABASE_URL=postgres://user:password@localhost:5432/app\nSTRIPE_SECRET_KEY=sk_test_xxx\nGITHUB_TOKEN=\nAWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX\nSLACK_TOKEN=xoxb-your-token\n",
        ),
        (
            "docs/cert.pem.md",
            "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n",
        ),
    ];
    for (p, b) in files {
        r.write(p, b);
    }
    let o = scan(&h, &r, &[]);
    let hits = s(&o.stdout).lines().count();
    assert_eq!(hits, 0, "false positives:\n{}", s(&o.stdout));
    assert_eq!(o.status.code(), Some(0));
}

/// A GitHub-shaped token ending in `n` repeated, so two are told apart.
fn numbered(n: char) -> String {
    github(&format!(
        "{}{}",
        "Zq7Rt2Lm9XbV4cKd",
        n.to_string().repeat(14)
    ))
}

fn commit(r: &Repo, message: &str) -> String {
    r.git(&["add", "-A"]);
    r.git(&["commit", "-q", "-m", message]);
    head(r)
}

fn head(r: &Repo) -> String {
    let o = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&r.0)
        .output()
        .unwrap();
    s(&o.stdout).trim().to_owned()
}

#[test]
fn history_finds_a_key_that_a_later_commit_removed() {
    let (h, r) = ready();
    r.write("a.txt", "one\n");
    commit(&r, "start");
    r.write(
        "a.txt",
        &format!("one\n++ b/two\nt = {}\nu = {SECRET}\n", numbered('1')),
    );
    let added = commit(&r, "leak");
    // Moved down, then removed: still one leak, where it first was.
    r.write("a.txt", &format!("one\n\n\nt = {}\n", numbered('1')));
    commit(&r, "move");
    r.write("a.txt", "one\n");
    commit(&r, "clean");
    assert_eq!(scan(&h, &r, &[]).status.code(), Some(0));
    let o = scan(&h, &r, &["--history"]);
    assert_eq!(o.status.code(), Some(1));
    let short = &added[..12];
    assert_eq!(
        s(&o.stdout),
        format!("a.txt:3: github-token (commit {short})\na.txt:4: DATABASE_URL (commit {short})\n")
    );
    let j = scan(&h, &r, &["--history", "--no-vault", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&j.stdout).unwrap();
    assert_eq!(v["findings"][0]["commit"], added);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn a_key_is_as_sure_as_its_surest_commit() {
    let (h, r) = (Home::new(), Repo::new());
    // Joined at run time: a scanner reading this file finds no password.
    let url = |host: &str| {
        format!(
            "url: amqps://app:{}@{host}/v\n",
            ["tR9kq2", "Lw7zP"].concat()
        )
    };
    r.write("config.yaml", &url("localhost"));
    let first = commit(&r, "local");
    assert_eq!(scan(&h, &r, &["--history"]).status.code(), Some(0));
    r.write("config.yaml", &url("mq.acme.net"));
    commit(&r, "production");
    let o = scan(&h, &r, &["--history"]);
    assert_eq!(o.status.code(), Some(1));
    let found = format!("config.yaml:1: password-in-url (commit {})", &first[..12]);
    assert_eq!(s(&o.stdout).trim(), found);
}

#[test]
fn since_reads_only_the_commits_after_it() {
    let h = Home::new();
    let r = Repo::new();
    r.write("old.txt", &numbered('1'));
    let base = commit(&r, "old leak");
    r.write("new.txt", "fine\n");
    commit(&r, "new");
    assert_eq!(scan(&h, &r, &["--since", &base]).status.code(), Some(0));
    r.write(
        "dir with space/new.txt",
        &format!("fine\n{}\n", numbered('2')),
    );
    commit(&r, "new leak");
    let o = scan(&h, &r, &["--since", &base]);
    assert!(
        s(&o.stdout).starts_with("dir with space/new.txt:2: github-token"),
        "{}",
        s(&o.stdout)
    );
    assert_eq!(s(&o.stdout).lines().count(), 1);
}

#[test]
fn a_merge_counts_only_for_what_it_adds_itself() {
    let h = Home::new();
    let r = Repo::new();
    r.write("a.txt", "a\n");
    commit(&r, "start");
    r.git(&["checkout", "-q", "-b", "work"]);
    r.write("a.txt", "mine\n");
    let mine = commit(&r, "mine");
    r.git(&["checkout", "-q", "-b", "other", "HEAD~1"]);
    r.write("a.txt", "theirs\n");
    r.write("theirs.txt", &numbered('1'));
    let theirs = commit(&r, "theirs, with an old leak");
    r.git(&["checkout", "-q", "work"]);
    // The conflict is solved with a key in it.
    let _ = std::process::Command::new("git")
        .args(["merge", "-q", "other"])
        .current_dir(&r.0)
        .output();
    r.write("a.txt", &format!("mine\ntheirs\n{}\n", numbered('2')));
    commit(&r, "merge");
    let o = scan(&h, &r, &["--since", &theirs]);
    assert!(
        s(&o.stdout).starts_with("a.txt:3: github-token"),
        "{}",
        s(&o.stdout)
    );
    assert_eq!(s(&o.stdout).lines().count(), 1);
    // Without the merge's parent the other branch's own commit counts too.
    let o = scan(&h, &r, &["--since", &mine]);
    assert_eq!(s(&o.stdout).lines().count(), 2, "{}", s(&o.stdout));
}

#[test]
fn a_scan_that_cannot_see_the_commits_says_so() {
    let h = Home::new();
    let r = Repo::new();
    for n in ["1", "2"] {
        r.write("a.txt", n);
        commit(&r, n);
    }
    let base = head(&r);
    let o = scan(&h, &r, &["--since", "--output=x"]);
    assert_ne!(o.status.code(), Some(0));
    let o = scan(&h, &r, &["--since", "nowhere"]);
    assert!(
        s(&o.stderr).contains("no commit nowhere"),
        "{}",
        s(&o.stderr)
    );
    let shallow = Repo::new();
    std::fs::remove_dir_all(&shallow.0).unwrap();
    let done = std::process::Command::new("git")
        .args(["clone", "-q", "--depth", "1"])
        .arg(format!("file://{}", r.0.display()))
        .arg(&shallow.0)
        .status()
        .unwrap();
    assert!(done.success());
    let o = scan(&h, &shallow, &["--history"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("fetch-depth: 0"), "{}", s(&o.stderr));
    assert_eq!(
        scan(&h, &shallow, &["--since", &base]).status.code(),
        Some(0)
    );
}

#[test]
fn the_ignore_file_hides_formats_but_never_a_vault_value() {
    let (h, r) = ready();
    r.write(".locksmithignore", "fixtures/\nREADME.md npm-token\n");
    r.write("web/fixtures.txt", "fine\n");
    r.write("fixtures/a.txt", &format!("{}\n{SECRET}\n", numbered('1')));
    r.write("README.md", &format!("{}\n", numbered('1')));
    let both = "README.md:1: github-token\nfixtures/a.txt:2: DATABASE_URL\n";
    assert_eq!(s(&scan(&h, &r, &[]).stdout), both);
    // The patterns count from the top, wherever the scan starts.
    assert_eq!(
        s(&scan(&h, &r, &["fixtures"]).stdout),
        "fixtures/a.txt:2: DATABASE_URL\n"
    );
    assert_eq!(
        s(&scan(&h, &r, &["fixtures/a.txt", "--no-vault"]).stdout),
        ""
    );
    r.git(&["add", "-A"]);
    assert_eq!(s(&scan(&h, &r, &["--staged"]).stdout), both);
    commit(&r, "all");
    assert_eq!(s(&scan(&h, &r, &["--history"]).stdout).lines().count(), 2);
}

/// `smith scan --transcripts` with `h` as the user's home folder.
fn scan_transcripts(h: &Home, args: &[&str]) -> Output {
    let mut full = vec!["--passphrase-stdin", "scan", "--transcripts"];
    full.extend_from_slice(args);
    let mut c = h.cmd(&full);
    c.env("HOME", &h.0);
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    let _ = ch
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes());
    ch.wait_with_output().unwrap()
}

fn transcript(h: &Home, path: &str, records: &[serde_json::Value]) {
    let path = h.0.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let lines: String = records.iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(path, lines).unwrap();
}

#[test]
fn a_key_an_agent_saw_is_found_once_in_its_session_and_never_shown() {
    use serde_json::json;
    let (h, _r) = ready();
    let key = token();
    let output =
        json!({ "type": "tool_result", "content": format!("a\n\0b\nexport T=\"{key}\"\n") });
    transcript(
        &h,
        ".claude/projects/-work-shop/one.jsonl",
        &[
            json!({ "type": "user", "message": { "content": "deploy it" } }),
            json!({ "type": "user", "message": { "content": [output] } }),
            json!({ "type": "assistant", "message": { "content": [{ "text": format!("It is {key}.") }] } }),
            json!({ "type": "user", "message": { "content": format!("db: {SECRET}") } }),
        ],
    );
    // Codex writes the arguments of a call as JSON in a string.
    let arguments = json!({ "headers": { "auth": key } }).to_string();
    transcript(
        &h,
        ".codex/sessions/2026/12/25/rollout-1.jsonl",
        &[json!({ "payload": { "name": "fetch", "arguments": arguments } })],
    );
    let o = scan_transcripts(&h, &["--json"]);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    let out = s(&o.stdout);
    assert!(!out.contains(&key) && !out.contains(SECRET));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let mut rows: Vec<_> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let path = f["path"].as_str().unwrap();
            let name = f["rule"].as_str().or(f["key"].as_str()).unwrap();
            (
                f["agent"].as_str().unwrap(),
                path.rsplit('/').next().unwrap(),
                f["line"].as_u64().unwrap(),
                name,
            )
        })
        .collect();
    rows.sort_unstable();
    assert_eq!(
        rows,
        [
            ("claude-code", "one.jsonl", 2, "github-token"),
            ("claude-code", "one.jsonl", 4, "DATABASE_URL"),
            ("codex", "rollout-1.jsonl", 1, "github-token"),
        ]
    );
    let o = scan_transcripts(&h, &[]);
    assert!(s(&o.stderr).contains("the agent has already seen it"));
}

#[test]
fn a_password_in_a_call_is_known_by_its_field_and_a_half_written_line_is_read() {
    use serde_json::json;
    // Joined at run time: a scanner reading this file finds no password.
    let password = ["Zt7-kQ2m", "Lw9vR4x"].concat();
    let h = Home::new();
    transcript(
        &h,
        ".claude/projects/p/two.jsonl",
        &[
            json!({ "input": { "user": "app", "password": password } }),
            // Neither a picture nor what only the model's maker can open holds words of the session.
            json!({ "content": [
                { "source": { "type": "base64", "media_type": "image/png", "data": token() } },
                { "type": "image", "mimeType": "image/png", "data": token() },
                { "type": "thinking", "thinking": "", "signature": token() },
                { "type": "reasoning", "encrypted_content": token() },
            ] }),
        ],
    );
    let path = h.0.join(".claude/projects/p/two.jsonl");
    let whole = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{whole}{{\"text\":\"{} and", token())).unwrap();
    let o = scan_transcripts(&h, &["--no-vault"]);
    let lines: Vec<_> = s(&o.stdout)
        .lines()
        .map(|l| l.split_once(".jsonl:").unwrap().1.to_owned())
        .collect();
    assert_eq!(lines, ["1: hard-coded-password", "3: github-token"]);
}

#[test]
fn a_key_in_what_a_tool_was_given_or_answered_is_found_whatever_its_field() {
    use serde_json::json;
    let h = Home::new();
    // Another key in each place: one key counts once in a session.
    let key = |c: &str| github(&c.repeat(30));
    let answer = json!({ "type": "base64", "data": key("B"), "signature": "x" }).to_string();
    transcript(
        &h,
        ".claude/projects/p/three.jsonl",
        &[
            json!({ "content": json!({ "data": { "token": key("C") } }).to_string() }),
            json!({ "input": { "data": format!("T={}", key("D")) } }),
            json!({ "toolUseResult": { "data": { "signature": key("E") } } }),
            json!({ "content": answer }),
        ],
    );
    // A long output is kept whole in a file of its own; the transcript has only its first lines.
    let outputs = h.0.join(".claude/projects/p/three/tool-results");
    std::fs::create_dir_all(&outputs).unwrap();
    std::fs::write(
        outputs.join("a.txt"),
        format!("1\n{{\"data\":\"{}\"}}\n", key("F")),
    )
    .unwrap();
    std::fs::write(outputs.join("b.png"), format!("\0 {}", key("G"))).unwrap();
    std::fs::write(h.0.join(".claude/projects/p/three/meta.json"), key("H")).unwrap();
    let o = scan_transcripts(&h, &["--no-vault"]);
    let mut lines: Vec<_> = s(&o.stdout)
        .lines()
        .map(|l| l.rsplit_once('/').unwrap().1.to_owned())
        .collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "a.txt:2: github-token",
            "three.jsonl:1: github-token",
            "three.jsonl:2: github-token",
            "three.jsonl:3: github-token",
            "three.jsonl:4: github-token",
        ]
    );
}

#[test]
fn a_computer_without_transcripts_is_clean_and_they_are_never_reported() {
    let h = Home::new();
    let o = scan_transcripts(&h, &["--no-vault"]);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let o = scan_transcripts(&h, &["--report", "lscan_x"]);
    assert_eq!(o.status.code(), Some(2), "{}", s(&o.stderr));
}
