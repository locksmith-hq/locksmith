//! `smith scan --report` in a GitHub Actions job, against a stub runner and a mock server: what is sent, that the key is
//! not, and when the job passes.
mod common;

use common::{Home, Repo, github};
use serde_json::{Value, json};
use std::process::Output;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SOURCE: &str = "lscan_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const IDENTITY: &str = "eyJhbGciOiJSUzI1NiJ9.EXTERNAL_CANARY_0123456789.EXTSIG_CANARY";

/// A key-shaped string, a different one for each letter.
fn key(letter: char) -> String {
    github(&letter.to_string().repeat(30))
}

struct Ci {
    home: Home,
    repo: Repo,
    server: MockServer,
}

impl Ci {
    /// A server that knows the source and answers each report with `reported`.
    async fn new(settings: Value, reported: ResponseTemplate) -> Self {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/idtoken"))
            .and(query_param("audience", SOURCE))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": IDENTITY })))
            .mount(&server)
            .await;
        let mut job = json!({ "fingerprint_key": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=" });
        for (k, v) in settings.as_object().unwrap() {
            job[k] = v.clone();
        }
        Mock::given(method("POST"))
            .and(path("/v1/scan/jobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(job))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/scan/reports"))
            .respond_with(reported)
            .mount(&server)
            .await;
        Self {
            home: Home::new(),
            repo: Repo::new(),
            server,
        }
    }

    fn commit(&self, file: &str, text: &str) -> String {
        self.repo.write(file, text);
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-q", "-m", "x"]);
        let head = self.repo.git(&["rev-parse", "HEAD"]).stdout;
        String::from_utf8(head).unwrap().trim().to_owned()
    }

    async fn scan(&self, how: &[&str], identity: bool) -> Output {
        let uri = self.server.uri();
        let mut args = vec!["scan", "--report", SOURCE, "--control-plane-url", &uri];
        args.extend_from_slice(how);
        let mut c = self.home.cmd(&args);
        c.current_dir(&self.repo.0)
            .env_remove("GITHUB_ACTIONS")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
        if identity {
            c.env("GITHUB_ACTIONS", "true")
                .env("ACTIONS_ID_TOKEN_REQUEST_URL", format!("{uri}/idtoken?v=2"))
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner");
        }
        tokio::task::spawn_blocking(move || c.spawn().unwrap().wait_with_output().unwrap())
            .await
            .unwrap()
    }

    /// The bodies sent to `/v1/scan/reports`.
    async fn reports(&self) -> Vec<Value> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/v1/scan/reports")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let hash = sha2::Sha256::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_reports_each_key_once_and_never_the_key() {
    let ci = Ci::new(
        json!({ "ignore_paths": ["fixtures/"] }),
        ok(json!({ "new": 2, "open": 2, "closed": [] })),
    )
    .await;
    let first = ci.commit("a.txt", &format!("one\nt = {}\n", key('A')));
    ci.commit("b.txt", &format!("t = {}\nu = {}\n", key('A'), key('B')));
    ci.commit("fixtures/c.txt", &format!("t = {}\n", key('C')));

    let o = ci.scan(&["--history"], true).await;
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert!(err(&o).contains("2 new, 2 open"), "{}", err(&o));

    let sent = ci.reports().await;
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (&sent[0]["source"], &sent[0]["token"]),
        (&json!(SOURCE), &json!(IDENTITY))
    );
    let findings = sent[0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    // The place it was first in, however many hold it now.
    assert_eq!(
        (
            &findings[0]["path"],
            &findings[0]["line"],
            &findings[0]["commit"],
            &findings[0]["places"]
        ),
        (&json!("a.txt"), &json!(2), &json!(first), &json!(2))
    );
    assert_eq!(findings[0]["confidence"], "high");
    assert_ne!(findings[0]["fingerprint"], findings[1]["fingerprint"]);
    let all = format!("{sent:?}{}{}", String::from_utf8_lossy(&o.stdout), err(&o));
    for k in ['A', 'B', 'C'] {
        assert!(!all.contains(&key(k)));
    }
    assert!(!String::from_utf8_lossy(&o.stdout).contains("fixtures"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finding_a_user_closed_does_not_fail_the_job() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 1, "open": 1 }))).await;
    ci.commit("a.txt", &format!("t = {}\n", key('A')));
    assert_eq!(ci.scan(&[], true).await.status.code(), Some(1));
    let print = ci.reports().await[0]["findings"][0]["fingerprint"].clone();

    let ci = Ci::new(
        json!({}),
        ok(json!({ "new": 0, "open": 0, "closed": [print] })),
    )
    .await;
    ci.commit("a.txt", &format!("t = {}\n", key('A')));
    let o = ci.scan(&[], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(o.stdout.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_whole_scan_says_that_a_repository_is_clean() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 0, "open": 0, "closed": [] }))).await;
    let start = ci.commit("a.txt", "one\n");
    ci.commit("a.txt", "two\n");
    let o = ci.scan(&["--since", &start], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(ci.server.received_requests().await.unwrap().is_empty());

    let o = ci.scan(&["--history"], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert_eq!(ci.reports().await[0]["findings"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_that_cannot_report_still_finds_keys() {
    let ci = Ci::new(json!({}), ResponseTemplate::new(503)).await;
    ci.commit("a.txt", "one\n");
    // A clean repository does not fail because the server is down.
    let o = ci.scan(&["--history"], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(err(&o).contains("not reported"), "{}", err(&o));

    ci.commit("a.txt", &format!("t = {}\n", key('A')));
    // A pull request from a fork gets no identity.
    for identity in [true, false] {
        let o = ci.scan(&["--history"], identity).await;
        assert_eq!(o.status.code(), Some(1));
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            out.contains("github-token") && out.contains("a.txt:1"),
            "{out}"
        );
        assert!(err(&o).contains("not reported"), "{}", err(&o));
        assert_eq!(err(&o).contains("fork"), !identity, "{}", err(&o));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_the_server_refuses_fails_the_job_and_says_what_to_do() {
    for (status, says) in [
        (401, "copy the workflow again"),
        (403, "another repository"),
        (409, "leave paths out"),
        (400, "different versions"),
    ] {
        let ci = Ci::new(json!({}), ResponseTemplate::new(status)).await;
        ci.commit("a.txt", "one\n");
        let o = ci.scan(&["--history"], true).await;
        assert!(!o.status.success());
        assert!(err(&o).contains(says), "{status}: {}", err(&o));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_what_is_shown_is_reported_at_its_surest() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 1, "open": 1 }))).await;
    let line = |v: &str| format!("billing_api_key = \"{v}\"\n");
    let (used, sample) = (
        format!("{}{}", "Vb7Qp2xLzT", "9dKe3MwR5s"),
        format!("{}{}", "kT4mZq8Wn2", "Lx6RvB9cYp"),
    );
    ci.commit("app.py", &line(&used));
    ci.commit("tests/a.py", &(line(&used) + &line(&sample)));

    ci.scan(&[], true).await;
    ci.scan(&["--confidence", "low"], true).await;
    let sent = ci.reports().await;
    let of = |report: &Value| -> Vec<(Value, Value)> {
        let findings = report["findings"].as_array().unwrap();
        findings
            .iter()
            .map(|f| (f["confidence"].clone(), f["places"].clone()))
            .collect()
    };
    assert_eq!(of(&sent[0]), [(json!("medium"), json!(1))]);
    assert_eq!(
        of(&sent[1]),
        [(json!("medium"), json!(2)), (json!("low"), json!(1))]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_sure_find_stops_the_merge_and_each_is_noted_on_its_line() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 1, "open": 1 }))).await;
    let value = format!("{}{}", "Vb7Qp2xLzT", "9dKe3MwR5s");
    ci.commit("app.py", &format!("billing_api_key = \"{value}\"\n"));
    let how = ["--history", "--fail-on", "high"];
    let o = ci.scan(&how, true).await;
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{out}{}", err(&o));
    assert!(
        out.starts_with("::warning file=app.py,line=1,title="),
        "{out}"
    );
    assert!(err(&o).contains("not sure enough to fail"), "{}", err(&o));
    // It is in the workspace all the same.
    assert_eq!(ci.reports().await[0]["findings"][0]["confidence"], "medium");

    // A file name cannot start a command of its own (git writes its line break as `\n`).
    ci.commit("b\n::notice::x,y.txt", &format!("t = {}\n", key('A')));
    let o = ci.scan(&how, true).await;
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert_eq!(out.lines().count(), 2, "{out}");
    let error = out.lines().find(|l| l.starts_with("::error ")).unwrap();
    assert!(
        error.starts_with(r"::error file=b\n%3A%3Anotice%3A%3Ax%2Cy.txt,line=1,title="),
        "{error}"
    );
    assert!(!out.contains(&key('A')) && !out.contains(&value));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guess_can_fail_the_scan_and_is_still_called_a_guess() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 1, "open": 1 }))).await;
    let value = format!("{}{}", "Vb7Qp2xLzT", "9dKe3MwR5s");
    ci.commit("tests/a.py", &format!("billing_api_key = \"{value}\"\n"));
    // Low, so shown only because it is asked to fail the scan.
    let o = ci.scan(&["--history"], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let o = ci.scan(&["--history", "--fail-on", "low"], true).await;
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(1), "{out}{}", err(&o));
    let (place, said) = out.trim_end().split_once("::tests/a.py:1: ").unwrap();
    assert!(place.starts_with("::error file=tests/a.py,line=1,title="));
    let rule = place.rsplit("%3A ").next().unwrap();
    assert!(
        said.starts_with(&format!("{rule} (commit ")) && said.contains("This looks like a secret"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_found_goes_along_sealed_when_the_workspace_compares_it() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let private = ls_envelope::SealPrivateKey::generate().unwrap();
    let public = b64.encode(private.public_key().to_bytes());
    let ci = Ci::new(
        json!({ "seal_key": { "public_key": public, "key_ref": "sk_x" } }),
        ok(json!({ "new": 1, "open": 1 })),
    )
    .await;
    ci.commit("a.txt", &format!("t = {}\nu = {}\n", key('A'), key('A')));
    let name = sha256(&private.public_key().to_bytes());
    let o = ci.scan(&["--seal-key", &name], true).await;
    assert!(!err(&o).contains("not the one this workflow names"));

    let sent = ci.reports().await.remove(0);
    assert!(!sent.to_string().contains(&key('A')));
    let blob = |name: &str| b64.decode(sent["sealed"][name].as_str().unwrap()).unwrap();
    let sealed = ls_envelope::SealedShare {
        ciphertext: blob("ciphertext"),
        wrapped_dek: blob("wrapped_dek"),
    };
    // Bound to the source, and named as the finding is.
    assert!(ls_envelope::open_found("lscan_other", &private, &sealed).is_err());
    let found = ls_envelope::open_found(SOURCE, &private, &sealed).unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].value.expose() == key('A').as_bytes());
    let print: String = found[0]
        .fingerprint
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(sent["findings"][0]["fingerprint"], json!(print));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_workspace_that_does_not_compare_is_sent_no_value() {
    for seal_key in [json!(null), json!({ "public_key": "bm90IGEga2V5" })] {
        let ci = Ci::new(
            json!({ "seal_key": seal_key }),
            ok(json!({ "new": 1, "open": 1 })),
        )
        .await;
        ci.commit("a.txt", &format!("t = {}\n", key('A')));
        ci.scan(&["--seal-key", &sha256(b"not a key")], true).await;
        let sent = ci.reports().await.remove(0);
        assert!(sent.get("sealed").is_none());
        assert_eq!(sent["findings"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_key_leaves_the_job_for_a_public_key_the_workflow_does_not_name() {
    use base64::Engine as _;
    // A server that wants to read the keys answers with a key of its own.
    let own = ls_envelope::SealPrivateKey::generate().unwrap();
    let public = base64::engine::general_purpose::STANDARD.encode(own.public_key().to_bytes());
    let other = sha256(b"the workspace's key");
    for (how, said) in [(vec![], false), (vec!["--seal-key", other.as_str()], true)] {
        let ci = Ci::new(
            json!({ "seal_key": { "public_key": public } }),
            ok(json!({ "new": 1, "open": 1 })),
        )
        .await;
        ci.commit("a.txt", &format!("t = {}\n", key('A')));
        let o = ci.scan(&how, true).await;
        assert_eq!(err(&o).contains("not the one this workflow names"), said);
        let sent = ci.reports().await.remove(0);
        assert!(sent.get("sealed").is_none());
        assert_eq!(sent["findings"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_printed_in_a_job_is_reported_with_its_job_and_line() {
    let ci = Ci::new(json!({}), ok(json!({ "new": 1, "open": 1, "closed": [] }))).await;
    let time = "2026-12-25T13:34:23.5407902Z";
    let whole = key('A');
    let (start, end) = whole.split_at(12);
    // Colours in the middle of the key, as a tool that marks a match prints them.
    ci.repo.write(
        "logs/build (1).log",
        &format!(
            "\u{feff}{time} start\n{time} T={start}\u{1b}[1;31m{end}\u{1b}[0m\n{time} {}\n",
            key('A')
        ),
    );
    ci.repo.write("logs/clean.log", &format!("{time} ok\n"));

    let o = ci.scan(&["--job-logs", "logs"], true).await;
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    let sent = ci.reports().await;
    let findings = sent[0]["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(
        (&findings[0]["path"], &findings[0]["line"]),
        (&json!("job-log/build (1)"), &json!(2))
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("can read its logs"), "{out}");
    assert!(!format!("{sent:?}{out}{}", err(&o)).contains(&key('A')));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_named_like_a_folder_left_out_is_still_reported() {
    let ci = Ci::new(
        json!({ "ignore_paths": ["test", "docs/", "job-log/lint"] }),
        ok(json!({ "new": 2, "open": 2, "closed": [] })),
    )
    .await;
    for (job, letter) in [("test", 'A'), ("docs", 'B'), ("lint", 'C')] {
        ci.repo
            .write(&format!("logs/{job}.log"), &format!("T={}\n", key(letter)));
    }
    let o = ci.scan(&["--job-logs", "logs"], true).await;
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    let sent = ci.reports().await;
    let mut paths: Vec<&str> = sent[0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["job-log/docs", "job-log/test"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_logs_send_nothing_and_a_folder_that_is_not_there_is_an_error() {
    let ci = Ci::new(json!({}), ok(json!({}))).await;
    ci.repo
        .write("logs/a.log", "2026-12-25T13:34:23.5407902Z ok\n");
    let o = ci.scan(&["--job-logs", "logs"], true).await;
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let o = ci.scan(&["--job-logs", "gone"], true).await;
    assert!(!o.status.success() && err(&o).contains("not a folder"));
    assert!(ci.reports().await.is_empty());
}
