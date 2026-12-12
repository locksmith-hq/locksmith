//! `locksmith-audit pull`: a workspace's copy of its ledger from the API, checked offline against
//! the signed checkpoints, through the real binary and a stand-in API.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{KEY_ID, OTHER_SEED, SEED, fixture_public_key, ledger, run, sign, write_config};
use ls_audit::export::{checkpoint_line, event_line};
use ls_audit::{Record, SignedCheckpoint};
use serde_json::{Value, json};
use sha2::Digest;
use tempfile::TempDir;
use uuid::Uuid;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_00000000000c);
const TOKEN: &str = "test-only-owner-token";

fn page(events: &[Record], cps: &[SignedCheckpoint], next: Option<u64>) -> Value {
    let mut v = json!({
        "events": events.iter().map(event_line).collect::<Vec<_>>(),
        "checkpoints": cps.iter().map(checkpoint_line).collect::<Vec<_>>(),
    });
    if let Some(n) = next {
        v["next_after"] = json!(n);
    }
    v
}

/// A stand-in API serving `records` in pages of five, with `cps`, and naming the golden key.
async fn api(records: &[Record], cps: &[SignedCheckpoint]) -> MockServer {
    let server = MockServer::start().await;
    let public = fixture_public_key();
    Mock::given(method("GET"))
        .and(path("/v1/audit/status"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "head_seq": records.len(),
            "checkpoint_key": {
                "key_id": KEY_ID,
                "public_key": STANDARD.encode(public),
                "fingerprint": hex::encode(sha2::Sha256::digest(public)),
            }
        })))
        .mount(&server)
        .await;
    let mut after = 0usize;
    loop {
        let to = (after + 5).min(records.len());
        let chunk = &records[after..to];
        let in_chunk: Vec<SignedCheckpoint> = cps
            .iter()
            .filter(|c| c.body.seq as usize > after && c.body.seq as usize <= to)
            .cloned()
            .collect();
        let next = (to < records.len()).then_some(to as u64);
        Mock::given(method("GET"))
            .and(path("/v1/audit/ledger"))
            .and(query_param("after", after.to_string().as_str()))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(chunk, &in_chunk, next)))
            .mount(&server)
            .await;
        if to == after {
            break;
        }
        after = to;
    }
    server
}

fn pull(server: &MockServer, dir: &TempDir, config: Option<&std::path::Path>) -> common::Run {
    let target = dir.path().join("copy");
    let mut args = vec![
        "pull".to_owned(),
        "--url".to_owned(),
        server.uri(),
        "--dir".to_owned(),
        target.to_str().unwrap().to_owned(),
    ];
    if let Some(c) = config {
        args.extend(["--config".to_owned(), c.to_str().unwrap().to_owned()]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&args, &[("LOCKSMITH_TOKEN", TOKEN)])
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pulled_copy_verifies_and_a_second_pull_goes_on_from_it() {
    let l = ledger(ORG, 12);
    let cps = [sign(&SEED, ORG, 8, l[7].hash)];
    let server = api(&l, &cps).await;
    let dir = TempDir::new().unwrap();
    let first = pull(&server, &dir, None);
    assert_eq!(first.code, 0, "{}{}", first.stdout, first.stderr);
    assert!(
        first.stdout.contains("pulled 12 events and 1 checkpoints"),
        "{}",
        first.stdout
    );
    assert!(first.stdout.contains(KEY_ID), "{}", first.stdout);
    assert!(!first.stdout.contains(TOKEN) && !first.stderr.contains(TOKEN));
    // Nothing new: the copy still verifies, against a pinned key this time.
    let cfg = dir.path().join("keys.json");
    write_config(&cfg);
    let again = pull(&server, &dir, Some(&cfg));
    assert_eq!(again.code, 0, "{}{}", again.stdout, again.stderr);
    assert!(again.stdout.contains("pulled 0 events"), "{}", again.stdout);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rewritten_event_or_a_checkpoint_by_an_untrusted_key_fails() {
    let mut l = ledger(ORG, 10);
    let cps = [sign(&SEED, ORG, 8, l[7].hash)];
    l[2].outcome = "denied".into();
    let server = api(&l, &cps).await;
    let dir = TempDir::new().unwrap();
    let r = pull(&server, &dir, None);
    assert_eq!(r.code, 1, "{}{}", r.stdout, r.stderr);
    // The page is refused before anything of it is written: the copy never holds it.
    assert!(r.stderr.contains("at seq 3 (hash)"), "{}", r.stderr);

    // A server that signs with a key the operator did not publish.
    let l = ledger(ORG, 10);
    let forged = [sign(&OTHER_SEED, ORG, 8, l[7].hash)];
    let server = api(&l, &forged).await;
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("keys.json");
    write_config(&cfg);
    let r = pull(&server, &dir, Some(&cfg));
    assert_eq!(r.code, 1, "{}{}", r.stdout, r.stderr);
}

#[test]
fn a_plain_http_address_other_than_localhost_is_refused() {
    for url in [
        "http://locksmith.example",
        "http://localhost.attacker.example",
        "http://127.0.0.1.nip.io",
    ] {
        let r = run(
            &["pull", "--url", url, "--dir", "/tmp/x"],
            &[("LOCKSMITH_TOKEN", TOKEN)],
        );
        assert_eq!(r.code, 2, "{url}: {}", r.stderr);
        assert!(r.stderr.contains("https"), "{url}: {}", r.stderr);
    }
}

#[tokio::test]
async fn a_server_that_pairs_another_key_with_the_real_fingerprint_is_refused() {
    let server = MockServer::start().await;
    let honest = fixture_public_key();
    let other = [7u8; 32];
    Mock::given(method("GET"))
        .and(path("/v1/audit/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "head_seq": 0,
            "checkpoint_key": {
                "key_id": KEY_ID,
                "public_key": STANDARD.encode(other),
                "fingerprint": hex::encode(sha2::Sha256::digest(honest)),
            }
        })))
        .mount(&server)
        .await;
    let api = locksmith_audit::pull::Api::new(&server.uri(), TOKEN.to_owned().into()).unwrap();
    let Err(err) = api.server_key().await else {
        panic!("a key whose fingerprint does not match was taken");
    };
    let err = err.to_string();
    assert!(err.contains("does not match its public_key"), "{err}");
}
