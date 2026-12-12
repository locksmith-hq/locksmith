//! A workspace's own check of its ledger (self-host trial 6): `GET /v1/audit/status` names the
//! checkpoint key and gives the latest checkpoint's signature and signed bytes, and
//! `GET /v1/audit/ledger` pages a copy of the whole chain, for owners and admins, that verifies
//! offline against that checkpoint. Projects and their environments are recorded when made.
//! Uses a throwaway `postgres:18` container (testcontainers; needs Docker).

mod common;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::people::World;
use ls_audit::export::{parse_checkpoint_line, parse_event_line};
use ls_audit::verifier::{KeyRing, verify_org};
use ls_audit::{CheckpointBody, SignedCheckpoint};
use ls_control_plane::checkpoint::{CheckpointSigner, LocalSigner};
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

fn signer() -> LocalSigner {
    LocalSigner::from_seed(Zeroizing::new([42; 32]))
}

/// Sign a checkpoint at the org's head, as the checkpoint job does.
async fn checkpoint(w: &World, org: Uuid) {
    let mut c = w.pg.admin().await;
    let (seq, hash): (i64, Vec<u8>) =
        sql::query_as("SELECT seq, hash FROM audit_heads WHERE org_id = $1")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let at_micros = 1_796_083_200_000_000_i64;
    let body = CheckpointBody {
        org_id: org,
        seq: u64::try_from(seq).unwrap(),
        hash: hash.as_slice().try_into().unwrap(),
        at_micros,
    };
    let signed = signer().sign(&body.message()).await.unwrap();
    sql::query(
        "INSERT INTO audit_checkpoints (org_id, seq, hash, at, key_id, signature) \
         VALUES ($1, $2, $3, to_timestamp($4::double precision / 1000000), $5, $6)",
    )
    .bind(org)
    .bind(seq)
    .bind(hash)
    .bind(at_micros)
    .bind(signed.key_id)
    .bind(signed.signature)
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_copy_of_the_ledger_verifies_against_the_signed_checkpoint_the_status_names() {
    let key = signer().public_key().unwrap();
    let w = World::start_with({
        let key = key.clone();
        move |s| s.with_checkpoint_key(key)
    })
    .await;
    let olga = w.person("olga").await;
    for i in 0..30 {
        w.as_("olga")
            .post("/v1/projects", json!({ "name": format!("p{i}") }))
            .await
            .expect(StatusCode::CREATED);
    }
    let kinds: Vec<String> = w.ledger(olga.org).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds.iter().filter(|k| *k == "project.created").count(), 30);
    assert!(kinds.iter().filter(|k| *k == "environment.created").count() >= 30);
    checkpoint(&w, olga.org).await;

    // The status names the key and gives the checkpoint's signature over the bytes it shows.
    let status = w
        .as_("olga")
        .get("/v1/audit/status")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(status["checkpoint_key"]["key_id"], key.key_id);
    let public = STANDARD
        .decode(status["checkpoint_key"]["public_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(public, key.public_key);
    let mut ring = KeyRing::new();
    ring.insert(key.key_id.clone(), &public).unwrap();
    let cp = &status["latest_checkpoint"];
    let message = STANDARD
        .decode(cp["signed_message"].as_str().unwrap())
        .unwrap();
    let body = CheckpointBody::from_message(&message).unwrap();
    assert_eq!(body.seq, cp["seq"].as_u64().unwrap());
    assert_eq!(hex::encode(body.hash), cp["digest"].as_str().unwrap());
    let signed = SignedCheckpoint {
        body,
        key_id: cp["key_id"].as_str().unwrap().to_owned(),
        signature: hex::decode(cp["signature"].as_str().unwrap()).unwrap(),
    };
    assert!(ring.check(&signed).is_ok());

    // The ledger, page by page, verifies offline against that checkpoint.
    let (mut records, mut checkpoints, mut after, mut pages) = (Vec::new(), Vec::new(), 0, 0);
    loop {
        let page = w
            .as_("olga")
            .get(&format!("/v1/audit/ledger?after={after}&limit=40"))
            .await
            .expect(StatusCode::OK)
            .body;
        pages += 1;
        for l in page["events"].as_array().unwrap() {
            records.push(parse_event_line(l).expect("an event line parses"));
        }
        for l in page["checkpoints"].as_array().unwrap() {
            checkpoints.push(parse_checkpoint_line(l).expect("a checkpoint line parses"));
        }
        match page["next_after"].as_u64() {
            Some(next) => after = next,
            None => break,
        }
    }
    assert!(pages >= 3, "{pages}");
    assert_eq!(records.len(), kinds.len());
    assert_eq!(checkpoints.len(), 1);
    let report = verify_org(olga.org, &records, &checkpoints, &ring);
    assert!(report.ok(), "{report:?}");
    // An edited line no longer verifies.
    records[3].outcome = "denied".into();
    assert!(!verify_org(olga.org, &records, &checkpoints, &ring).ok());
}

#[tokio::test]
async fn the_event_list_pages_past_a_hundred_and_the_ledger_copy_is_for_owners_and_admins() {
    let w = World::start().await;
    let olga = w.person("olga").await;
    let mia = w.person("mia").await;
    w.plant(olga.org, mia.id, "member").await;
    for i in 0..30 {
        w.as_("olga")
            .post("/v1/projects", json!({ "name": format!("p{i}") }))
            .await
            .expect(StatusCode::CREATED);
    }
    let total = w.ledger(olga.org).await.len();
    assert!(total > 100, "{total}");
    let (mut seen, mut cursor) = (0, None::<String>);
    loop {
        let uri = match &cursor {
            Some(c) => format!("/v1/audit/events?limit=100&cursor={c}"),
            None => "/v1/audit/events?limit=100".to_owned(),
        };
        let page: Value = w.as_("olga").get(&uri).await.expect(StatusCode::OK).body;
        seen += page["items"].as_array().unwrap().len();
        match page["next"].as_str() {
            Some(n) => cursor = Some(n.to_owned()),
            None => break,
        }
    }
    assert_eq!(seen, total);
    // A member's Activity is filtered, so the whole chain is not theirs to copy.
    for uri in ["/v1/audit/ledger", "/v1/audit/ledger?limit=0"] {
        let r = w.as_("mia").org(olga.org).get(uri).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    w.as_("olga")
        .get("/v1/audit/ledger?limit=1001")
        .await
        .expect(StatusCode::BAD_REQUEST);
    // No key known (signed through a key service): the status says nothing about one.
    let status = w.as_("olga").get("/v1/audit/status").await.body;
    assert!(status.get("checkpoint_key").is_none(), "{status}");
}
