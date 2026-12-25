//! Secret scanning: the repositories of a workspace, what their CI jobs report with the token GitHub signs for them
//! (a stub issuer here), and what users do with the findings.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use common::people::{Reply, World};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::AppState;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use ls_control_plane::auth::issuers::{IssuerAccess, IssuerRegistry};
use ls_control_plane::authenticator::reseal_all;
use ls_control_plane::db::{PoolSettings, sql, sql::PgConnection};
use ls_control_plane::live::{LiveBus, Topic};
use ls_control_plane::project_access::{AccessFuture, Caller, ProjectAccessSource, ProjectScope};
use ls_control_plane::scan_marks::{FoundMarks, MarkError, MarkFuture, ScanMarks, SealedFound};
use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyFuture, SealKeySource};
use p256::pkcs8::EncodePrivateKey as _;
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_core::connection::Connection as _;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const PRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// Signs with the key of the first byte, and trusts those of the others too.
fn signer(seeds: &[u8]) -> AgentTokenSigner {
    let seeds: Vec<String> = seeds.iter().map(|b| B64.encode([*b; 32])).collect();
    AgentTokenSigner::from_base64_seed(&seeds.join(",")).unwrap()
}

struct Ci {
    w: World,
    org: Uuid,
    issuer: MockServer,
    key: p256::ecdsa::SigningKey,
    live: LiveBus,
}

impl Ci {
    /// A workspace of alice's, and a stand-in for GitHub's token issuer.
    async fn start() -> Self {
        Self::start_with(|state| state).await
    }

    async fn start_with(configure: impl FnOnce(AppState) -> AppState) -> Self {
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        });
        let issuer = MockServer::start().await;
        let url = issuer.uri();
        for (at, body) in [
            (
                "/.well-known/openid-configuration",
                json!({ "issuer": url, "jwks_uri": format!("{url}/jwks") }),
            ),
            ("/jwks", json!({ "keys": [jwk] })),
        ] {
            Mock::given(method("GET"))
                .and(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&issuer)
                .await;
        }
        let live = LiveBus::default();
        let bus = live.clone();
        let w = World::start_on(
            |state| {
                configure(state)
                    .with_agent_signer(signer(&[0x5a]))
                    .with_workload_verifier(ExternalVerifier::new(
                        IssuerRegistry::new(IssuerAccess {
                            allow_private_hosts: true,
                        })
                        .unwrap(),
                        DEFAULT_MAX_LIFETIME,
                    ))
            },
            move |pg| pg.app_db(PoolSettings::default()).with_live(bus),
        )
        .await;
        let made = w
            .as_("alice")
            .post("/v1/orgs", json!({ "name": "Acme" }))
            .await
            .expect(StatusCode::CREATED);
        let org = w.internal_id(made.body["id"].as_str().unwrap()).await;
        Self {
            w,
            org,
            issuer,
            key,
            live,
        }
    }

    /// Adds a repository and has the stub sign for it. Its id and its handle.
    async fn source(&self, name: &str) -> (String, String) {
        let made = self
            .w
            .as_("alice")
            .org(self.org)
            .post("/v1/scan/sources", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
        let mut c = self.w.pg.admin().await;
        sql::query("UPDATE scan_sources SET issuer = $1")
            .bind(self.issuer.uri())
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        let text = |key: &str| made.body[key].as_str().unwrap().to_owned();
        (text("id"), text("handle"))
    }

    fn token(&self, audience: &str, repository: &str, repository_id: &str) -> String {
        self.token_at(audience, repository, repository_id, COMMIT)
    }

    fn token_at(
        &self,
        audience: &str,
        repository: &str,
        repository_id: &str,
        commit: &str,
    ) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("k1".to_owned());
        let der = self.key.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(
            &header,
            &json!({
                "iss": self.issuer.uri(), "aud": audience, "sub": format!("repo:{repository}:ref:refs/heads/main"),
                "repository": repository, "repository_id": repository_id, "sha": commit,
                "iat": now, "nbf": now, "exp": now + 300,
            }),
            &EncodingKey::from_ec_der(der.as_bytes()),
        )
        .unwrap()
    }

    async fn job(&self, handle: &str, token: &str) -> Reply {
        self.w
            .anonymous()
            .post("/v1/scan/jobs", json!({ "source": handle, "token": token }))
            .await
    }

    async fn report(&self, handle: &str, token: &str, findings: Value) -> Reply {
        self.w
            .anonymous()
            .post(
                "/v1/scan/reports",
                json!({ "source": handle, "token": token, "findings": findings }),
            )
            .await
    }

    async fn findings(&self, query: &str) -> Vec<Value> {
        self.w
            .as_("alice")
            .org(self.org)
            .get(&format!("/v1/scan/findings{query}"))
            .await
            .expect(StatusCode::OK)
            .body["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn sources(&self) -> Vec<Value> {
        self.w
            .as_("alice")
            .org(self.org)
            .get("/v1/scan/sources")
            .await
            .expect(StatusCode::OK)
            .body["items"]
            .as_array()
            .unwrap()
            .clone()
    }
}

fn found(fingerprint: &str) -> Value {
    json!({
        "fingerprint": fingerprint, "rule": "aws-access-token", "path": "src/main.rs", "line": 12,
        "commit": COMMIT, "places": 2, "confidence": "medium",
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_reports_what_it_found_and_a_user_closes_it() {
    let ci = Ci::start().await;
    let (id, handle) = ci.source("Acme/api").await;
    assert!(handle.starts_with("lscan_"));
    let token = ci.token(&handle, "acme/api", "42");

    let job = ci.job(&handle, &token).await.expect(StatusCode::OK);
    let key = job.body["fingerprint_key"].as_str().unwrap();
    assert_eq!(B64.decode(key).unwrap().len(), 32);
    assert_eq!(job.body["rules_off"], json!([]));

    let mut live = ci.live.subscribe();
    let first = ci
        .report(&handle, &token, json!([found(PRINT), found(OTHER)]))
        .await
        .expect(StatusCode::OK);
    // Open consoles hear of it.
    let told = live.try_recv().unwrap();
    assert_eq!(told.org_id, ci.org);
    assert!(told.topics.contains(&Topic::Syncs));
    assert_eq!(first.body, json!({ "new": 2, "open": 2, "closed": [] }));
    // The same scan again adds nothing.
    let again = ci
        .report(&handle, &token, json!([found(PRINT)]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(again.body, json!({ "new": 0, "open": 2, "closed": [] }));

    let listed = ci.findings("").await;
    assert_eq!(listed.len(), 2);
    let one = &listed[0];
    assert_eq!(one["source_id"], json!(id));
    // The name as GitHub spells it.
    assert_eq!(one["source"], "acme/api");
    assert_eq!(
        (&one["rule"], &one["path"], &one["line"], &one["places"]),
        (
            &json!("aws-access-token"),
            &json!("src/main.rs"),
            &json!(12),
            &json!(2)
        )
    );
    assert_eq!(one["confidence"], "medium");
    assert!(one.get("fingerprint").is_none());

    let source = &ci.sources().await[0];
    assert_eq!(source["open_findings"], 2);
    assert_eq!(source["last_commit"], COMMIT);

    let finding = format!("/v1/scan/findings/{}", one["id"].as_str().unwrap());
    let alice = || ci.w.as_("alice").org(ci.org);
    for wrong in [
        json!({ "state": "resolved" }),
        json!({ "state": "resolved", "reason": "example" }),
        json!({ "state": "open", "reason": "rotated" }),
    ] {
        alice()
            .patch(&finding, wrong)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let closed = alice()
        .patch(
            &finding,
            json!({ "state": "resolved", "reason": "rotated" }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(closed.body["state"], "resolved");
    assert!(
        closed.body["decided_by"]
            .as_str()
            .unwrap()
            .starts_with("usr_")
    );
    // History still holds it: another report does not open it again.
    let after = ci
        .report(&handle, &token, json!([found(PRINT), found(OTHER)]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        (&after.body["new"], &after.body["open"]),
        (&json!(0), &json!(1))
    );
    // The job learns which of its findings need not fail it.
    let closed = after.body["closed"].as_array().unwrap();
    assert!(
        closed.len() == 1 && (closed[0] == PRINT || closed[0] == OTHER),
        "{closed:?}"
    );
    assert_eq!(ci.findings("?state=open").await.len(), 1);
    assert_eq!(ci.findings("?state=resolved").await.len(), 1);
    assert_eq!(ci.findings(&format!("?source_id={id}")).await.len(), 2);
    alice()
        .patch(&finding, json!({ "state": "open" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(ci.findings("?state=open").await.len(), 2);

    let ledger = ci.w.ledger(ci.org).await;
    let kinds: Vec<&str> = ledger.iter().map(|e| e.0.as_str()).collect();
    assert!(kinds.contains(&"scan.source_added"));
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == "scan.finding_decided")
            .count(),
        2
    );
    assert!(!format!("{ledger:?}").contains("src/main.rs"));
}

#[tokio::test(flavor = "multi_thread")]
async fn findings_come_newest_first_a_page_at_a_time() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    for n in 0..3 {
        ci.report(&handle, &token, json!([found(&format!("{n:064x}"))]))
            .await
            .expect(StatusCode::OK);
    }
    let all: Vec<Value> = ci.findings("").await;
    let page =
        ci.w.as_("alice")
            .org(ci.org)
            .get("/v1/scan/findings?limit=2")
            .await
            .expect(StatusCode::OK);
    assert_eq!(page.body["items"], json!(all[..2]));
    let next = page.body["next"].as_str().unwrap();
    assert_eq!(
        ci.findings(&format!("?limit=2&cursor={next}")).await,
        all[2..]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finding_is_found_by_its_file_its_rule_and_how_sure_it_is() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let mut sure = found(PRINT);
    sure["confidence"] = json!("high");
    sure["path"] = json!("deploy/Prod_100%.env");
    ci.report(&handle, &token, json!([sure, found(OTHER)]))
        .await
        .expect(StatusCode::OK);
    let count = async |query: &str| ci.findings(query).await.len();
    assert_eq!(count("?confidence=high").await, 1);
    assert_eq!(count("?confidence=low").await, 0);
    assert_eq!(count("?search=PROD_1").await, 1);
    // No character of it is a pattern.
    assert_eq!(count("?search=prod%25100").await, 0);
    assert_eq!(count("?search=aws-access").await, 2);
    // The name of the rule as the console writes it.
    assert_eq!(count("?search=AWS%20access").await, 2);
    assert_eq!(count("?search=%20").await, 2);
    assert_eq!(count("?search=main.rs&confidence=medium").await, 1);
    let alice = || ci.w.as_("alice").org(ci.org);
    alice()
        .get(&format!("/v1/scan/findings?search={}", "a".repeat(201)))
        .await
        .expect(StatusCode::BAD_REQUEST);

    let listed = &ci.findings("?confidence=high").await[0];
    let one = format!("/v1/scan/findings/{}", listed["id"].as_str().unwrap());
    assert_eq!(&alice().get(&one).await.expect(StatusCode::OK).body, listed);
    ci.w.as_("carol")
        .post("/v1/orgs", json!({ "name": "Other" }))
        .await
        .expect(StatusCode::CREATED);
    ci.w.as_("carol")
        .get(&one)
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_repositorys_own_job_is_believed() {
    let ci = Ci::start().await;
    let (id, handle) = ci.source("acme/api").await;
    let (_, second) = ci.source("acme/web").await;

    // Another repository's token, however well signed.
    ci.report(
        &handle,
        &ci.token(&handle, "mallory/api", "7"),
        json!([found(PRINT)]),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    // A token signed for another source, for something else, no token, no such source.
    let good = ci.token(&handle, "acme/api", "42");
    for (source, token) in [
        (&second, good.clone()),
        (&handle, ci.token("sts.amazonaws.com", "acme/api", "42")),
        (&handle, "not-a-token".to_owned()),
        (&"lscan_nope".to_owned(), good.clone()),
        (&handle.replace("lscan_", "lsw_"), good.clone()),
    ] {
        ci.job(source, &token)
            .await
            .expect(StatusCode::UNAUTHORIZED);
        ci.report(source, &token, json!([found(PRINT)]))
            .await
            .expect(StatusCode::UNAUTHORIZED);
    }
    assert!(ci.findings("").await.is_empty());

    // The first report ties the source to the repository's id.
    ci.report(&handle, &good, json!([]))
        .await
        .expect(StatusCode::OK);
    ci.report(&handle, &ci.token(&handle, "acme/api", "43"), json!([]))
        .await
        .expect(StatusCode::FORBIDDEN);
    // The same repository under a new name still is the source.
    ci.report(&handle, &ci.token(&handle, "acme/api-2", "42"), json!([]))
        .await
        .expect(StatusCode::OK);
    // A name another source has is not taken over.
    ci.report(&handle, &ci.token(&handle, "acme/web", "42"), json!([]))
        .await
        .expect(StatusCode::OK);
    let names: Vec<Value> = ci
        .sources()
        .await
        .iter()
        .map(|s| s["name"].clone())
        .collect();
    assert_eq!(names, ["acme/api-2", "acme/web"]);

    ci.w.as_("alice")
        .org(ci.org)
        .delete(&format!("/v1/scan/sources/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    ci.job(&handle, &good)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_cannot_be_checked_now_is_not_called_wrong() {
    // GitHub gives nothing, or gives everything but its keys.
    for discovered in [false, true] {
        let ci = Ci::start().await;
        let (_, handle) = ci.source("acme/api").await;
        let token = ci.token(&handle, "acme/api", "42");
        ci.issuer.reset().await;
        if discovered {
            let url = ci.issuer.uri();
            let body = json!({ "issuer": url, "jwks_uri": format!("{url}/jwks") });
            Mock::given(method("GET"))
                .and(path("/.well-known/openid-configuration"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&ci.issuer)
                .await;
        }
        ci.job(&handle, &token)
            .await
            .expect(StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_is_told_once_of_the_keys_a_scan_found() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let alerts = async || -> Vec<Value> {
        let page =
            ci.w.as_("alice")
                .org(ci.org)
                .get("/v1/notifications")
                .await
                .expect(StatusCode::OK);
        let items = page.body["items"].as_array().unwrap().clone();
        items
            .into_iter()
            .filter(|i| i["kind"] == "security.alert")
            .collect()
    };
    // Likely no secret: listed, and nobody is woken for it.
    let mut low = found(&"c".repeat(64));
    low["confidence"] = json!("low");
    ci.report(&handle, &token, json!([low]))
        .await
        .expect(StatusCode::OK);
    assert!(alerts().await.is_empty());

    ci.report(&handle, &token, json!([found(PRINT)]))
        .await
        .expect(StatusCode::OK);
    // The rest of the same scan.
    ci.report(&handle, &token, json!([found(OTHER)]))
        .await
        .expect(StatusCode::OK);
    let told = alerts().await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["title"], "A key was found in acme/api");
    assert_eq!(told[0]["payload"]["link"], "/app/scan/findings");
    // Where it is stays on its page.
    assert!(!told[0].to_string().contains("src/main.rs"));

    // A push right after it: nothing new says nothing, another key does.
    let push = |n: &str| ci.token_at(&handle, "acme/api", "42", &n.repeat(40));
    ci.report(&handle, &push("2"), json!([found(PRINT)]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(alerts().await.len(), 1);
    ci.report(&handle, &push("2"), json!([found(&"d".repeat(64))]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(alerts().await.len(), 2);

    // The one that was likely no secret turns out to be a key.
    ci.report(&handle, &push("3"), json!([found(&"c".repeat(64))]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(alerts().await.len(), 3);
    ci.report(&handle, &push("4"), json!([found(&"c".repeat(64))]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(alerts().await.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_is_checked_before_anything_is_kept() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let with = |field: &str, value: Value| {
        let mut f = found(PRINT);
        f[field] = value;
        json!([found(OTHER), f])
    };
    for findings in [
        with("fingerprint", json!("AKIA")),
        with("fingerprint", json!(OTHER)),
        with("rule", json!("Not A Rule")),
        with("path", json!("")),
        with("path", json!("a\nb")),
        with("line", json!(-1)),
        with("places", json!(0)),
        with("confidence", json!("certain")),
        with("commit", json!("main")),
        // There is no field for the key itself.
        with("secret", json!("x")),
    ] {
        ci.report(&handle, &token, findings)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let many = |n: usize| -> Value {
        (0..n)
            .map(|n| {
                let mut f = found(&format!("{n:064x}"));
                f["path"] = json!(format!(
                    "services/billing/{}/settings.production.yaml",
                    "x".repeat(60)
                ));
                f
            })
            .collect()
    };
    ci.report(&handle, &token, many(251))
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert!(ci.findings("").await.is_empty());
    let r = ci
        .report(&handle, &token, many(250))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["new"], 250);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_repository_takes_new_findings_once_some_are_closed() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let sql = |text: &'static str| {
        let pg = &ci.w.pg;
        async move {
            let mut c = pg.admin().await;
            sql::query(text).execute(&mut c).await.unwrap();
            c.close().await.unwrap();
        }
    };
    sql(
        "INSERT INTO scan_findings (org_id, source_id, fingerprint, rule, path, line, confidence) \
         SELECT s.org_id, s.id, sha256(n::text::bytea), 'aws-access-token', 'a', 1, 'high' \
         FROM scan_sources s, generate_series(1, 10000) n",
    )
    .await;
    let r = ci
        .report(&handle, &token, json!([found(PRINT)]))
        .await
        .expect(StatusCode::CONFLICT);
    assert!(r.text.contains("close some"), "{}", r.text);
    sql(
        "UPDATE scan_findings SET state = 'not_a_secret', reason = 'example' \
         WHERE fingerprint = sha256('1'::bytea)",
    )
    .await;
    let r = ci
        .report(&handle, &token, json!([found(PRINT)]))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["new"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_reach_the_next_job_and_bad_ones_are_refused() {
    let ci = Ci::start().await;
    let alice = || ci.w.as_("alice").org(ci.org);
    let empty = alice()
        .get("/v1/scan/settings")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        empty.body,
        json!({ "rules_off": [], "ignore_paths": [], "match_stored": true })
    );
    for bad in [
        json!({ "rules_off": ["Not A Rule"], "ignore_paths": [] }),
        json!({ "rules_off": [], "ignore_paths": [" "] }),
        json!({ "rules_off": [], "ignore_paths": vec!["a"; 101] }),
    ] {
        alice()
            .put("/v1/scan/settings", bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let saved = json!({ "rules_off": ["generic-api-key"], "ignore_paths": ["fixtures/"] });
    alice()
        .put("/v1/scan/settings", saved.clone())
        .await
        .expect(StatusCode::OK);
    let (_, handle) = ci.source("acme/api").await;
    let job = ci
        .job(&handle, &ci.token(&handle, "acme/api", "42"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(job.body["rules_off"], saved["rules_off"]);
    assert_eq!(job.body["ignore_paths"], saved["ignore_paths"]);

    for name in ["acme", "https://github.com/acme/api"] {
        alice()
            .post("/v1/scan/sources", json!({ "name": name }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    alice()
        .post("/v1/scan/sources", json!({ "name": "ACME/API" }))
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plan_limit_stops_one_more_repository_and_no_report() {
    let ci = Ci::start().await;
    let alice = || ci.w.as_("alice").org(ci.org);
    let (id, handle) = ci.source("acme/api").await;
    ci.source("acme/web").await;
    // The plan now includes fewer than there are: both go on, and no other is added.
    ci.w.exec(
        r#"UPDATE plans SET limits = '{"scan_repositories": 1}'"#,
        &[],
    )
    .await;
    let more = || alice().post("/v1/scan/sources", json!({ "name": "acme/docs" }));
    let refused = more().await.expect(StatusCode::FORBIDDEN);
    assert_eq!(refused.body["type"], "urn:locksmith:problem:plan-limit");
    let detail = refused.body["detail"].as_str().unwrap();
    assert!(
        detail.ends_with("plan includes 1 scanned repository"),
        "{detail}"
    );
    ci.report(
        &handle,
        &ci.token(&handle, "acme/api", "42"),
        json!([found(PRINT)]),
    )
    .await
    .expect(StatusCode::OK);
    let plan = alice().get("/v1/entitlements").await.expect(StatusCode::OK);
    assert_eq!(plan.body["limits"]["scan_repositories"], 1);
    assert_eq!(plan.body["usage"]["scan_repositories"], 2);

    // One fewer still fills the plan.
    alice()
        .delete(&format!("/v1/scan/sources/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    more().await.expect(StatusCode::FORBIDDEN);
    ci.w.exec("UPDATE plans SET limits = '{}'", &[]).await;
    more().await.expect(StatusCode::CREATED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_sees_and_changes_nothing() {
    let ci = Ci::start().await;
    let (id, _) = ci.source("acme/api").await;
    let bob = ci.w.person("bob").await;
    ci.w.plant(ci.org, bob.id, "member").await;
    let bob = || ci.w.as_("bob").org(ci.org);
    for uri in ["/v1/scan/sources", "/v1/scan/findings", "/v1/scan/settings"] {
        bob().get(uri).await.expect(StatusCode::FORBIDDEN);
    }
    let listed = ci.findings("").await;
    for f in &listed {
        bob()
            .get(&format!("/v1/scan/findings/{}", f["id"].as_str().unwrap()))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    bob()
        .post("/v1/scan/sources", json!({ "name": "acme/web" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    bob()
        .delete(&format!("/v1/scan/sources/{id}"))
        .await
        .expect(StatusCode::FORBIDDEN);
    // Another workspace's source is not there.
    ci.w.as_("carol")
        .post("/v1/orgs", json!({ "name": "Other" }))
        .await
        .expect(StatusCode::CREATED);
    ci.w.as_("carol")
        .delete(&format!("/v1/scan/sources/{id}"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_the_signing_key_keeps_the_fingerprints() {
    let ci = Ci::start().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let before = ci.job(&handle, &token).await.expect(StatusCode::OK).body;

    let sealed = || async {
        let mut c = ci.w.pg.admin().await;
        let out: Vec<u8> = sql::query_scalar("SELECT sealed_key FROM scan_settings")
            .fetch_one(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        out
    };
    let old = sealed().await;
    let both = Arc::new(signer(&[0x11, 0x5a]));
    reseal_all(&ci.w.pg.app_db(PoolSettings::default()), both)
        .await
        .unwrap();
    assert_ne!(sealed().await, old);
    // This server has only the old key, so it can no longer open it, and says what to do.
    let r = ci
        .job(&handle, &token)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.text.contains("try again"), "{}", r.text);
    // Nor does it make a new one while a repository's findings hang on it.
    let alice = || ci.w.as_("alice").org(ci.org);
    let moved = sealed().await;
    alice()
        .post("/v1/scan/sources", json!({ "name": "acme/web" }))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    alice()
        .put(
            "/v1/scan/settings",
            json!({ "rules_off": [], "ignore_paths": [] }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(sealed().await, moved);

    // Back under the first key, the job gets the same fingerprints as before.
    let back = Arc::new(signer(&[0x5a, 0x11]));
    reseal_all(&ci.w.pg.app_db(PoolSettings::default()), back)
        .await
        .unwrap();
    assert_eq!(
        ci.job(&handle, &token).await.expect(StatusCode::OK).body,
        before
    );

    // A key that is lost for good is made anew once no repository is left.
    let lost = Arc::new(signer(&[0x22, 0x5a]));
    reseal_all(&ci.w.pg.app_db(PoolSettings::default()), lost)
        .await
        .unwrap();
    let source = ci.sources().await[0]["id"].as_str().unwrap().to_owned();
    alice()
        .delete(&format!("/v1/scan/sources/{source}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    ci.job(&handle, &token).await.expect(StatusCode::OK);
}

// Test-only token value.
const GATEWAY_TOKEN: &str = "test-only-gateway-service-token-0123456789";
const KEY: Uuid = Uuid::from_u128(0x0198_c0de_0000_7000_8000_0000_0000_00d4);

/// Stands in for the core: one seal key.
struct Core;

impl SealKeySource for Core {
    fn provision(&self, _: Uuid, _: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async {
            Ok(ProvisionedSealKey {
                key_id: KEY,
                public_key: vec![7; 1216],
                wrapped_private_key: vec![8; 80],
                wrap_key_id: "gateway:v1".to_owned(),
                signature: vec![9; 64 + 3309],
                signing_key_id: "seal-sign:0102030405060708".to_owned(),
            })
        })
    }
}

/// A fingerprint and the mark of its key.
type Mark = (Vec<u8>, Option<Vec<u8>>);

/// Stands in for the gateway: the marks it answers for a report (`None`: it is down), and what it was asked.
#[derive(Default)]
struct Marks {
    found: Mutex<Option<Vec<Mark>>>,
    asked: Mutex<Vec<(Uuid, SealedFound)>>,
    stored: Mutex<usize>,
    /// Never answers.
    stalled: AtomicBool,
}

impl Marks {
    fn answer(&self, items: &[(&str, Option<u8>)]) {
        let items = items
            .iter()
            .map(|(print, mark)| (hex::decode(print).unwrap(), mark.map(|m| vec![m; 32])))
            .collect();
        *self.found.lock().unwrap() = Some(items);
    }
}

impl ScanMarks for Marks {
    fn found(&self, org_id: Uuid, sealed: SealedFound) -> MarkFuture<'_, FoundMarks> {
        self.asked.lock().unwrap().push((org_id, sealed));
        let items = self.found.lock().unwrap().clone();
        let stalled = self.stalled.load(Ordering::Relaxed);
        Box::pin(async move {
            if stalled {
                std::future::pending::<()>().await;
            }
            let items = items.ok_or(MarkError::Unavailable)?;
            Ok(FoundMarks { key_id: KEY, items })
        })
    }

    fn secrets(&self, _: Uuid) -> MarkFuture<'_, bool> {
        *self.stored.lock().unwrap() += 1;
        let stalled = self.stalled.load(Ordering::Relaxed);
        Box::pin(async move {
            if stalled {
                std::future::pending::<()>().await;
            }
            Ok(false)
        })
    }
}

impl Ci {
    async fn matching() -> (Self, Arc<Marks>) {
        Self::matching_with(|state| state).await
    }

    async fn matching_with(configure: impl FnOnce(AppState) -> AppState) -> (Self, Arc<Marks>) {
        let marks = Arc::new(Marks::default());
        let source: Arc<dyn ScanMarks> = marks.clone();
        let ci = Self::start_with(|state| {
            configure(state)
                .with_scan_marks(source)
                .with_seal_keys(Arc::new(Core))
                .with_service_token(ServiceToken::new(SecretString::from(GATEWAY_TOKEN)))
        })
        .await;
        (ci, marks)
    }

    fn gateway(&self, org: Uuid) -> common::people::Call<'_> {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {GATEWAY_TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    }

    /// Reports `findings` with the blobs a job would add.
    async fn sealed_report(&self, handle: &str, token: &str, findings: Value) -> Reply {
        self.w
            .anonymous()
            .post(
                "/v1/scan/reports",
                json!({
                    "source": handle, "token": token, "findings": findings,
                    "sealed": { "ciphertext": "YQ==", "wrapped_dek": "Yg==" },
                }),
            )
            .await
            .expect(StatusCode::OK)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_found_key_is_named_as_the_stored_secret_it_is_until_that_secret_changes() {
    let (ci, marks) = Ci::matching().await;
    let mut m = ci.w.pg.make(ci.org).await;
    let place = m.place("shop", "development").await;
    let (pay, other) = (
        m.secret(place.env, "PAY_KEY").await,
        m.secret(place.env, "OTHER_KEY").await,
    );
    m.version(pay, 1).await;
    m.version(pay, 2).await;
    m.version(other, 1).await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");

    // The job is given the workspace's key to seal to.
    let job = ci.job(&handle, &token).await.expect(StatusCode::OK).body;
    let public = job["seal_key"]["public_key"].as_str().unwrap();
    assert_eq!(B64.decode(public).unwrap().len(), 1216);

    // The gateway asks what is not marked yet, current versions first, and stores the marks.
    let pending = format!("/internal/v1/scan-marks/pending?key_id={KEY}");
    let asked = ci
        .gateway(ci.org)
        .get(&pending)
        .await
        .expect(StatusCode::OK);
    let items = asked.body["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 3);
    assert_eq!(items[2], json!({ "secret_id": pay, "version": 1 }));
    let mark = |b: u8| B64.encode([b; 32]);
    let put = |items: Value| {
        ci.gateway(ci.org).put(
            "/internal/v1/scan-marks",
            json!({ "key_id": KEY, "items": items }),
        )
    };
    put(json!([
        { "secret_id": pay, "version": 1, "mark": mark(1) },
        { "secret_id": pay, "version": 2, "mark": mark(2) },
        // It did not open: it is asked about again later, not now.
        { "secret_id": other, "version": 1, "mark": null, "retry": true },
        // Deleted since it was listed.
        { "secret_id": Uuid::now_v7(), "version": 1, "mark": mark(9) },
    ]))
    .await
    .expect(StatusCode::NO_CONTENT);
    let left = ci
        .gateway(ci.org)
        .get(&pending)
        .await
        .expect(StatusCode::OK);
    assert_eq!(left.body, json!({ "items": [] }));

    ci.w.exec(
        "UPDATE secret_marks SET retry_at = now() WHERE retry_at IS NOT NULL AND org_id = $1",
        &[ci.org],
    )
    .await;
    let left = ci
        .gateway(ci.org)
        .get(&pending)
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        left.body["items"],
        json!([{ "secret_id": other, "version": 1 }])
    );

    marks.answer(&[(PRINT, Some(2)), (OTHER, None)]);
    ci.sealed_report(&handle, &token, json!([found(PRINT), found(OTHER)]))
        .await;
    {
        let asked = marks.asked.lock().unwrap();
        assert_eq!((asked[0].0, asked[0].1.source.as_str()), (ci.org, &*handle));
        assert_eq!(*marks.stored.lock().unwrap(), 1);
    }
    let of = async || {
        let all = ci.findings("").await;
        let (a, b): (Vec<Value>, Vec<Value>) =
            all.into_iter().partition(|f| f.get("stored").is_some());
        assert_eq!((a.len(), b.len()), (1, 1));
        assert_eq!(b[0]["matches"], json!([]));
        a.into_iter().next().unwrap()
    };
    let one = of().await;
    assert_eq!(one["stored"], "current");
    let secret = &one["matches"][0];
    assert_eq!(secret["secret_id"], json!(pay));
    assert_eq!(
        [
            &secret["name"],
            &secret["project"],
            &secret["environment"],
            &secret["version"]
        ],
        [
            &json!("PAY_KEY"),
            &json!("shop"),
            &json!("development"),
            &json!(2)
        ]
    );
    assert!(!one.to_string().contains(&mark(2)));
    // One finding says the same.
    let uri = format!("/v1/scan/findings/{}", one["id"].as_str().unwrap());
    let alone = ci.w.as_("alice").org(ci.org).get(&uri).await;
    assert_eq!(alone.expect(StatusCode::OK).body, one);

    // A new value of the secret: what was found is the old one.
    m.version(pay, 3).await;
    let one = of().await;
    assert_eq!(
        (&one["stored"], &one["matches"][0]["current"]),
        (&json!("old"), &json!(false))
    );

    // Turned off, nothing is said and nothing more is sent.
    let off = json!({ "rules_off": [], "ignore_paths": [], "match_stored": false });
    ci.w.as_("alice")
        .org(ci.org)
        .put("/v1/scan/settings", off)
        .await
        .expect(StatusCode::OK);
    assert!(
        ci.findings("")
            .await
            .iter()
            .all(|f| f.get("stored").is_none())
    );
    let job = ci.job(&handle, &token).await.expect(StatusCode::OK).body;
    assert!(job.get("seal_key").is_none());
    ci.sealed_report(&handle, &token, json!([found(PRINT)]))
        .await;
    assert_eq!(marks.asked.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_found_key_that_is_in_use_is_recorded_once_until_it_is_in_use_again() {
    let (ci, marks) = Ci::matching().await;
    let mut m = ci.w.pg.make(ci.org).await;
    let place = m.place("shop", "development").await;
    let (pay, copy) = (
        m.secret(place.env, "PAY_KEY").await,
        m.secret(place.env, "PAY_KEY_COPY").await,
    );
    m.version(pay, 1).await;
    m.version(copy, 1).await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    // Makes the key that marks belong to.
    ci.job(&handle, &token).await.expect(StatusCode::OK);
    let mark = async |secret: Uuid, version: i32, b: u8| {
        ci.gateway(ci.org)
            .put(
                "/internal/v1/scan-marks",
                json!({ "key_id": KEY, "items": [
                    { "secret_id": secret, "version": version, "mark": B64.encode([b; 32]) }] }),
            )
            .await
            .expect(StatusCode::NO_CONTENT);
    };
    let recorded = async || -> Vec<Value> {
        let uri = "/v1/audit/events?kind=scan.stored_secret_found";
        let page = ci.w.as_("alice").org(ci.org).get(uri).await;
        let page = page.expect(StatusCode::OK);
        page.body["items"].as_array().unwrap().clone()
    };
    let report = async || {
        ci.sealed_report(&handle, &token, json!([found(PRINT), found(OTHER)]))
            .await
    };
    mark(pay, 1, 1).await;
    mark(copy, 1, 1).await;

    // One finding is closed: it is nobody's concern any more.
    marks.answer(&[(PRINT, None), (OTHER, None)]);
    report().await;
    assert!(recorded().await.is_empty());
    ci.w.exec(
        "UPDATE scan_findings SET state = 'resolved', reason = 'revoked' \
         WHERE org_id = $1 AND fingerprint = decode(repeat('b', 64), 'hex')",
        &[ci.org],
    )
    .await;
    marks.answer(&[(PRINT, Some(1)), (OTHER, Some(1))]);
    report().await;
    let told = recorded().await;
    assert_eq!(told.len(), 2, "{told:?}");
    let text = json!(told).to_string();
    assert!(!text.contains("src/main.rs") && !text.contains(&B64.encode([1; 32])));

    // The next scan finds the same.
    report().await;
    assert_eq!(recorded().await.len(), 2);

    // Both have another value, and then one gets the leaked one back.
    m.version(pay, 2).await;
    m.version(copy, 2).await;
    mark(pay, 2, 2).await;
    mark(copy, 2, 3).await;
    report().await;
    assert_eq!(recorded().await.len(), 2);
    m.version(pay, 3).await;
    mark(pay, 3, 1).await;
    report().await;
    assert_eq!(recorded().await.len(), 3);
}

/// Gives nobody a role on a project, so grants alone decide.
struct NoRoles;

impl ProjectAccessSource for NoRoles {
    fn scope<'a>(&'a self, _: &'a mut PgConnection, _: Caller) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async {
            Ok(ProjectScope {
                everywhere: None,
                projects: Default::default(),
                only: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_found_key_names_only_the_secrets_the_reader_may_see() {
    let (ci, marks) = Ci::matching_with(|state| state.with_project_access(Arc::new(NoRoles))).await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    // The first job makes the workspace's key.
    ci.job(&handle, &token).await.expect(StatusCode::OK);
    let mut m = ci.w.pg.make(ci.org).await;
    let place = m.place("shop", "development").await;
    let mut items = Vec::new();
    let mut last = Uuid::nil();
    // More than one finding names, and the one the reader may see comes last.
    for i in 0..22 {
        last = m.secret(place.env, &format!("KEY_{i:02}")).await;
        m.version(last, 1).await;
        items.push(json!({ "secret_id": last, "version": 1, "mark": B64.encode([1; 32]) }));
    }
    ci.gateway(ci.org)
        .put(
            "/internal/v1/scan-marks",
            json!({ "key_id": KEY, "items": items }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    marks.answer(&[(PRINT, Some(1))]);
    ci.sealed_report(&handle, &token, json!([found(PRINT)]))
        .await;

    // Without a grant: that the key is in use, not which secret it is.
    let seen = ci.findings("").await;
    assert_eq!(seen[0]["stored"], "current");
    assert_eq!(seen[0]["matches"], json!([]));

    // A read-only grant on one of them names that one alone.
    let alice = ci.w.person("alice").await.id;
    ci.w.exec(
        "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, can_write) \
         SELECT org_id, project_id, environment_id, id, $2, false FROM secrets WHERE id = $1",
        &[last, alice],
    )
    .await;
    let seen = ci.findings("").await;
    let names: Vec<_> = seen[0]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["KEY_21"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_is_answered_in_time_when_the_gateway_stalls() {
    let (ci, marks) = Ci::matching().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    marks.stalled.store(true, Ordering::Relaxed);
    let kept = ci
        .sealed_report(&handle, &token, json!([found(PRINT)]))
        .await;
    assert_eq!(kept.body["new"], 1);
    // One slow answer does not keep the other from being asked for.
    assert_eq!(marks.asked.lock().unwrap().len(), 1);
    assert_eq!(*marks.stored.lock().unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_is_kept_when_the_gateway_does_not_answer() {
    let (ci, marks) = Ci::matching().await;
    let (_, handle) = ci.source("acme/api").await;
    let token = ci.token(&handle, "acme/api", "42");
    let kept = ci
        .sealed_report(&handle, &token, json!([found(PRINT)]))
        .await;
    assert_eq!(kept.body["new"], 1);
    assert_eq!(marks.asked.lock().unwrap().len(), 1);
    assert_eq!(ci.findings("").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_gateway_marks_a_workspace_and_only_with_its_key() {
    let (ci, _) = Ci::matching().await;
    let mut m = ci.w.pg.make(ci.org).await;
    let place = m.place("shop", "development").await;
    let secret = m.secret(place.env, "PAY_KEY").await;
    m.version(secret, 1).await;
    let pending = format!("/internal/v1/scan-marks/pending?key_id={KEY}");
    let body = |mark: &str| json!({ "key_id": KEY, "items": [{ "secret_id": secret, "version": 1, "mark": mark }] });
    let good = B64.encode([1; 32]);
    ci.w.as_("alice")
        .org(ci.org)
        .get(&pending)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    // The workspace has no seal key yet.
    ci.gateway(ci.org)
        .put("/internal/v1/scan-marks", body(&good))
        .await
        .expect(StatusCode::CONFLICT);
    ci.gateway(ci.org)
        .get(&format!("/internal/v1/environments/{}/reseal-key", ci.org))
        .await
        .expect(StatusCode::OK);
    for bad in ["YQ==", "?"] {
        ci.gateway(ci.org)
            .put("/internal/v1/scan-marks", body(bad))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let many: Vec<_> = (0..101)
        .map(|v| json!({ "secret_id": secret, "version": v + 1 }))
        .collect();
    ci.gateway(ci.org)
        .put(
            "/internal/v1/scan-marks",
            json!({ "key_id": KEY, "items": many }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    // Another workspace sees none of it.
    let made =
        ci.w.as_("bob")
            .post("/v1/orgs", json!({ "name": "Other" }))
            .await
            .expect(StatusCode::CREATED);
    let other = ci.w.internal_id(made.body["id"].as_str().unwrap()).await;
    let theirs = ci.gateway(other).get(&pending).await.expect(StatusCode::OK);
    assert_eq!(theirs.body, json!({ "items": [] }));
    let ours = ci
        .gateway(ci.org)
        .get(&pending)
        .await
        .expect(StatusCode::OK);
    assert_eq!(ours.body["items"].as_array().unwrap().len(), 1);
}
