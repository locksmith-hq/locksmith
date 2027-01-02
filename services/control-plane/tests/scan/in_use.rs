//! Found keys that are stored secrets.

use super::*;

// Test-only token value.
const GATEWAY_TOKEN: &str = "test-only-gateway-service-token-0123456789";

use crate::common::seal::seal_key;

const KEY: Uuid = Uuid::from_u128(0x0198_c0de_0000_7000_8000_0000_0000_00d4);

/// Stands in for the core: one seal key.
struct Core;

impl SealKeySource for Core {
    fn provision(&self, _: Uuid, _: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async { Ok(seal_key(KEY)) })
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
