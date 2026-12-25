//! Kubernetes clusters that pull an environment's secrets (slice S8): who adds and removes one, what its operator gets,
//! and that the API never holds anything that opens it.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use common::people::{Reply, World};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::cluster_rewrap::{ClusterRewrap, RewrapFuture, SealedKey};
use ls_control_plane::share_rewrap::RewrapError;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

const TOKEN: &str = "test-only-gateway-service-token-0123456789";

fn blob() -> Vec<u8> {
    let mut b = vec![0x4c, 0x53, 1, 4];
    b.resize(1188, 0x22);
    b
}

/// Stands in for the gateway: seals what it is told to, and counts the calls.
#[derive(Default)]
struct FakeGateway {
    next: Mutex<Vec<Vec<(Uuid, u32)>>>,
    asked: Mutex<Vec<(Uuid, Uuid)>>,
}

impl ClusterRewrap for FakeGateway {
    fn rewrap(&self, org: Uuid, cluster: Uuid) -> RewrapFuture<'_> {
        self.asked.lock().unwrap().push((org, cluster));
        let mut next = self.next.lock().unwrap();
        let answer = if next.is_empty() {
            Err(RewrapError::Unavailable)
        } else {
            Ok(next.remove(0))
        };
        Box::pin(async move {
            Ok(answer?
                .into_iter()
                .map(|(secret_id, version)| SealedKey {
                    secret_id,
                    version,
                    wrapped_dek: blob(),
                })
                .collect())
        })
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    org: Uuid,
    other: Uuid,
    project: Uuid,
    env: Uuid,
    api_key: Uuid,
    db_url: Uuid,
}

async fn setup(name: &str) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let source: Arc<dyn ClusterRewrap> = gw.clone();
    let w = World::start_with(|s| {
        s.with_cluster_rewrap(source)
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
    })
    .await;
    let mut orgs = Vec::new();
    for n in [name.to_owned(), format!("{name}-other")] {
        let r = w
            .anonymous()
            .post("/v1/orgs", json!({ "name": n }))
            .await
            .expect(StatusCode::CREATED);
        orgs.push(w.internal_id(r.body["id"].as_str().unwrap()).await);
    }
    let org = orgs[0];
    let mut m = w.pg.make(org).await;
    let place = m.place("shop", "staging").await;
    let api_key = m.secret(place.env, "API_KEY").await;
    let db_url = m.secret(place.env, "DB_URL").await;
    m.version(api_key, 1).await;
    m.version(api_key, 2).await;
    m.version(db_url, 1).await;
    // Neither a decoy, a secret without a value nor another environment's secret is ever handed out.
    let decoy = m.decoy(place.env, "AWS_ROOT_KEY").await;
    m.version(decoy, 1).await;
    m.secret(place.env, "EMPTY").await;
    let prod = m.production(place.project, "production").await;
    let far = m.secret(prod, "PROD_KEY").await;
    m.version(far, 1).await;
    Setup {
        w,
        gw,
        org,
        other: orgs[1],
        project: place.project,
        env: place.env,
        api_key,
        db_url,
    }
}

fn lookup(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode([seed; 32])
}

fn new(s: &Setup, seed: u8) -> Value {
    json!({
        "project_id": s.project,
        "environment_id": s.env,
        "name": "eu-west staging",
        "lookup": lookup(seed),
        "public_key": B64.encode([seed; 1216]),
    })
}

async fn add(s: &Setup, seed: u8) -> Value {
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/kubernetes-clusters", new(s, seed))
        .await
        .expect(StatusCode::CREATED)
        .body
}

async fn pull(s: &Setup, seed: u8, state: Option<&str>) -> Reply {
    s.w.anonymous()
        .post(
            "/v1/kubernetes-clusters/pull",
            json!({ "lookup": lookup(seed), "state": state }),
        )
        .await
}

async fn kinds(s: &Setup) -> Vec<String> {
    s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect()
}

#[tokio::test]
async fn a_cluster_gets_its_environment_once_and_then_only_what_changed() {
    let s = setup("k8s-pull").await;
    let made = add(&s, 1).await;
    let id = made["id"].as_str().unwrap();
    let public =
        s.w.public_id("kubernetes_clusters", id.parse().unwrap())
            .await;
    assert!(public.starts_with("kcl_"), "{public}");
    assert_eq!(made["last_pulled_at"], Value::Null);
    // The answer and the list never say what the operator signs in with.
    assert!(!made.to_string().contains(&lookup(1)));

    // The gateway takes two calls for the first pull, as with an environment larger than one call seals.
    *s.gw.next.lock().unwrap() = vec![vec![(s.api_key, 2)], vec![(s.db_url, 1)]];
    let first = pull(&s, 1, None).await.expect(StatusCode::OK).body;
    let got: Vec<(&str, i64)> = first["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["name"].as_str().unwrap(), x["version"].as_i64().unwrap()))
        .collect();
    assert_eq!(got, [("API_KEY", 2), ("DB_URL", 1)]);
    assert_eq!(first["org_ref"], ls_control_plane::public_id::to_ref(s.org));
    assert_eq!(first["items"][0]["wrapped_dek"], B64.encode(blob()));
    assert_eq!(s.gw.asked.lock().unwrap().len(), 2);

    // Nothing changed: no body, and the gateway is not asked again.
    let state = first["state"].as_str().unwrap();
    pull(&s, 1, Some(state))
        .await
        .expect(StatusCode::NO_CONTENT);
    pull(&s, 1, None).await.expect(StatusCode::OK);
    assert_eq!(s.gw.asked.lock().unwrap().len(), 2);

    // A new version: only its data key is sealed, and the state is another one.
    s.w.pg.make(s.org).await.version(s.db_url, 2).await;
    *s.gw.next.lock().unwrap() = vec![vec![(s.db_url, 2)]];
    let next = pull(&s, 1, Some(state)).await.expect(StatusCode::OK).body;
    assert_eq!(next["items"][1]["version"], 2);
    assert_ne!(next["state"], first["state"]);

    let listed =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/kubernetes-clusters?project_id={}", s.project))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(listed["items"][0]["id"], id);
    assert!(listed["items"][0]["last_pulled_at"].is_string());

    // One event per version the cluster got, however often it pulls.
    let all = kinds(&s).await;
    let count = |k: &str| all.iter().filter(|x| *x == k).count();
    assert_eq!(count("kubernetes.cluster_added"), 1);
    assert_eq!(count("kubernetes.delivered"), 3);
}

#[tokio::test]
async fn a_removed_cluster_and_an_unknown_one_get_the_same_answer() {
    let s = setup("k8s-remove").await;
    let made = add(&s, 1).await;
    *s.gw.next.lock().unwrap() = vec![vec![(s.api_key, 2), (s.db_url, 1)]];
    pull(&s, 1, None).await.expect(StatusCode::OK);

    let url = format!("/v1/kubernetes-clusters/{}", made["id"].as_str().unwrap());
    // Another workspace cannot see or remove it.
    s.w.anonymous()
        .dev(s.other)
        .delete(&url)
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.anonymous()
        .dev(s.org)
        .delete(&url)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.w.anonymous()
        .dev(s.org)
        .delete(&url)
        .await
        .expect(StatusCode::NOT_FOUND);
    let removed = pull(&s, 1, None).await.expect(StatusCode::NOT_FOUND);
    let unknown = pull(&s, 9, None).await.expect(StatusCode::NOT_FOUND);
    assert_eq!(removed.body["detail"], unknown.body["detail"]);
    assert_eq!(removed.body["title"], unknown.body["title"]);
    assert!(
        kinds(&s)
            .await
            .contains(&"kubernetes.cluster_removed".to_owned())
    );
}

#[tokio::test]
async fn a_cluster_of_a_deleted_workspace_gets_nothing() {
    let s = setup("k8s-deleted").await;
    add(&s, 1).await;
    s.w.exec("UPDATE orgs SET deleted_at = now() WHERE id = $1", &[s.org])
        .await;
    pull(&s, 1, None).await.expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_those_who_manage_the_project_add_list_and_remove() {
    let s = setup("k8s-managers").await;
    let made = add(&s, 1).await;
    let url = format!("/v1/kubernetes-clusters/{}", made["id"].as_str().unwrap());
    let list = format!("/v1/kubernetes-clusters?project_id={}", s.project);
    let (mia, ada) = (s.w.person("mia").await, s.w.person("ada").await);
    s.w.plant(s.org, mia.id, "member").await;
    s.w.plant(s.org, ada.id, "admin").await;
    let mia = || s.w.as_("mia").org(s.org);
    mia()
        .post("/v1/kubernetes-clusters", new(&s, 2))
        .await
        .expect(StatusCode::FORBIDDEN);
    mia().get(&list).await.expect(StatusCode::FORBIDDEN);
    mia().delete(&url).await.expect(StatusCode::FORBIDDEN);
    // Nothing was added or removed.
    pull(&s, 2, None).await.expect(StatusCode::NOT_FOUND);
    let ada = || s.w.as_("ada").org(s.org);
    let seen = ada().get(&list).await.expect(StatusCode::OK).body;
    assert_eq!(seen["items"].as_array().unwrap().len(), 1);
    ada()
        .post("/v1/kubernetes-clusters", new(&s, 3))
        .await
        .expect(StatusCode::CREATED);
    ada().delete(&url).await.expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_gateway_that_does_not_answer_means_try_again_and_never_half_an_answer() {
    let s = setup("k8s-down").await;
    add(&s, 1).await;
    *s.gw.next.lock().unwrap() = vec![vec![(s.api_key, 2)]];
    let r = pull(&s, 1, None)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert!(!r.text.contains("API_KEY"), "{}", r.text);
    // What was sealed is kept: the next pull needs only the rest.
    *s.gw.next.lock().unwrap() = vec![vec![(s.db_url, 1)]];
    pull(&s, 1, None).await.expect(StatusCode::OK);
}

#[tokio::test]
async fn bad_input_and_a_token_used_twice_are_refused() {
    let s = setup("k8s-input").await;
    add(&s, 1).await;
    let post = |body: Value| {
        let w = &s.w;
        let org = s.org;
        async move {
            w.anonymous()
                .dev(org)
                .post("/v1/kubernetes-clusters", body)
                .await
        }
    };
    post(new(&s, 1)).await.expect(StatusCode::CONFLICT);
    for (field, value) in [
        ("name", json!(" ")),
        ("lookup", json!("short")),
        ("public_key", json!("AAAA")),
        ("environment_id", json!(Uuid::now_v7())),
    ] {
        let mut body = new(&s, 2);
        body[field] = value;
        let status = post(body).await.status;
        assert!(status.is_client_error(), "{field}: {status}");
    }
}

#[tokio::test]
async fn the_gateway_reads_which_data_keys_are_missing() {
    let s = setup("k8s-target").await;
    let made = add(&s, 1).await;
    let cluster = s.w.internal_id(made["id"].as_str().unwrap()).await;
    let url = format!("/internal/v1/kubernetes-clusters/{cluster}");
    s.w.anonymous()
        .get(&url)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let read = |org: Uuid| {
        let (w, url) = (&s.w, &url);
        async move {
            w.anonymous()
                .header("authorization", &format!("Bearer {TOKEN}"))
                .header("x-locksmith-org", &org.to_string())
                .get(url)
                .await
        }
    };
    let body = read(s.org).await.expect(StatusCode::OK).body;
    assert_eq!(body["public_key"], B64.encode([1; 1216]));
    let ids: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["secret_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [s.api_key.to_string(), s.db_url.to_string()]);
    read(s.other).await.expect(StatusCode::NOT_FOUND);
}
