//! Exporting every value of a workspace: who is refused, that nothing leaves before the user approved it in the console
//! with a fresh code and before it is in the audit log, and that no hold stops it.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::people::{Call, Reply, World};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use ls_control_plane::public_id::to_ref;
use ls_control_plane::read_rewrap::{ReadAsk, ReadRewrap, ReadVersion, RewrapFuture};
use ls_control_plane::share_rewrap::RewrapError;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

const URL: &str = "/v1/workspace-exports";
const GATEWAY: &str = "test-only-gateway-service-token-0123456789";

/// Stands in for the gateway.
#[derive(Default)]
struct FakeGateway {
    asked: Mutex<Vec<(Uuid, Vec<ReadVersion>)>>,
    broken: Mutex<bool>,
}

impl ReadRewrap for FakeGateway {
    fn rewrap(&self, _: ReadAsk) -> RewrapFuture<'_> {
        unreachable!("an export is no service account's read")
    }

    fn rewrap_export(&self, _: Uuid, export: Uuid, items: Vec<ReadVersion>) -> RewrapFuture<'_> {
        let keys = items.iter().map(|i| sealed_key(i.secret_id)).collect();
        self.asked.lock().unwrap().push((export, items));
        let broken = *self.broken.lock().unwrap();
        Box::pin(async move {
            if broken {
                return Err(RewrapError::Unavailable);
            }
            Ok(keys)
        })
    }
}

fn sealed_key(secret: Uuid) -> Vec<u8> {
    let mut b = vec![0x4c, 0x53, 1, 4];
    b.resize(1188, secret.as_bytes()[15]);
    b
}

#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    outbox: Arc<Outbox>,
    org: Uuid,
    api_key: Uuid,
    prod_key: Uuid,
    decoy: Uuid,
}

fn new_export() -> Value {
    json!({ "public_key": B64.encode([5; 1216]) })
}

impl Setup {
    async fn new() -> Self {
        let gw = Arc::new(FakeGateway::default());
        let outbox = Arc::new(Outbox::default());
        let (source, mailer): (Arc<dyn ReadRewrap>, Arc<dyn Mailer>) = (gw.clone(), outbox.clone());
        let w = World::start_with(|s| {
            s.with_read_rewrap(source)
                .with_mailer(mailer)
                .with_service_token(ServiceToken::new(SecretString::from(GATEWAY)))
        })
        .await;
        let org = w.person("alice").await.org;
        for (name, role) in [("adam", "admin"), ("mia", "member")] {
            let p = w.person(name).await;
            w.plant(org, p.id, role).await;
        }
        let mut m = w.pg.make(org).await;
        let place = m.place("shop", "staging").await;
        let production = m.production(place.project, "production").await;
        let api_key = m.secret(place.env, "API_KEY").await;
        m.version(api_key, 1).await;
        m.version(api_key, 2).await;
        m.secret(place.env, "EMPTY").await;
        let decoy = m.decoy(place.env, "ROOT_KEY").await;
        let prod_key = m.secret(production, "PROD_KEY").await;
        m.version(prod_key, 1).await;
        drop(m);
        Self {
            w,
            gw,
            outbox,
            org,
            api_key,
            prod_key,
            decoy,
        }
    }

    fn as_(&self, who: &str) -> Call<'_> {
        self.w.as_(who).org(self.org)
    }

    /// The command `smith export`, signed in as `who`.
    fn smith(&self, who: &str) -> Call<'_> {
        self.w
            .as_with(who, json!({ "azp": "smith-cli" }))
            .org(self.org)
    }

    /// `who` starts an export; its address.
    async fn started(&self, who: &str) -> String {
        let r = self.smith(who).post(URL, new_export()).await;
        let r = r.expect(StatusCode::CREATED);
        assert_eq!(r.body["state"], "waiting");
        format!("{URL}/{}", r.body["id"].as_str().unwrap())
    }

    async fn enter_code(&self, who: &str) {
        self.as_(who)
            .post("/v1/me/sign-in-code/step-up", Value::Null)
            .await
            .expect(StatusCode::OK);
        let mail = self.outbox.0.lock().unwrap().pop().unwrap().text;
        let at = mail.find("Enter ").unwrap() + "Enter ".len();
        let code = json!({ "code": &mail[at..at + 6] });
        self.as_(who)
            .post("/v1/me/sign-in-code/verify", code)
            .await
            .expect(StatusCode::OK);
    }

    async fn approve(&self, who: &str, at: &str) -> Reply {
        self.as_(who)
            .post(&format!("{at}/approve"), Value::Null)
            .await
    }

    async fn read(&self, who: &str, at: &str, after: Option<&str>) -> Reply {
        let body = after.map_or(json!({}), |a| json!({ "after": a }));
        self.smith(who).post(&format!("{at}/read"), body).await
    }

    async fn confirm(&self, bearer: &str, export: Uuid, items: &[(Uuid, u32)]) -> Reply {
        let items: Vec<_> = items
            .iter()
            .map(|(id, version)| json!({ "secret_id": id, "version": version }))
            .collect();
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {bearer}"))
            .header("x-locksmith-org", &self.org.to_string())
            .post(
                &format!("/internal/v1/workspace-exports/{export}/confirm"),
                json!({ "items": items }),
            )
            .await
    }

    async fn events(&self, kind: &str) -> usize {
        let all = self.w.ledger(self.org).await;
        all.into_iter().filter(|e| e.0 == kind).count()
    }

    /// The uuid of the newest export.
    async fn newest(&self) -> Uuid {
        sqlx_core::row::Row::get(
            &self
                .w
                .row(
                    "SELECT id FROM workspace_exports WHERE org_id = $1::uuid ORDER BY id DESC LIMIT 1",
                    &self.org.to_string(),
                )
                .await,
            "id",
        )
    }

    fn asked(&self) -> usize {
        self.gw.asked.lock().unwrap().len()
    }
}

#[tokio::test]
async fn an_owner_exports_every_value_after_approving_it_with_a_fresh_code() {
    let s = Setup::new().await;
    let at = s.started("alice").await;
    let seen = s.as_("alice").get(&at).await.expect(StatusCode::OK);
    assert_eq!(seen.body["item_count"], 2);

    // Not yet approved, and approving takes a fresh code.
    s.read("alice", &at, None)
        .await
        .expect(StatusCode::CONFLICT);
    let r = s.approve("alice", &at).await.expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("step-up-required"), "{}", r.text);
    s.enter_code("alice").await;
    // The command's own token never approves, however fresh the code.
    let own = s
        .smith("alice")
        .post(&format!("{at}/approve"), Value::Null)
        .await
        .expect(StatusCode::FORBIDDEN);
    assert!(own.text.contains("in the console"), "{}", own.text);
    s.read("alice", &at, None)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!((s.asked(), s.events("secret.exported").await), (0, 0));

    let r = s.approve("alice", &at).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "approved");
    let page = s.read("alice", &at, None).await.expect(StatusCode::OK);
    assert_eq!(page.body["org_ref"], to_ref(s.org));
    let items = page.body["items"].as_array().unwrap();
    let got: Vec<_> = items
        .iter()
        .map(|i| {
            (
                i["project"].as_str().unwrap(),
                i["environment"].as_str().unwrap(),
                i["name"].as_str().unwrap(),
                i["version"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("shop", "staging", "API_KEY", 2),
            ("shop", "production", "PROD_KEY", 1)
        ]
    );
    assert_eq!(items[0]["bind_ref"], to_ref(s.api_key));
    assert_eq!(items[0]["wrapped_dek"], B64.encode(sealed_key(s.api_key)));
    assert!(!items[0]["ciphertext"].as_str().unwrap().is_empty());
    assert_eq!(page.body["left_out"][0]["name"], "EMPTY");
    assert_eq!(page.body["left_out"][0]["reason"], "no_value");
    assert_eq!(page.body["left_out"].as_array().unwrap().len(), 1);
    assert!(page.body["next"].is_null());
    assert!(!page.text.contains("ROOT_KEY"), "a decoy is left out");
    for (kind, n) in [
        ("workspace.export_requested", 1),
        ("workspace.export_approved", 1),
        ("secret.exported", 2),
    ] {
        assert_eq!(s.events(kind).await, n, "{kind}");
    }
}

#[tokio::test]
async fn members_other_users_agents_keys_and_other_workspaces_are_refused() {
    let s = Setup::new().await;
    s.smith("mia")
        .post(URL, new_export())
        .await
        .expect(StatusCode::FORBIDDEN);
    for bad in [
        json!({ "public_key": "AAAA" }),
        json!({ "public_key": "not base64" }),
        json!({}),
    ] {
        s.smith("alice")
            .post(URL, bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    s.w.anonymous()
        .org(s.org)
        .post(URL, new_export())
        .await
        .expect(StatusCode::UNAUTHORIZED);

    // Only the user who asked sees it, approves it and reads it, another owner or admin included.
    let at = s.started("alice").await;
    s.enter_code("adam").await;
    s.as_("adam").get(&at).await.expect(StatusCode::NOT_FOUND);
    s.approve("adam", &at).await.expect(StatusCode::NOT_FOUND);
    s.enter_code("alice").await;
    s.approve("alice", &at).await.expect(StatusCode::OK);
    s.read("adam", &at, None)
        .await
        .expect(StatusCode::NOT_FOUND);
    s.read("mia", &at, None).await.expect(StatusCode::FORBIDDEN);
    let bob = s.w.person("bob").await.org;
    s.w.as_("bob")
        .org(bob)
        .post(&format!("{at}/read"), json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);

    // An API key of the same owner, with everything a key can have.
    let access = json!({ "projects": "change", "secrets": "change", "users": "view" });
    let made = s
        .as_("alice")
        .post(
            "/v1/api-keys",
            json!({ "name": "laptop", "access": access, "all_projects": true }),
        )
        .await
        .expect(StatusCode::CREATED);
    let key = made.body["key"].as_str().unwrap().to_owned();
    for (url, body) in [
        (URL.to_owned(), new_export()),
        (format!("{at}/read"), json!({})),
    ] {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {key}"))
            .post(&url, body)
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    assert_eq!((s.asked(), s.events("secret.exported").await), (0, 0));

    // Demoted after approving: the next page is refused.
    let alice = s.w.person("alice").await.id;
    s.w.plant(s.org, alice, "member").await;
    s.read("alice", &at, None)
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_denied_replaced_or_late_export_gives_nothing() {
    let s = Setup::new().await;
    s.enter_code("alice").await;
    let first = s.started("alice").await;
    let second = s.started("alice").await;
    // The newer one took the older one's place.
    s.approve("alice", &first)
        .await
        .expect(StatusCode::CONFLICT);
    let state = s.as_("alice").get(&first).await.body["state"].clone();
    assert_eq!(state, "expired");

    let r = s
        .as_("alice")
        .post(&format!("{second}/deny"), Value::Null)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["state"], "denied");
    s.approve("alice", &second)
        .await
        .expect(StatusCode::CONFLICT);
    s.read("alice", &second, None)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(s.events("workspace.export_denied").await, 1);

    let third = s.started("alice").await;
    s.approve("alice", &third).await.expect(StatusCode::OK);
    s.w.exec(
        "UPDATE workspace_exports SET expires_at = now() WHERE org_id = $1",
        &[s.org],
    )
    .await;
    s.read("alice", &third, None)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!((s.asked(), s.events("secret.exported").await), (0, 0));

    // The gateway is down: nothing leaves, nothing is recorded as exported, and trying again works.
    let fourth = s.started("alice").await;
    s.approve("alice", &fourth).await.expect(StatusCode::OK);
    *s.gw.broken.lock().unwrap() = true;
    s.read("alice", &fourth, None)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(s.events("secret.exported").await, 0);
    *s.gw.broken.lock().unwrap() = false;
    s.read("alice", &fourth, None).await.expect(StatusCode::OK);
}

#[tokio::test]
async fn a_large_workspace_comes_in_pages_and_a_hold_does_not_stop_it() {
    let s = Setup::new().await;
    let mut m = s.w.pg.make(s.org).await;
    let place = m.place("big", "dev").await;
    for n in 0..120 {
        let id = m.secret(place.env, &format!("KEY_{n}")).await;
        m.version(id, 1).await;
    }
    drop(m);
    s.w.exec(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'billing.unpaid', '{changes,agents,relay}', 'Unpaid', 'test')",
        &[s.org],
    )
    .await;
    s.as_("alice")
        .post("/v1/projects", json!({ "name": "blocked" }))
        .await
        .expect(StatusCode::LOCKED);
    s.enter_code("alice").await;
    let at = s.started("alice").await;
    s.approve("alice", &at).await.expect(StatusCode::OK);
    let (mut names, mut after, mut pages) = (Vec::new(), None::<String>, 0);
    loop {
        let r = s.read("alice", &at, after.as_deref()).await;
        let r = r.expect(StatusCode::OK);
        let items = r.body["items"].as_array().unwrap();
        assert!(items.len() <= 100);
        names.extend(items.iter().map(|i| i["name"].to_string()));
        pages += 1;
        match r.body["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    let all = names.len();
    names.sort();
    names.dedup();
    assert_eq!((pages, all, names.len()), (2, 122, 122));
    assert_eq!(s.events("secret.exported").await, 122);
}

#[tokio::test]
async fn the_gateway_learns_the_key_only_for_an_approved_export_and_real_versions() {
    let s = Setup::new().await;
    s.enter_code("alice").await;
    let at = s.started("alice").await;
    let id = s.newest().await;
    let good = [(s.api_key, 2), (s.prod_key, 1)];
    s.confirm(GATEWAY, id, &good)
        .await
        .expect(StatusCode::NOT_FOUND);
    s.approve("alice", &at).await.expect(StatusCode::OK);
    let r = s.confirm(GATEWAY, id, &good).await.expect(StatusCode::OK);
    assert_eq!(r.body["public_key"], B64.encode([5; 1216]));
    for (what, items) in [
        ("a decoy", vec![(s.decoy, 1)]),
        ("no such version", vec![(s.api_key, 9)]),
        ("one of two", vec![(s.api_key, 2), (Uuid::from_u128(4), 1)]),
    ] {
        let r = s.confirm(GATEWAY, id, &items).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}");
    }
    s.confirm(GATEWAY, id, &[])
        .await
        .expect(StatusCode::BAD_REQUEST);
    // A user's own token is no gateway.
    let user = s.w.token("alice");
    assert!(s.confirm(&user, id, &good).await.status.is_client_error());
}
