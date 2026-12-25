//! What a service account may read, and the sealed read itself (ci-and-terminal-secrets.md): who may give the access,
//! that every refusal is whole and gives nothing away, that nothing leaves before it is in the audit log, and what the
//! gateway is told when it asks.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::people::{Reply, World};
use ls_control_plane::agent_token::{AgentTokenSigner, ServiceGrant, key_fingerprint};
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::public_id::to_ref;
use ls_control_plane::read_rewrap::{ReadAsk, ReadRewrap, ReadVersion, RewrapFuture};
use ls_control_plane::share_rewrap::RewrapError;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use uuid::Uuid;
use zeroize::Zeroizing;

const URL: &str = "/v1/service-accounts";
const READ: &str = "/v1/service-account-reads";
const KEY_TOKENS: &str = "/v1/service-account-tokens/api-key";
const CONFIRM: &str = "/internal/v1/service-account-reads/confirm";
const GATEWAY: &str = "test-only-gateway-service-token-0123456789";

fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap()
}

fn public_key(seed: u8) -> Vec<u8> {
    vec![seed; 1216]
}

fn sealed_key(secret: Uuid) -> Vec<u8> {
    let mut b = vec![0x4c, 0x53, 1, 4];
    b.resize(1188, secret.as_bytes()[15]);
    b
}

/// Workspace, project, environment and versions of one call.
type Asked = (Uuid, String, String, Vec<ReadVersion>);

/// Stands in for the gateway. It seals whatever it is asked to, once `open` has a permit.
struct FakeGateway {
    asked: Mutex<Vec<Asked>>,
    waiting: Semaphore,
    open: Semaphore,
    broken: Mutex<bool>,
}

impl ReadRewrap for FakeGateway {
    fn rewrap(&self, ask: ReadAsk) -> RewrapFuture<'_> {
        let keys = ask.items.iter().map(|i| sealed_key(i.secret_id)).collect();
        self.asked.lock().unwrap().push((
            ask.org_id,
            ask.token.expose_secret().to_owned(),
            ask.public_key,
            ask.items,
        ));
        Box::pin(async move {
            self.waiting.add_permits(1);
            let _open = self.open.acquire().await.unwrap();
            if *self.broken.lock().unwrap() {
                return Err(RewrapError::Unavailable);
            }
            Ok(keys)
        })
    }

    fn rewrap_export(&self, _: Uuid, _: Uuid, _: Vec<ReadVersion>) -> RewrapFuture<'_> {
        unreachable!("a service account never exports")
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    org: Uuid,
    account: Uuid,
    /// Names a GitHub environment, so production may be read through it.
    trust: Uuid,
    /// Names one branch only.
    branch: Uuid,
    project: Uuid,
    staging: Uuid,
    production: Uuid,
    api_key: Uuid,
    db_url: Uuid,
    /// Restricted.
    root: Uuid,
    prod_key: Uuid,
    decoy: Uuid,
}

impl Setup {
    async fn new() -> Self {
        let gw = Arc::new(FakeGateway {
            asked: Mutex::default(),
            waiting: Semaphore::new(0),
            open: Semaphore::new(100),
            broken: Mutex::new(false),
        });
        let source: Arc<dyn ReadRewrap> = gw.clone();
        let w = World::start_with(|s| {
            s.with_agent_signer(signer())
                .with_agent_oauth(AgentOAuth::new("https://console.example.test", None))
                .with_read_rewrap(source)
                .with_service_token(ServiceToken::new(SecretString::from(GATEWAY)))
        })
        .await;
        let org = w.person("alice").await.org;
        for (name, role) in [("adam", "admin"), ("mia", "member")] {
            let p = w.person(name).await;
            w.plant(org, p.id, role).await;
        }
        let id = |r: Reply| -> Uuid {
            let made = r.expect(StatusCode::CREATED);
            made.body["id"].as_str().unwrap().parse().unwrap()
        };
        let as_alice =
            async |url: &str, body: Value| id(w.as_("alice").org(org).post(url, body).await);
        let account = as_alice(URL, json!({ "name": "deploy" })).await;
        let trusts = format!("{URL}/{account}/trusts");
        let github =
            json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42" });
        let with = |k: &str, v: &str| {
            let mut t = github.clone();
            t[k] = json!(v);
            t
        };
        let trust = as_alice(&trusts, with("environment", "production")).await;
        let branch = as_alice(&trusts, with("branch", "main")).await;

        let mut m = w.pg.make(org).await;
        let place = m.place("shop", "staging").await;
        let production = m.production(place.project, "production").await;
        let api_key = m.secret(place.env, "API_KEY").await;
        m.version(api_key, 1).await;
        m.version(api_key, 2).await;
        let db_url = m.secret(place.env, "DB_URL").await;
        m.version(db_url, 1).await;
        let root = m.secret(place.env, "ROOT").await;
        m.version(root, 1).await;
        m.secret(place.env, "EMPTY").await;
        let decoy = m.decoy(place.env, "AWS_ROOT_KEY").await;
        m.version(decoy, 1).await;
        let prod_key = m.secret(production, "PROD_KEY").await;
        m.version(prod_key, 1).await;
        w.exec(
            "UPDATE secrets SET restricted = true WHERE id = $1",
            &[root],
        )
        .await;
        Self {
            gw,
            org,
            account,
            trust,
            branch,
            project: place.project,
            staging: place.env,
            production,
            api_key,
            db_url,
            root,
            prod_key,
            decoy,
            w,
        }
    }

    fn grants(&self) -> String {
        format!("{URL}/{}/grants", self.account)
    }

    async fn call(&self, who: &str, m: Method, url: &str, body: Option<Value>) -> Reply {
        self.w.as_(who).org(self.org).send(m, url, body).await
    }

    async fn give(&self, env: Uuid, more: Value) -> Reply {
        let mut body = json!({ "project_id": self.project, "environment_id": env });
        for (k, v) in more.as_object().unwrap() {
            body[k] = v.clone();
        }
        self.call("alice", Method::POST, &self.grants(), Some(body))
            .await
    }

    fn token(&self, change: impl FnOnce(&mut ServiceGrant)) -> String {
        let mut grant = ServiceGrant {
            service_account: self.account,
            org: self.org,
            trust: self.trust,
            first: true,
            key: Some(key_fingerprint(&public_key(5))),
            run: Some("repository=acme/shop run_id=777".to_owned()),
        };
        change(&mut grant);
        let now = time::OffsetDateTime::now_utc();
        signer().mint_service(grant, now).unwrap().token
    }

    async fn read_with(&self, token: &str, body: Value) -> Reply {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {token}"))
            .post(READ, body)
            .await
    }

    /// Reads `env`: the secrets named, or all of it.
    async fn read(&self, env: &str, names: Option<&[&str]>) -> Reply {
        self.read_with(&self.token(|_| ()), ask(env, names)).await
    }

    async fn confirm(&self, bearer: &str, trust: Uuid, items: &[(Uuid, u32)]) -> StatusCode {
        let items: Vec<_> = items
            .iter()
            .map(|(id, version)| json!({ "secret_id": id, "version": version }))
            .collect();
        let body = json!({ "service_account_id": self.account, "trust_id": trust, "items": items });
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {bearer}"))
            .header("x-locksmith-org", &self.org.to_string())
            .post(CONFIRM, body)
            .await
            .status
    }

    /// A new API key of the account: its id and its text.
    async fn key(&self, more: Value) -> (Uuid, String) {
        let mut body = json!({ "name": "server" });
        for (k, v) in more.as_object().unwrap() {
            body[k] = v.clone();
        }
        let url = format!("{URL}/{}/api-keys", self.account);
        let made = self.call("alice", Method::POST, &url, Some(body)).await;
        let made = made.expect(StatusCode::CREATED);
        let id = made.body["api_key"]["id"].as_str().unwrap();
        let text = made.body["key"].as_str().unwrap();
        (id.parse().unwrap(), text.to_owned())
    }

    async fn trade(&self, key: &str) -> Reply {
        let body = json!({ "api_key": key, "public_key": B64.encode(public_key(5)) });
        self.w.anonymous().post(KEY_TOKENS, body).await
    }

    /// The token `key` is traded for.
    async fn traded(&self, key: &str) -> String {
        let r = self.trade(key).await.expect(StatusCode::OK);
        assert_eq!(r.body["first_use"], true);
        r.body["access_token"].as_str().unwrap().to_owned()
    }

    fn asked(&self) -> usize {
        self.gw.asked.lock().unwrap().len()
    }

    async fn events(&self, kind: &str) -> Vec<(String, Option<String>, Value)> {
        let all = self.w.ledger(self.org).await;
        all.into_iter()
            .filter(|e| e.0 == kind)
            .map(|e| (e.1, e.2, serde_json::from_str(&e.3).unwrap()))
            .collect()
    }
}

fn ask(env: &str, names: Option<&[&str]>) -> Value {
    let mut body = json!({
        "project": "shop", "environment": env, "public_key": B64.encode(public_key(5)),
    });
    if let Some(names) = names {
        body["secrets"] = json!(names);
    }
    body
}

fn names(r: &Reply, list: &str) -> Vec<String> {
    let items = r.body[list].as_array().unwrap();
    items
        .iter()
        .map(|i| i["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn only_who_manages_the_project_gives_a_read_and_it_always_ends() {
    let s = Setup::new().await;
    let url = s.grants();
    let whole = json!({ "project_id": s.project, "environment_id": s.staging });
    s.call("mia", Method::POST, &url, Some(whole.clone()))
        .await
        .expect(StatusCode::FORBIDDEN);
    // Nobody but a signed-in user: not the service account itself.
    let own =
        s.w.anonymous()
            .header("authorization", &format!("Bearer {}", s.token(|_| ())))
            .org(s.org)
            .post(&url, whole.clone())
            .await;
    own.expect(StatusCode::FORBIDDEN);
    // The token `smith login` keeps sits where an agent can use it: it makes no reader, and lets nobody in as one.
    let trust =
        json!({ "platform": "oidc", "issuer": "https://idp.example.test", "subject": "me" });
    for (url, body) in [
        (url.clone(), whole.clone()),
        (format!("{URL}/{}/trusts", s.account), trust),
    ] {
        let r =
            s.w.as_with("alice", json!({ "azp": "smith-cli" }))
                .org(s.org)
                .post(&url, body)
                .await
                .expect(StatusCode::FORBIDDEN);
        assert!(r.text.contains("in the console"), "{}", r.text);
    }
    // Another workspace finds nothing.
    let bob = s.w.person("bob").await.org;
    s.w.as_("bob")
        .org(bob)
        .post(&url, whole.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    // A secret of another environment, a named secret with the restricted ones, and an end too far away.
    let year = (time::OffsetDateTime::now_utc() + time::Duration::days(365))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    for (more, status) in [
        (json!({ "secret_id": s.prod_key }), StatusCode::NOT_FOUND),
        (
            json!({ "secret_id": s.root, "includes_restricted": true }),
            StatusCode::BAD_REQUEST,
        ),
        (json!({ "expires_at": year }), StatusCode::BAD_REQUEST),
        (
            json!({ "expires_at": "2020-01-01T00:00:00Z" }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        s.give(s.staging, more).await.expect(status);
    }
    assert!(s.events("service_account.read_given").await.is_empty());

    let given = s
        .call("adam", Method::POST, &url, Some(whole))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(given.body["active"], true);
    assert_eq!(given.body["includes_restricted"], false);
    // Given again, it is the same grant, renewed.
    let again = s
        .give(s.staging, json!({ "includes_restricted": true }))
        .await;
    let again = again.expect(StatusCode::CREATED);
    assert_eq!(again.body["id"], given.body["id"]);
    assert_eq!(again.body["includes_restricted"], true);

    let listed = s.call("alice", Method::GET, &url, None).await;
    assert_eq!(listed.body["items"].as_array().unwrap().len(), 1);
    // A member sees none of it.
    let theirs = s.call("mia", Method::GET, &url, None).await;
    assert!(!theirs.text.contains(given.body["id"].as_str().unwrap()));

    let one = format!("{url}/{}", given.body["id"].as_str().unwrap());
    s.call("mia", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::FORBIDDEN);
    s.call("adam", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.call("adam", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::NOT_FOUND);
    assert_eq!(s.events("service_account.read_given").await.len(), 2);
    assert_eq!(s.events("service_account.read_removed").await.len(), 1);
}

#[tokio::test]
async fn a_whole_environment_comes_sealed_and_every_secret_is_in_the_audit_log() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    let token = s.token(|_| ());
    let r = s.read_with(&token, ask("staging", None)).await;
    let r = r.expect(StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");
    // Not the restricted one, and no word of the decoy.
    assert_eq!(names(&r, "items"), ["API_KEY", "DB_URL"]);
    assert_eq!(
        r.body["left_out"],
        json!([{ "name": "EMPTY", "reason": "no_value" }])
    );
    assert_eq!(r.body["org_ref"], to_ref(s.org));
    let first = &r.body["items"][0];
    assert_eq!(first["version"], 2);
    assert_eq!(first["bind_ref"], to_ref(s.api_key));
    assert_eq!(first["ciphertext"], B64.encode([2u8; 60]));
    assert_eq!(first["wrapped_dek"], B64.encode(sealed_key(s.api_key)));
    {
        let asked = s.gw.asked.lock().unwrap();
        let (org, sent, key, items) = &asked[0];
        assert_eq!(
            (*org, sent, key),
            (s.org, &token, &B64.encode(public_key(5)))
        );
        assert_eq!(items.len(), 2);
    }

    let events = s.events("secret.read").await;
    assert_eq!(events.len(), 2);
    let (actor, target, attrs) = &events[0];
    assert_eq!(actor, &format!("serviceaccount:{}", s.account));
    assert_eq!(target.as_ref().unwrap(), &format!("secret:{}", s.api_key));
    let text = attrs.to_string();
    assert!(
        text.contains("run_id=777") && text.contains(&s.trust.to_string()),
        "{text}"
    );
    assert!(s.events("honey.triggered").await.is_empty());
    let used = "last_used_at IS NOT NULL";
    assert_eq!(s.w.count("secrets", s.org, used).await, 2);

    // Restricted ones come only where the grant says so.
    s.give(s.staging, json!({ "includes_restricted": true }))
        .await
        .expect(StatusCode::CREATED);
    let r = s.read("staging", None).await.expect(StatusCode::OK);
    assert_eq!(names(&r, "items"), ["API_KEY", "DB_URL", "ROOT"]);
}

#[tokio::test]
async fn a_named_read_is_whole_or_refused_and_a_decoy_raises_the_alarm() {
    let s = Setup::new().await;
    for secret in [s.api_key, s.root] {
        s.give(s.staging, json!({ "secret_id": secret }))
            .await
            .expect(StatusCode::CREATED);
    }
    // A restricted secret given by name is covered.
    let r = s.read("staging", Some(&["ROOT", "API_KEY", "ROOT"])).await;
    let r = r.expect(StatusCode::OK);
    assert_eq!(names(&r, "items"), ["API_KEY", "ROOT"]);
    let (asked, read) = (s.asked(), s.events("secret.read").await.len());

    // Not given, not there, and a decoy: the same answer, and nothing of the rest.
    let mut answers = Vec::new();
    for name in ["DB_URL", "NOT_THERE", "AWS_ROOT_KEY"] {
        let r = s.read("staging", Some(&["API_KEY", name])).await;
        let r = r.expect(StatusCode::FORBIDDEN);
        answers.push(r.text.replace(name, "X"));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0], answers[2]);
    assert!(!answers[0].contains("API_KEY"));
    let trips = s.events("honey.triggered").await;
    assert_eq!(trips.len(), 1);
    assert!(format!("{trips:?}").contains(&s.decoy.to_string()));
    // An environment with nothing given and one that is not there cannot be told apart either.
    let nothing = s
        .read("production", None)
        .await
        .expect(StatusCode::FORBIDDEN);
    let nowhere = s.read("nowhere", None).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(nothing.text, nowhere.text);

    // A secret with no value: said plainly once it was given.
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    let r = s.read("staging", Some(&["API_KEY", "EMPTY"])).await;
    let r = r.expect(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        r.text.contains("EMPTY") && !r.text.contains("API_KEY"),
        "{}",
        r.text
    );

    let refused = s.events("service_account.read_refused").await;
    assert_eq!(refused.len(), 6);
    // The names asked for are the caller's words: they stay out of the log.
    assert!(!format!("{refused:?}").contains("NOT_THERE"));
    assert_eq!(s.asked(), asked, "the gateway was asked for nothing more");
    assert_eq!(s.events("secret.read").await.len(), read);
}

#[tokio::test]
async fn only_a_first_token_made_for_this_key_reads() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    let now = time::OffsetDateTime::now_utc();
    let agent = signer().mint(s.account, s.org, now).unwrap().token;
    let user = s.w.token("alice");
    for (what, token) in [
        ("an agent", agent),
        ("a user", user),
        ("nothing", String::new()),
    ] {
        let r = s.read_with(&token, ask("staging", None)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{what}");
    }
    for (what, token) in [
        ("a repeat", s.token(|g| g.first = false)),
        ("no key", s.token(|g| g.key = None)),
        (
            "another key",
            s.token(|g| g.key = Some(key_fingerprint(&public_key(6)))),
        ),
    ] {
        let r = s.read_with(&token, ask("staging", None)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{what}");
    }
    let long = "x".repeat(201);
    let many: Vec<String> = (0..101).map(|i| format!("S{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for bad in [&[][..], &[""], &[long.as_str()], &many] {
        let r = s.read("staging", Some(bad)).await;
        r.expect(StatusCode::BAD_REQUEST);
    }
    let mut short = ask("staging", None);
    short["public_key"] = json!(B64.encode([5u8; 32]));
    s.read_with(&s.token(|_| ()), short)
        .await
        .expect(StatusCode::BAD_REQUEST);
    // The right to read secrets opens no management route.
    let elsewhere =
        s.w.anonymous()
            .header("authorization", &format!("Bearer {}", s.token(|_| ())))
            .org(s.org)
            .get("/v1/projects")
            .await;
    elsewhere.expect(StatusCode::FORBIDDEN);
    assert_eq!(s.asked(), 0);
}

#[tokio::test]
async fn production_needs_a_github_environment() {
    let s = Setup::new().await;
    for env in [s.staging, s.production] {
        s.give(env, json!({})).await.expect(StatusCode::CREATED);
    }
    let of_branch = s.token(|g| g.trust = s.branch);
    let r = s.read_with(&of_branch, ask("production", None)).await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("GitHub environment"), "{}", r.text);
    s.read_with(&of_branch, ask("staging", None))
        .await
        .expect(StatusCode::OK);
    let r = s.read("production", None).await.expect(StatusCode::OK);
    assert_eq!(names(&r, "items"), ["PROD_KEY"]);
    // The gateway is told the same.
    let asked = [(s.prod_key, 1)];
    assert_eq!(
        s.confirm(GATEWAY, s.branch, &asked).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.confirm(GATEWAY, s.trust, &asked).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn pausing_removing_or_ending_stops_the_next_read_at_once() {
    let s = Setup::new().await;
    let given = s.give(s.staging, json!({})).await;
    let given = given.expect(StatusCode::CREATED);
    let one = [(s.db_url, 1)];
    s.read("staging", None).await.expect(StatusCode::OK);
    assert_eq!(
        s.confirm(GATEWAY, s.trust, &one).await,
        StatusCode::NO_CONTENT
    );

    for (change, undo, status) in [
        (
            "UPDATE service_accounts SET paused_at = now() WHERE id = $1",
            "UPDATE service_accounts SET paused_at = NULL WHERE id = $1",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "UPDATE service_account_grants SET created_at = now() - interval '2 hours', \
             expires_at = now() - interval '1 hour' WHERE service_account_id = $1",
            "UPDATE service_account_grants SET expires_at = now() + interval '1 hour' \
             WHERE service_account_id = $1",
            StatusCode::FORBIDDEN,
        ),
    ] {
        s.w.exec(change, &[s.account]).await;
        s.read("staging", None).await.expect(status);
        assert_eq!(
            s.confirm(GATEWAY, s.trust, &one).await,
            StatusCode::NOT_FOUND
        );
        s.w.exec(undo, &[s.account]).await;
        s.read("staging", None).await.expect(StatusCode::OK);
    }
    let trust = format!("{URL}/{}/trusts/{}", s.account, s.branch);
    s.call("alice", Method::DELETE, &trust, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.read_with(&s.token(|g| g.trust = s.branch), ask("staging", None))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let grant = format!("{}/{}", s.grants(), given.body["id"].as_str().unwrap());
    s.call("alice", Method::DELETE, &grant, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.read("staging", None).await.expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn nothing_leaves_when_the_gateway_fails_or_something_changed_meanwhile() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    *s.gw.broken.lock().unwrap() = true;
    s.read("staging", None)
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    *s.gw.broken.lock().unwrap() = false;
    s.gw.waiting.acquire().await.unwrap().forget();

    // While the gateway seals: a new version is saved, then the grant is removed.
    for (change, status) in [
        (None, StatusCode::SERVICE_UNAVAILABLE),
        (
            Some("DELETE FROM service_account_grants WHERE service_account_id = $1"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        s.gw.open.forget_permits(100);
        let meanwhile = async {
            s.gw.waiting.acquire().await.unwrap().forget();
            match change {
                None => s.w.pg.make(s.org).await.version(s.db_url, 2).await,
                Some(statement) => s.w.exec(statement, &[s.account]).await,
            }
            s.gw.open.add_permits(100);
        };
        let (r, ()) = tokio::join!(s.read("staging", None), meanwhile);
        r.expect(status);
    }
    assert!(s.events("secret.read").await.is_empty());
}

#[tokio::test]
async fn the_gateway_is_told_yes_only_when_every_version_may_be_read() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    let ok = (s.api_key, 2);
    assert_eq!(
        s.confirm(GATEWAY, s.trust, &[ok, (s.db_url, 1)]).await,
        StatusCode::NO_CONTENT
    );
    for (what, other) in [
        ("restricted", (s.root, 1)),
        ("a decoy", (s.decoy, 1)),
        ("not given", (s.prod_key, 1)),
        ("no such version", (s.api_key, 9)),
    ] {
        let got = s.confirm(GATEWAY, s.trust, &[ok, other]).await;
        assert_eq!(got, StatusCode::NOT_FOUND, "{what}");
    }
    assert_eq!(
        s.confirm(GATEWAY, s.trust, &[]).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.confirm("wrong", s.trust, &[ok]).await,
        StatusCode::UNAUTHORIZED
    );
    // The job's own token does not open the gateway's route.
    let own = s.token(|_| ());
    assert_eq!(
        s.confirm(&own, s.trust, &[ok]).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_hold_on_the_workspace_stops_no_read() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    s.w.exec(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'billing.unpaid', ARRAY['changes', 'agents', 'relay'], 'Held', 'service:test')",
        &[s.org],
    )
    .await;
    // Placed through the API, so the server reads the holds anew.
    let freeze = json!({ "stops": ["agents", "changes"], "reason": "Incident review." });
    let url = "/v1/orgs/current/holds/admin.freeze";
    s.call("alice", Method::PUT, url, Some(freeze))
        .await
        .expect(StatusCode::OK);
    s.read("staging", None).await.expect(StatusCode::OK);
    s.give(s.production, json!({}))
        .await
        .expect(StatusCode::LOCKED);
    assert_eq!(
        s.confirm(GATEWAY, s.trust, &[(s.db_url, 1)]).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_key_that_may_not_sign_in_gets_the_same_refusal_and_never_reads_by_itself() {
    let s = Setup::new().await;
    s.give(s.staging, json!({}))
        .await
        .expect(StatusCode::CREATED);
    let (key_id, key) = s.key(json!({})).await;
    let (_, elsewhere) = s.key(json!({ "allowed_cidrs": ["203.0.113.0/24"] })).await;
    let (revoked_id, revoked) = s.key(json!({})).await;
    let url = format!("/v1/api-keys/{revoked_id}");
    s.call("alice", Method::DELETE, &url, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    // A user's key acts as a user, and a user reads no value this way.
    let own = json!({ "name": "mine", "access": { "secrets": "change" }, "all_projects": true });
    let own = s
        .call("alice", Method::POST, "/v1/api-keys", Some(own))
        .await;
    let own = own.expect(StatusCode::CREATED).body["key"].clone();

    // The key itself is no token for the read.
    s.read_with(&key, ask("staging", None))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let mut texts = std::collections::BTreeSet::new();
    let unknown = format!("{}x", &key[..key.len() - 1]);
    for bad in [&elsewhere, &revoked, own.as_str().unwrap(), &unknown, ""] {
        texts
            .insert(s.trade(bad).await.expect(StatusCode::UNAUTHORIZED).body["detail"].to_string());
    }
    let pause = format!("{URL}/{}/pause", s.account);
    s.call("alice", Method::PUT, &pause, None)
        .await
        .expect(StatusCode::OK);
    texts.insert(s.trade(&key).await.expect(StatusCode::UNAUTHORIZED).body["detail"].to_string());
    assert_eq!(texts.len(), 1, "{texts:?}");
    // Only the owners can tell them apart, and only for a key that is right.
    let refused = s.events("service_account.sign_in_refused").await;
    let reasons: Vec<_> = refused
        .iter()
        .map(|e| e.2["reason"]["code"].clone())
        .collect();
    assert_eq!(reasons, ["address", "paused"]);
    assert_eq!(refused[1].2["via_key_id"], json!({ "id": key_id }));
    assert!(s.events("service_account.signed_in").await.is_empty());
    // Without a public key to seal to there is no token at all.
    for body in [
        json!({ "api_key": key }),
        json!({ "api_key": key, "public_key": "AAAA" }),
    ] {
        let r = s.w.anonymous().post(KEY_TOKENS, body).await;
        r.expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(s.asked(), 0);
}

#[tokio::test]
async fn a_key_reads_what_the_account_was_given_and_production_only_when_made_for_it() {
    let s = Setup::new().await;
    for env in [s.staging, s.production] {
        s.give(env, json!({})).await.expect(StatusCode::CREATED);
    }
    let (plain_id, plain) = s.key(json!({})).await;
    let token = s.traded(&plain).await;
    let r = s.read_with(&token, ask("staging", None)).await;
    assert_eq!(
        names(&r.expect(StatusCode::OK), "items"),
        ["API_KEY", "DB_URL"]
    );
    let read = s.events("secret.read").await;
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].2["via_key_id"], json!({ "id": plain_id }));
    assert!(read[0].2.get("trust_id").is_none());

    let r = s.read_with(&token, ask("production", None)).await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert!(
        r.text.contains("This API key can't read production"),
        "{}",
        r.text
    );
    let refused = s.events("service_account.read_refused").await;
    assert_eq!(refused[0].2["reason"]["code"], "key_not_for_production");
    // The gateway is told the same, whatever the API asked it.
    let prod = [(s.prod_key, 1)];
    assert_eq!(
        s.confirm(GATEWAY, plain_id, &prod).await,
        StatusCode::NOT_FOUND
    );
    let staging = [(s.api_key, 2)];
    assert_eq!(
        s.confirm(GATEWAY, plain_id, &staging).await,
        StatusCode::NO_CONTENT
    );

    let (id, key) = s.key(json!({ "reads_production": true })).await;
    let r = s
        .read_with(&s.traded(&key).await, ask("production", None))
        .await;
    assert_eq!(names(&r.expect(StatusCode::OK), "items"), ["PROD_KEY"]);
    assert_eq!(s.confirm(GATEWAY, id, &prod).await, StatusCode::NO_CONTENT);
    let made = s.events("api_key.created").await;
    let modes: Vec<_> = made.iter().map(|e| e.2.get("mode").cloned()).collect();
    assert_eq!(modes, [None, Some(json!({ "code": "reads_production" }))]);

    // What takes its place reads the same places. The old key's token ends with the key.
    let old = s.traded(&key).await;
    let url = format!("/v1/api-keys/{id}/replace");
    let new = s.call("alice", Method::POST, &url, Some(json!({}))).await;
    let new = new.expect(StatusCode::CREATED);
    assert_eq!(new.body["api_key"]["reads_production"], true);
    let new = s.traded(new.body["key"].as_str().unwrap()).await;
    s.read_with(&new, ask("production", None))
        .await
        .expect(StatusCode::OK);
    s.read_with(&old, ask("production", None))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    assert_eq!(s.confirm(GATEWAY, id, &prod).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_token_traded_for_a_key_only_reads() {
    let s = Setup::new().await;
    let access = json!({ "access": { "projects": "view" }, "all_projects": true });
    let url = format!("{URL}/{}/access", s.account);
    s.call("alice", Method::PUT, &url, Some(access))
        .await
        .expect(StatusCode::OK);
    let (_, key) = s.key(json!({})).await;
    let projects = async |bearer: &str| {
        let auth = format!("Bearer {bearer}");
        let r = s.w.anonymous().header("authorization", &auth);
        r.get("/v1/projects").await.status
    };
    assert_eq!(projects(&key).await, StatusCode::OK);
    let token = s.traded(&key).await;
    assert_eq!(projects(&token).await, StatusCode::UNAUTHORIZED);
}
