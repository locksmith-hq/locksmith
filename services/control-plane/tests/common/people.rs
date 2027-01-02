//! Signed-in people for the integration tests: a mock OIDC issuer (wiremock serving a JWKS), a
//! migrated Postgres and the whole app, with requests made as a named person.
//!
//! A person is their token subject: `world.as_("alice")`. A first request signs them in, which
//! creates their user and first workspace. A subject that starts with `x` has an unverified email.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use ls_audit::Event;
use ls_control_plane::app::{self, AppState};
use ls_control_plane::audit;
use ls_control_plane::auth::human::{HumanAuth, HumanAuthConfig};
use ls_control_plane::db::Database;
use ls_control_plane::db::sql::{self, PgRow, Row as _};
use ls_control_plane::readiness::ReadyFlag;
use p256::pkcs8::EncodePrivateKey as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx_core::sql_str::AssertSqlSafe;
use tower::ServiceExt as _;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ISSUER: &str = "https://id.example.test/realms/acme";
const AUDIENCE: &str = "locksmith-api";
pub const KID: &str = "people";
pub const ORG: &str = "x-locksmith-org";
pub const DEV_ORG: &str = "x-locksmith-dev-org";
/// A test-only marker: [`Call::org`] names the org by uuid, and the call sends its public id as [`ORG`].
const ORG_BY_UUID: &str = "x-test-org-uuid";

/// Where a client on the user's computer waits for the answer of the sign-in.
pub const REDIRECT: &str = "http://localhost:53682/callback";

/// The app with dev auth on, a mock issuer and a migrated database.
pub struct World {
    pub pg: super::Pg,
    pub app: Router,
    signing: p256::ecdsa::SigningKey,
    _issuer: MockServer,
}

/// A person's user id and the workspace they last opened.
#[derive(Debug, Clone, Copy)]
pub struct Person {
    pub id: Uuid,
    pub org: Uuid,
}

/// A response: status, headers and the JSON body (`Null` when empty or not JSON), and the body as text.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
    #[allow(dead_code)] // Each test binary uses its own subset of these helpers.
    pub text: String,
}

impl Reply {
    /// Assert the status and hand the reply back.
    #[track_caller]
    pub fn expect(self, status: StatusCode) -> Self {
        assert_eq!(self.status, status, "{}", self.body);
        self
    }
}

impl World {
    pub async fn start() -> Self {
        Self::start_with(|state| state).await
    }

    /// As [`Self::start`], with the app state changed by `configure` before the app is built.
    pub async fn start_with(configure: impl FnOnce(AppState) -> AppState) -> Self {
        Self::start_on(configure, |pg| pg.app_db(Default::default())).await
    }

    /// As [`Self::start_with`], with the app's database handle made by `connect`.
    pub async fn start_on(
        configure: impl FnOnce(AppState) -> AppState,
        connect: impl FnOnce(&super::Pg) -> Database,
    ) -> Self {
        let pg = super::Pg::migrated().await;
        // A deterministic throwaway P-256 key (test only).
        let signing = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let jwks = json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": KID,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]});
        let issuer = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
            .mount(&issuer)
            .await;
        let human = HumanAuth::with_refresh(
            &HumanAuthConfig {
                issuer: ISSUER.to_owned(),
                audience: AUDIENCE.to_owned(),
                jwks_url: format!("{}/jwks", issuer.uri()),
            },
            Duration::from_secs(3600),
            Duration::from_secs(3600),
        )
        .unwrap();
        let state = AppState::new(true, Arc::new(ReadyFlag::new(true)), connect(&pg))
            .with_human_auth(human);
        Self {
            app: app::build(configure(state)),
            pg,
            signing,
            _issuer: issuer,
        }
    }

    /// A bearer token for `subject`.
    pub fn token(&self, subject: &str) -> String {
        self.token_with(subject, json!({}))
    }

    /// A bearer token for `subject` with `extra` claims added or replaced (such as `sid`, or
    /// `identity_provider` for a brokered sign-in).
    pub fn token_with(&self, subject: &str, extra: Value) -> String {
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let mut claims = json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": subject, "exp": exp,
            "email": format!("{subject}@acme.test"), "email_verified": !subject.starts_with('x'),
        });
        if let (Some(c), Some(e)) = (claims.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                c.insert(k.clone(), v.clone());
            }
        }
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(KID.to_owned());
        let der = self.signing.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_ec_der(der.as_bytes())).unwrap()
    }

    /// A request as the person `subject`.
    pub fn as_(&self, subject: &str) -> Call<'_> {
        self.anonymous()
            .header("authorization", &format!("Bearer {}", self.token(subject)))
    }

    /// A request as the person `subject`, with `extra` claims in the token.
    pub fn as_with(&self, subject: &str, extra: Value) -> Call<'_> {
        self.anonymous().header(
            "authorization",
            &format!("Bearer {}", self.token_with(subject, extra)),
        )
    }

    /// A request with no credential (add the dev header with [`Call::dev`]).
    pub fn anonymous(&self) -> Call<'_> {
        Call {
            world: self,
            headers: Vec::new(),
        }
    }

    /// Sign `subject` in (the first request creates the user and their first workspace) and read them back.
    pub async fn person(&self, subject: &str) -> Person {
        self.as_(subject)
            .get("/v1/orgs/current")
            .await
            .expect(StatusCode::OK);
        let row = self
            .row(
                "SELECT id, last_org_id FROM users WHERE subject = $1",
                subject,
            )
            .await;
        Person {
            id: row.get("id"),
            org: row.get("last_org_id"),
        }
    }

    /// One row of a superuser query with one text parameter.
    pub async fn row(&self, query: &'static str, param: &str) -> PgRow {
        let mut c = self.pg.admin().await;
        sql::query(query)
            .bind(param)
            .fetch_one(&mut c)
            .await
            .unwrap()
    }

    /// A superuser `count(*)` of `table` rows of `org` that match `filter` (`true` for all).
    pub async fn count(&self, table: &str, org: Uuid, filter: &str) -> i64 {
        let mut c = self.pg.admin().await;
        // Test-only: `table` and `filter` are literals in the tests, never request data.
        sql::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE org_id = $1 AND {filter}"
        )))
        .bind(org)
        .fetch_one(&mut c)
        .await
        .unwrap()
    }

    /// Run a superuser statement with uuid parameters.
    pub async fn exec(&self, statement: &'static str, ids: &[Uuid]) {
        let mut c = self.pg.admin().await;
        let mut q = sql::query(statement);
        for id in ids {
            q = q.bind(*id);
        }
        q.execute(&mut c).await.unwrap();
    }

    /// Give `user` a role in `org`, or change the one they have, as the superuser.
    pub async fn plant(&self, org: Uuid, user: Uuid, role: &str) {
        let mut c = self.pg.admin().await;
        sql::query(
            "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET role = $3",
        )
        .bind(org)
        .bind(user)
        .bind(role)
        .execute(&mut c)
        .await
        .unwrap();
    }

    /// The public id of the row `id` of `table`, read as the superuser.
    pub async fn public_id(&self, table: &str, id: Uuid) -> String {
        let mut c = self.pg.admin().await;
        // Test-only: `table` is a literal in the tests.
        sql::query_scalar(AssertSqlSafe(format!(
            "SELECT public_id FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .fetch_one(&mut c)
        .await
        .unwrap()
    }

    /// The public id of user `id`.
    pub async fn user_public(&self, id: Uuid) -> String {
        self.public_id("users", id).await
    }

    /// The internal uuid of the row with public id `public`, read as the superuser.
    pub async fn internal_id(&self, public: &str) -> Uuid {
        self.pg.internal_id(public).await
    }

    /// `GET` an agent's grants as the gateway with service token `token` does; `query` starts with `?` or is empty.
    pub async fn gateway_grants(&self, token: &str, org: Uuid, agent: Uuid, query: &str) -> Reply {
        self.anonymous()
            .header("authorization", &format!("Bearer {token}"))
            .header("x-locksmith-org", &org.to_string())
            .get(&format!("/internal/v1/agents/{agent}/grants{query}"))
            .await
    }

    /// What the gateway is told the agent may use now, whichever way it asks: for everything, for named secrets (each
    /// by its public id, and every secret of the workspace by id), or page by page. All must agree.
    pub async fn gateway_told(&self, token: &str, org: Uuid, agent: Uuid) -> Vec<Value> {
        let ask = async |query: String| {
            let r = self.gateway_grants(token, org, agent, &query).await;
            let body = r.expect(StatusCode::OK).body;
            (body["items"].as_array().unwrap().clone(), body)
        };
        let (all, _) = ask(String::new()).await;

        let mut c = self.pg.admin().await;
        let secrets: Vec<(Uuid, String)> =
            sql::query_as("SELECT id, public_id FROM secrets WHERE org_id = $1")
                .bind(org)
                .fetch_all(&mut c)
                .await
                .unwrap();
        let ids: Vec<String> = secrets.iter().map(|(id, _)| id.to_string()).collect();
        if !ids.is_empty() {
            let (named, _) = ask(format!("?secrets={}", ids.join(","))).await;
            assert_eq!(named, all, "every secret, named");
        }
        for (id, public) in &secrets {
            let (one, _) = ask(format!("?secrets={public}")).await;
            let on: Vec<&Value> = all.iter().filter(|g| g["secret_id"] == json!(id)).collect();
            assert_eq!(one.iter().collect::<Vec<_>>(), on, "one secret, named");
        }

        let (mut paged, mut query) = (Vec::new(), "?limit=2".to_owned());
        loop {
            let (items, body) = ask(query).await;
            assert!(items.len() <= 2);
            paged.extend(items);
            match body["next"].as_str() {
                Some(next) => query = format!("?limit=2&after={next}"),
                None => break,
            }
        }
        let shown = |items: &[Value]| {
            let mut keys: Vec<String> = items
                .iter()
                .map(|g| format!("{} {} {}", g["secret_id"], g["mode"], g["grant_id"]))
                .collect();
            keys.sort();
            keys
        };
        assert_eq!(shown(&paged), shown(&all), "page by page");
        all
    }

    /// An MCP client that `who` signs in with and allows in the workspace: its client id, its PKCE verifier and the
    /// answer of the Connect page.
    pub async fn allow_client(&self, who: &str, org: Uuid) -> (String, String, Reply) {
        let r = self
            .anonymous()
            .post(
                "/v1/oauth/register",
                json!({ "client_name": "Claude Code", "redirect_uris": [REDIRECT] }),
            )
            .await
            .expect(StatusCode::CREATED);
        let client_id = r.body["client_id"].as_str().unwrap().to_owned();
        let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let answer = self
            .as_(who)
            .org(org)
            .post(
                "/v1/oauth/authorize",
                json!({
                    "client_id": client_id, "redirect_uri": REDIRECT,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                }),
            )
            .await;
        (client_id, verifier, answer)
    }

    /// Connects an MCP client as `who` (sign in + Allow) and returns its agent.
    pub async fn connect(&self, who: &str, org: Uuid) -> Uuid {
        let (_, _, r) = self.allow_client(who, org).await;
        id(&r.expect(StatusCode::OK).body["agent"])
    }

    /// The role of `user` in `org`, if they are a member.
    pub async fn role_of(&self, org: Uuid, user: Uuid) -> Option<String> {
        let mut c = self.pg.admin().await;
        sql::query_scalar("SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2")
            .bind(org)
            .bind(user)
            .fetch_optional(&mut c)
            .await
            .unwrap()
    }

    /// The ledger of `org` as `(kind, actor, target, attrs)`, oldest first.
    /// `user`'s own account log (migration 0122), oldest first: `(kind, actor, target, attrs)`.
    pub async fn account_log(&self, user: Uuid) -> Vec<(String, String, Option<String>, String)> {
        let mut c = self.pg.admin().await;
        sql::query_as(
            "SELECT kind, actor, target, attrs::text FROM account_events WHERE user_id = $1 ORDER BY seq",
        )
        .bind(user)
        .fetch_all(&mut c)
        .await
        .unwrap()
    }

    pub async fn ledger(&self, org: Uuid) -> Vec<(String, String, Option<String>, String)> {
        let mut c = self.pg.admin().await;
        sql::query_as(
            "SELECT kind, actor, target, attrs::text FROM audit_events WHERE org_id = $1 ORDER BY seq",
        )
        .bind(org)
        .fetch_all(&mut c)
        .await
        .unwrap()
    }
}

/// A request being built.
pub struct Call<'w> {
    world: &'w World,
    headers: Vec<(String, String)>,
}

impl Call<'_> {
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// Select an org with `X-Locksmith-Org`. The header takes the org's public id: the call looks it up when it
    /// is sent.
    pub fn org(self, org: Uuid) -> Self {
        self.header(ORG_BY_UUID, &org.to_string())
    }

    /// Name an org with the dev-only header.
    pub fn dev(self, org: Uuid) -> Self {
        self.header(DEV_ORG, &org.to_string())
    }

    pub async fn get(self, uri: &str) -> Reply {
        self.send(Method::GET, uri, None).await
    }

    pub async fn delete(self, uri: &str) -> Reply {
        self.send(Method::DELETE, uri, None).await
    }

    pub async fn post(self, uri: &str, body: Value) -> Reply {
        self.send(Method::POST, uri, Some(body)).await
    }

    pub async fn put(self, uri: &str, body: Value) -> Reply {
        self.send(Method::PUT, uri, Some(body)).await
    }

    pub async fn patch(self, uri: &str, body: Value) -> Reply {
        self.send(Method::PATCH, uri, Some(body)).await
    }

    /// `POST` an `application/x-www-form-urlencoded` body (already encoded).
    #[allow(dead_code)] // Each test binary uses its own subset of these helpers.
    pub async fn post_form(self, uri: &str, form: String) -> Reply {
        let typed = self.header("content-type", "application/x-www-form-urlencoded");
        typed.send_body(Method::POST, uri, Body::from(form)).await
    }

    pub async fn send(self, verb: Method, uri: &str, body: Option<Value>) -> Reply {
        match body {
            Some(v) => {
                let typed = self.header("content-type", "application/json");
                let body = Body::from(serde_json::to_vec(&v).unwrap());
                typed.send_body(verb, uri, body).await
            }
            None => self.send_body(verb, uri, Body::empty()).await,
        }
    }

    async fn send_body(self, verb: Method, uri: &str, body: Body) -> Reply {
        let mut b = Request::builder().method(verb).uri(uri);
        for (name, value) in &self.headers {
            if name == ORG_BY_UUID {
                let org: Uuid = value.parse().unwrap();
                b = b.header(ORG, self.world.public_id("orgs", org).await);
                continue;
            }
            b = b.header(name, value);
        }
        let resp = self
            .world
            .app
            .clone()
            .oneshot(b.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

pub async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

/// The org's ledger as `(kind, actor, target, attrs)` without the type tags of the attributes.
pub async fn events(w: &World, org: Uuid) -> Vec<(String, String, Option<String>, Value)> {
    let ledger = w.ledger(org).await.into_iter();
    ledger
        .map(|(kind, actor, target, attrs)| {
            let stored: serde_json::Map<String, Value> = serde_json::from_str(&attrs).unwrap();
            let plain = stored.into_iter().map(|(name, tagged)| {
                let value = tagged.as_object().and_then(|o| o.values().next().cloned());
                (name, value.unwrap())
            });
            (kind, actor, target, Value::Object(plain.collect()))
        })
        .collect()
}

pub fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

pub fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

pub fn detail(r: &Reply) -> &str {
    r.body["detail"].as_str().unwrap_or_default()
}

pub async fn ledger(w: &World, org: Uuid, event: Event) {
    w.pg.app_db(Default::default())
        .with_org(org, move |c| {
            Box::pin(async move { audit::append(c, org, &event).await.map(|_| ()) })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
}
