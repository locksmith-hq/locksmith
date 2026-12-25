//! Signing in as a service account (ci-and-terminal-secrets.md): who may add a trust, which identity tokens it takes,
//! that one identity token gives one full token, and that every refusal looks the same to the caller.

mod common;

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::people::{Call, Reply, World};
use ls_control_plane::agent_token::{AgentTokenSigner, ServiceClaims, verify, verify_service};
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::auth::external::{DEFAULT_MAX_LIFETIME, ExternalVerifier};
use ls_control_plane::auth::issuers::{IssuerAccess, IssuerRegistry};
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

const URL: &str = "/v1/service-accounts";
const SIGN_IN: &str = "/v1/service-account-tokens";
/// This server's own address, which every identity token must be made for.
const SERVER: &str = "https://console.example.test/v1/oauth";

fn signer() -> AgentTokenSigner {
    AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap()
}

fn production() -> Value {
    json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42", "environment": "production" })
}

struct Setup {
    w: World,
    org: Uuid,
    account: String,
    /// The platform: discovery and the keys that [`World::token_with`] signs with.
    platform: MockServer,
}

impl Setup {
    /// Alice's workspace, with an admin, a member and one service account.
    async fn new() -> Self {
        Self::at(None).await
    }

    /// [`Setup::new`] on a server that scripts call at `public_api`.
    async fn at(public_api: Option<&str>) -> Self {
        let platform = MockServer::start().await;
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": common::people::KID,
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        });
        let url = platform.uri();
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
                .mount(&platform)
                .await;
        }
        let access = IssuerAccess {
            allow_private_hosts: true,
        };
        let mut oauth = AgentOAuth::new("https://console.example.test", None);
        oauth.public_api_url = public_api.map(str::to_owned);
        let w = World::start_with(|s| {
            s.with_agent_signer(signer())
                .with_agent_oauth(oauth)
                .with_workload_verifier(ExternalVerifier::new(
                    IssuerRegistry::new(access).unwrap(),
                    DEFAULT_MAX_LIFETIME,
                ))
        })
        .await;
        let org = w.person("alice").await.org;
        for (name, role) in [("adam", "admin"), ("mia", "member")] {
            let p = w.person(name).await;
            w.plant(org, p.id, role).await;
        }
        let made = w
            .as_("alice")
            .org(org)
            .post(URL, json!({ "name": "deploy" }))
            .await
            .expect(StatusCode::CREATED);
        let account = made.body["id"].as_str().unwrap().to_owned();
        Self {
            w,
            org,
            account,
            platform,
        }
    }

    fn trusts(&self) -> String {
        format!("{URL}/{}/trusts", self.account)
    }

    async fn call(&self, who: &str, m: Method, url: &str, body: Option<Value>) -> Reply {
        self.w.as_(who).org(self.org).send(m, url, body).await
    }

    /// A trust made through the API, its issuer then moved to the stand-in platform.
    async fn trust(&self, trusted: Value) -> Value {
        let made = self
            .call("alice", Method::POST, &self.trusts(), Some(trusted))
            .await
            .expect(StatusCode::CREATED)
            .body;
        let id: Uuid = made["id"].as_str().unwrap().parse().unwrap();
        let mut c = self.w.pg.admin().await;
        sql::query("UPDATE service_account_trusts SET issuer = $1 WHERE id = $2")
            .bind(self.platform.uri())
            .bind(id)
            .execute(&mut c)
            .await
            .unwrap();
        made
    }

    /// An identity token of a push to main in the production environment, with `changes`.
    fn identity(&self, changes: Value) -> String {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut claims = json!({
            "iss": self.platform.uri(), "aud": SERVER, "iat": now, "exp": now + 600,
            "jti": Uuid::new_v4().to_string(),
            "repository": "acme/shop", "repository_id": "42", "environment": "production",
            "event_name": "push", "ref": "refs/heads/main", "run_id": "777",
            "sha": "714a629c0b401fdce83e847fc9589983fc6f46bc", "actor": "canary-person",
        });
        for (k, v) in changes.as_object().unwrap() {
            claims[k] = v.clone();
        }
        self.w
            .token_with("repo:acme/shop:environment:production", claims)
    }

    async fn sign_in(&self, handle: &Value, token: &str) -> Reply {
        let body = json!({ "trust": handle, "token": token });
        self.w.anonymous().post(SIGN_IN, body).await
    }

    /// The token a job gets through `trust`.
    async fn token(&self, trust: &Value, changes: Value) -> String {
        let r = self
            .sign_in(&trust["handle"], &self.identity(changes))
            .await
            .expect(StatusCode::OK);
        r.body["access_token"].as_str().unwrap().to_owned()
    }

    fn with(&self, token: &str) -> Call<'_> {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {token}"))
    }

    /// Alice sets what the account may do.
    async fn access(&self, access: Value) {
        let url = format!("{URL}/{}/access", self.account);
        self.call("alice", Method::PUT, &url, Some(access))
            .await
            .expect(StatusCode::OK);
    }

    async fn last_refusal(&self) -> Value {
        let events = self.w.ledger(self.org).await;
        let (kind, actor, _, attrs) = events.last().unwrap();
        assert_eq!(kind, "service_account.sign_in_refused");
        assert_eq!(actor, "service:control_plane");
        serde_json::from_str(attrs).unwrap()
    }
}

fn claims(r: &Reply) -> ServiceClaims {
    let token = r.body["access_token"].as_str().unwrap();
    let key = signer().jwk().verifying_key().unwrap();
    assert!(verify(token, &key).is_err(), "never an agent's token");
    verify_service(token, &key).unwrap()
}

#[tokio::test]
async fn only_owners_and_admins_manage_trusts_and_a_loose_one_is_refused() {
    let s = Setup::new().await;
    let url = s.trusts();
    let made = s.trust(production()).await;
    assert_eq!(made["trusted"], production());
    assert_eq!(made["audience"], SERVER);
    assert_eq!(
        made["issuer"],
        "https://token.actions.githubusercontent.com"
    );
    assert!(made["handle"].as_str().unwrap().starts_with("lst_"));
    let one = format!("{url}/{}", made["id"].as_str().unwrap());

    for (m, url, body) in [
        (Method::POST, url.as_str(), Some(production())),
        (Method::GET, url.as_str(), None),
        (Method::DELETE, one.as_str(), None),
    ] {
        s.call("mia", m, url, body)
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    let listed = s
        .call("adam", Method::GET, &url, None)
        .await
        .expect(StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(listed.body["items"][0]["id"], made["id"]);

    let mut whole_repository = production();
    whole_repository
        .as_object_mut()
        .unwrap()
        .remove("environment");
    let mut any_branch = whole_repository.clone();
    any_branch["branch"] = json!("*");
    for loose in [whole_repository, any_branch] {
        s.call("alice", Method::POST, &url, Some(loose))
            .await
            .expect(StatusCode::UNPROCESSABLE_ENTITY);
    }
    // Another workspace finds neither the account nor its trust.
    let bob = s.w.person("bob").await.org;
    let theirs = |m, url| s.w.as_("bob").org(bob).send(m, url, None);
    theirs(Method::GET, &url)
        .await
        .expect(StatusCode::NOT_FOUND);
    theirs(Method::DELETE, &one)
        .await
        .expect(StatusCode::NOT_FOUND);

    s.call("adam", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    s.call("adam", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::NOT_FOUND);
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    let trusts: Vec<&String> = kinds.iter().filter(|k| k.contains(".trust_")).collect();
    assert_eq!(
        trusts,
        [
            "service_account.trust_added",
            "service_account.trust_removed"
        ]
    );
}

#[tokio::test]
async fn an_account_has_at_most_twenty_trusts() {
    let s = Setup::new().await;
    for i in 0..21 {
        let mut t = production();
        t["environment"] = json!(format!("env-{i}"));
        let r = s.call("alice", Method::POST, &s.trusts(), Some(t)).await;
        let expected = if i < 20 {
            StatusCode::CREATED
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        r.expect(expected);
    }
}

#[tokio::test]
async fn a_job_signs_in_and_a_repeat_of_its_identity_token_gets_a_lesser_token() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    let identity = s.identity(json!({}));
    let public_key = vec![5u8; 1216];
    let body = json!({
        "trust": trust["handle"], "token": identity, "public_key": STANDARD.encode(&public_key),
    });
    let first =
        s.w.anonymous()
            .post(SIGN_IN, body)
            .await
            .expect(StatusCode::OK);
    assert_eq!(first.headers["cache-control"], "no-store");
    assert_eq!(first.body["first_use"], true);
    assert_eq!(first.body["expires_in"], 900);
    let c = claims(&first);
    assert_eq!(c.sub.to_string(), s.account);
    assert_eq!(c.org, s.org);
    assert_eq!(c.trust.to_string(), trust["id"].as_str().unwrap());
    assert!(c.first);
    let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(&public_key));
    assert_eq!(c.key, Some(fingerprint));

    // Terraform starts more than once with one identity token. The repeat says what it is.
    let again = s
        .sign_in(&trust["handle"], &identity)
        .await
        .expect(StatusCode::OK);
    assert_eq!(again.body["first_use"], false);
    let c = claims(&again);
    assert!(!c.first);
    assert_eq!(c.key, None);
    // One that cannot be remembered counts as a repeat.
    let nameless = s.identity(json!({ "jti": null }));
    let r = s.sign_in(&trust["handle"], &nameless).await;
    assert_eq!(r.expect(StatusCode::OK).body["first_use"], false);

    let events = s.w.ledger(s.org).await;
    let (kind, actor, target, attrs) = events
        .iter()
        .find(|e| e.0 == "service_account.signed_in")
        .unwrap();
    let me = format!("serviceaccount:{}", s.account);
    assert_eq!((actor, target.as_ref()), (&me, Some(&me)), "{kind}");
    let attrs: Value = serde_json::from_str(attrs).unwrap();
    let recorded = attrs["claims"]["text"].as_str().unwrap();
    for part in [
        "repository=acme/shop",
        "environment=production",
        "run_id=777",
        "sha=714a629c0b401fdce83e847fc9589983fc6f46bc",
    ] {
        assert!(recorded.contains(part), "{recorded}");
    }
    let all = format!("{events:?}");
    assert!(!all.contains("canary-person") && !all.contains(&identity));

    let shown = s
        .call("alice", Method::GET, &s.trusts(), None)
        .await
        .expect(StatusCode::OK);
    assert!(shown.body["items"][0]["last_used_at"].is_string());
    let shown = s.call("alice", Method::GET, URL, None).await;
    assert!(shown.body["items"][0]["last_used_at"].is_string());
}

#[tokio::test]
async fn a_hold_stops_new_trusts_but_not_signing_in_to_read() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    // Placed through the API, so it holds from now on.
    let hold = json!({ "stops": ["agents", "changes"], "reason": "Incident review." });
    let freeze = "/v1/orgs/current/holds/admin.freeze";
    s.call("alice", Method::PUT, freeze, Some(hold))
        .await
        .expect(StatusCode::OK);
    let r = s
        .call("alice", Method::POST, &s.trusts(), Some(production()))
        .await;
    r.expect(StatusCode::LOCKED);
    s.sign_in(&trust["handle"], &s.identity(json!({})))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn two_sign_ins_at_once_get_one_full_token() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    let identity = s.identity(json!({}));
    let (a, b) = tokio::join!(
        s.sign_in(&trust["handle"], &identity),
        s.sign_in(&trust["handle"], &identity)
    );
    let mut firsts = [a, b].map(|r| r.expect(StatusCode::OK).body["first_use"] == true);
    firsts.sort_unstable();
    assert_eq!(firsts, [false, true]);
}

#[tokio::test]
async fn every_refusal_looks_the_same_and_its_reason_is_in_the_audit_log() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    let handle = &trust["handle"];
    let good = s.identity(json!({}));
    let mut bodies = Vec::new();

    for (changes, reason) in [
        (json!({ "environment": "staging" }), "claims"),
        (json!({ "repository_id": "43" }), "claims"),
        (json!({ "event_name": "pull_request_target" }), "claims"),
        (json!({ "aud": "https://other.example" }), "invalid"),
        (json!({ "iss": "https://evil.example" }), "issuer"),
    ] {
        let r = s.sign_in(handle, &s.identity(changes.clone())).await;
        bodies.push(r.expect(StatusCode::UNAUTHORIZED).body);
        let attrs = s.last_refusal().await;
        assert_eq!(attrs["reason"]["code"], reason, "{changes}");
        // Only a token that verified is quoted.
        assert_eq!(attrs["claims"].is_object(), reason == "claims", "{attrs}");
    }

    let pause = format!("{URL}/{}/pause", s.account);
    s.call("alice", Method::PUT, &pause, None)
        .await
        .expect(StatusCode::OK);
    let r = s.sign_in(handle, &good).await;
    bodies.push(r.expect(StatusCode::UNAUTHORIZED).body);
    assert_eq!(s.last_refusal().await["reason"]["code"], "paused");
    s.call("alice", Method::DELETE, &pause, None)
        .await
        .expect(StatusCode::OK);
    // A refusal does not use the identity token up.
    let r = s.sign_in(handle, &good).await.expect(StatusCode::OK);
    assert_eq!(r.body["first_use"], true);

    let one = format!("{}/{}", s.trusts(), trust["id"].as_str().unwrap());
    s.call("alice", Method::DELETE, &one, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    for handle in [handle.clone(), json!("lst_nonsense"), json!("lsw_AAAA")] {
        let r = s.sign_in(&handle, &s.identity(json!({}))).await;
        bodies.push(r.expect(StatusCode::UNAUTHORIZED).body);
    }
    let same = |b: &Value| (b["title"].clone(), b["detail"].clone(), b["code"].clone());
    assert!(
        bodies.iter().all(|b| same(b) == same(&bodies[0])),
        "{bodies:?}"
    );

    let short = json!({ "trust": handle, "token": good, "public_key": "AAAA" });
    let r = s.w.anonymous().post(SIGN_IN, short).await;
    assert!(r.status.is_client_error() && r.status != StatusCode::UNAUTHORIZED);
}

/// On the management routes the token does what the account's API keys do: nothing until an admin gives the account
/// access, and never a user's own things, another key or a way in.
#[tokio::test]
async fn the_token_manages_what_the_account_may_and_the_log_names_its_trust() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    let token = s.token(&trust, json!({ "jti": "one" })).await;
    let get = async |url: &str| s.with(&token).get(url).await.status;
    for url in ["/v1/projects", "/v1/agents", "/v1/audit/events"] {
        assert_eq!(get(url).await, StatusCode::FORBIDDEN, "{url}");
    }
    s.access(
        json!({ "access": { "projects": "change", "secrets": "change" }, "all_projects": true }),
    )
    .await;
    // What it may do is read now, so the token it already has can.
    let made = s
        .with(&token)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let one = format!("/v1/projects/{}", made.body["id"].as_str().unwrap());
    assert_eq!(get(&one).await, StatusCode::OK);
    assert_eq!(get("/v1/agents").await, StatusCode::FORBIDDEN);
    // Terraform starts more than once with one identity token.
    let again = s.token(&trust, json!({ "jti": "one" })).await;
    s.with(&again).get(&one).await.expect(StatusCode::OK);

    let ledger = s.w.ledger(s.org).await;
    let done = ledger.iter().find(|e| e.0 == "project.created").unwrap();
    let through = s.w.internal_id(trust["id"].as_str().unwrap()).await;
    let account = s.w.internal_id(&s.account).await.to_string();
    assert!(done.1.contains(&account), "{}", done.1);
    let attrs: Value = serde_json::from_str(&done.3).unwrap();
    assert_eq!(attrs["via_trust_id"]["id"], through.to_string());
    assert!(attrs.get("via_key_id").is_none(), "{attrs}");

    let account = format!("{URL}/{}", s.account);
    let refused = [
        (Method::GET, "/v1/me".to_owned(), None),
        (Method::GET, account.clone(), None),
        (
            Method::POST,
            format!("{account}/api-keys"),
            Some(json!({ "name": "more" })),
        ),
        (Method::POST, s.trusts(), Some(production())),
        (
            Method::PUT,
            format!("{account}/access"),
            Some(json!({ "access": { "agent_access": "change" }, "all_projects": true })),
        ),
    ];
    for (verb, url, body) in refused {
        let r = s.with(&token).send(verb, &url, body).await;
        assert!(
            [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&r.status),
            "{url}: {}",
            r.status
        );
    }
    let r = s.with(&token).get("/v1/api-keys/current").await;
    r.expect(StatusCode::NOT_FOUND);

    // It names its own workspace, whatever a header says.
    let other = s.w.person("carol").await.org;
    s.with(&token)
        .org(other)
        .get(&one)
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_repeated_identity_token_makes_no_agent_and_gives_none_a_secret() {
    let s = Setup::new().await;
    s.access(json!({
        "access": { "projects": "view", "agent_access": "change" }, "all_projects": true, "manage_agents": true
    }))
    .await;
    let trust = s.trust(production()).await;
    let first = s.token(&trust, json!({ "jti": "one" })).await;
    let repeat = s.token(&trust, json!({ "jti": "one" })).await;
    let bot = json!({ "name": "bot" });
    let made = s.with(&first).post("/v1/agents", bot.clone()).await;
    let made = made.expect(StatusCode::CREATED);
    let agent = format!("/v1/agents/{}", made.body["agent"]["id"].as_str().unwrap());
    for (verb, url, body) in [
        (Method::POST, "/v1/agents".to_owned(), Some(bot)),
        (Method::POST, "/v1/grants".to_owned(), Some(json!({}))),
        (Method::POST, format!("{agent}/enrollment-secret"), None),
        (Method::DELETE, agent.clone(), None),
    ] {
        let r = s.with(&repeat).send(verb, &url, body).await;
        let r = r.expect(StatusCode::FORBIDDEN);
        assert!(r.text.contains("was used before"), "{url}: {}", r.text);
    }
    // The rest of what the account may do stays open to it.
    for url in ["/v1/projects", &agent] {
        s.with(&repeat).get(url).await.expect(StatusCode::OK);
    }
}

#[tokio::test]
async fn a_token_stops_managing_when_the_account_is_paused_or_its_trust_or_itself_is_gone() {
    let s = Setup::new().await;
    s.access(json!({ "access": { "projects": "view" }, "all_projects": true }))
        .await;
    let (first, second) = (s.trust(production()).await, s.trust(production()).await);
    let (one, two) = (
        s.token(&first, json!({})).await,
        s.token(&second, json!({})).await,
    );
    let get = async |token: &str| s.with(token).get("/v1/projects").await;
    get(&one).await.expect(StatusCode::OK);
    get(&two).await.expect(StatusCode::OK);

    let trust = format!("{}/{}", s.trusts(), first["id"].as_str().unwrap());
    s.call("alice", Method::DELETE, &trust, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    get(&one).await.expect(StatusCode::UNAUTHORIZED);

    let pause = format!("{URL}/{}/pause", s.account);
    s.call("alice", Method::PUT, &pause, None)
        .await
        .expect(StatusCode::OK);
    let r = get(&two).await.expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("paused"), "{}", r.text);
    s.call("alice", Method::DELETE, &pause, None)
        .await
        .expect(StatusCode::OK);
    get(&two).await.expect(StatusCode::OK);

    let account = format!("{URL}/{}", s.account);
    s.call("alice", Method::DELETE, &account, None)
        .await
        .expect(StatusCode::NO_CONTENT);
    get(&two).await.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_branch_alone_changes_nothing_in_production() {
    let s = Setup::new().await;
    s.access(
        json!({ "access": { "secrets": "change" }, "all_projects": true, "production": true }),
    )
    .await;
    let mut m = s.w.pg.make(s.org).await;
    let place = m.place("shop", "dev").await;
    let live = m.production(place.project, "live").await;
    let project = s.w.public_id("projects", place.project).await;
    let branch = json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42", "branch": "main" });
    let (guarded, branch) = (s.trust(production()).await, s.trust(branch).await);
    for (trust, env, name, expected) in [
        (&branch, place.env, "A", StatusCode::CREATED),
        (&branch, live, "B", StatusCode::FORBIDDEN),
        (&guarded, live, "C", StatusCode::CREATED),
    ] {
        let token = s.token(trust, json!({})).await;
        let env = s.w.public_id("environments", env).await;
        let url = format!("/v1/projects/{project}/environments/{env}/secrets");
        s.with(&token)
            .post(&url, json!({ "name": name }))
            .await
            .expect(expected);
    }
}

#[tokio::test]
async fn a_server_with_an_address_for_scripts_takes_tokens_made_for_that_address() {
    let s = Setup::at(Some("https://api.example.test")).await;
    let trust = s.trust(production()).await;
    let audience = "https://api.example.test/v1/oauth";
    assert_eq!(trust["audience"], audience);
    let to_console = s.identity(json!({ "aud": SERVER, "jti": "one" }));
    s.sign_in(&trust["handle"], &to_console)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let to_api = s.identity(json!({ "aud": audience, "jti": "two" }));
    s.sign_in(&trust["handle"], &to_api)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_server_that_does_not_know_its_address_takes_no_trust() {
    let w = World::start().await;
    let org = w.person("alice").await.org;
    let made = w
        .as_("alice")
        .org(org)
        .post(URL, json!({ "name": "deploy" }))
        .await
        .expect(StatusCode::CREATED);
    let url = format!("{URL}/{}/trusts", made.body["id"].as_str().unwrap());
    let r = w.as_("alice").org(org).post(&url, production()).await;
    r.expect(StatusCode::SERVICE_UNAVAILABLE);
    let body = json!({ "trust": "lst_AAAA", "token": "x" });
    let r = w.anonymous().post(SIGN_IN, body).await;
    r.expect(StatusCode::SERVICE_UNAVAILABLE);
}

/// A trust's handle is no secret: it stands in workflow files.
#[tokio::test]
async fn whoever_knows_a_handle_cannot_keep_its_jobs_out_or_fill_the_audit_log() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    for _ in 0..70 {
        s.sign_in(&trust["handle"], "not-a-token")
            .await
            .expect(StatusCode::UNAUTHORIZED);
    }
    let r = s.sign_in(&trust["handle"], &s.identity(json!({}))).await;
    assert_eq!(r.expect(StatusCode::OK).body["first_use"], true);

    let events = s.w.ledger(s.org).await;
    let refusals = events
        .iter()
        .filter(|(kind, ..)| kind == "service_account.sign_in_refused");
    assert_eq!(refusals.count(), 60);
}

#[tokio::test]
async fn behind_a_proxy_each_caller_has_its_own_attempts() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    let from = async |ip: &str, token: String| {
        let body = json!({ "trust": trust["handle"], "token": token });
        let call = s.w.anonymous().header("x-forwarded-for", ip);
        call.post(SIGN_IN, body).await.status
    };
    for _ in 0..30 {
        let status = from("203.0.113.9", "not-a-token".into()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let used_up = from("203.0.113.9", s.identity(json!({}))).await;
    assert_eq!(used_up, StatusCode::UNAUTHORIZED);
    let other = from("203.0.113.10", s.identity(json!({}))).await;
    assert_eq!(other, StatusCode::OK);
}

/// A job that proved who it is hears that it came too often, not that it is refused.
#[tokio::test]
async fn a_trust_that_lets_in_too_many_jobs_says_so() {
    let s = Setup::new().await;
    let trust = s.trust(production()).await;
    for _ in 0..60 {
        s.sign_in(&trust["handle"], &s.identity(json!({})))
            .await
            .expect(StatusCode::OK);
    }
    s.sign_in(&trust["handle"], &s.identity(json!({})))
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
}
