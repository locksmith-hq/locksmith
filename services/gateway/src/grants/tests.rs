use super::*;
use secrecy::SecretString;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b1);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b2);

#[tokio::test]
async fn control_plane_grants_are_read_with_the_service_token() {
    let cp = MockServer::start().await;
    let secret = Uuid::now_v7();
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
        .and(header(
            "authorization",
            format!("Bearer {}", "s".repeat(32)).as_str(),
        ))
        .and(header("x-locksmith-org", ORG.to_string().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "agent_id": AGENT,
            "items": [{
                "grant_id": Uuid::now_v7(), "secret_id": secret, "secret_name": "STRIPE_KEY",
                "mode": "relay", "expires_at": "2099-01-01T00:00:00Z"
            }]
        })))
        .mount(&cp)
        .await;
    let other = Uuid::now_v7();
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/agents/{other}/grants")))
        .respond_with(ResponseTemplate::new(404))
        .mount(&cp)
        .await;
    let client = ControlPlane::new(
        cp.uri().parse().unwrap(),
        ORG,
        SecretString::from("s".repeat(32)),
    )
    .unwrap();
    let g = client.grants_on(AGENT, key_names([secret])).await.unwrap();
    assert_eq!(g.len(), 1);
    assert_eq!(
        (
            g[0].secret_id,
            g[0].secret_name.as_str(),
            g[0].mode.as_str()
        ),
        (secret, "STRIPE_KEY", "relay")
    );
    assert!(g[0].expires_at.is_some());
    assert_eq!(
        client.grants_on(other, key_names([secret])).await,
        Ok(Vec::new()),
        "deleted agent"
    );
}

fn grant(secret_id: Uuid, mode: &str, expires_at: Option<OffsetDateTime>) -> Grant {
    Grant {
        grant_id: Uuid::now_v7(),
        secret_id,
        secret_public_id: None,
        secret_name: "S".to_owned(),
        project_name: None,
        environment_name: None,
        mode: mode.to_owned(),
        scope: None,
        expires_at,
        current_version: None,
        limits: Vec::new(),
        agent_docs: 0,
        limit_grants: Vec::new(),
    }
}

fn limited_grant(secret_id: Uuid, docs: serde_json::Value, agent_docs: usize) -> Grant {
    Grant {
        limits: serde_json::from_value(docs).unwrap(),
        agent_docs,
        ..grant(secret_id, MODE_RELAY, None)
    }
}

fn get(path: &str) -> ls_agent_token::limits::Call<'_> {
    ls_agent_token::limits::Call {
        method: "GET",
        host: "api.example.com",
        path,
    }
}

/// Review of V5: the agent's own rate is one budget across every key it reaches, a refused call counts
/// nothing, and a call that uses two keys is counted once.
#[test]
fn an_agents_own_rate_counts_by_agent_and_a_refusal_counts_nothing() {
    let counter = LimitCounter::default();
    let agent = Uuid::now_v7();
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    let mine = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 2, "per": "hour"}}]});
    let tight = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 1, "per": "hour"}}]});
    let grants = vec![
        limited_grant(a, serde_json::json!([mine.clone()]), 1),
        limited_grant(b, serde_json::json!([mine, tight]), 1),
    ];
    let now = OffsetDateTime::now_utc();
    let take = |ids: &[Uuid]| limit_refusal(&counter, agent, &grants, ids, now, get("/x"));
    // One call using both keys counts once against the agent's rate and once against b's own.
    assert_eq!(take(&[a, b]), None);
    // b's own rate is used up: refused, and the agent's rate isn't counted for it.
    assert_eq!(take(&[b]), Some(LimitRefusal::RateLimited));
    assert_eq!(take(&[a]), None, "the agent had one call left");
    assert_eq!(
        take(&[a]),
        Some(LimitRefusal::RateLimited),
        "shared across keys"
    );
}

/// A project's rate, set by an admin, holds for a key with a grant of its own out of the same budget.
#[test]
fn a_scope_grants_rate_is_shared_with_a_key_granted_on_its_own() {
    let counter = LimitCounter::default();
    let agent = Uuid::now_v7();
    let (a, b, project) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let own = serde_json::json!({"v": 1, "rules": [{"effect": "allow"}]});
    let rate = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 1, "per": "hour"}}]});
    let mut through_project = limited_grant(a, serde_json::json!([rate.clone()]), 0);
    through_project.limit_grants = vec![project];
    let mut on_its_own = limited_grant(b, serde_json::json!([own, rate]), 0);
    on_its_own.limit_grants = vec![on_its_own.grant_id, project];
    let grants = vec![through_project, on_its_own];
    let now = OffsetDateTime::now_utc();
    let take = |id: Uuid| limit_refusal(&counter, agent, &grants, &[id], now, get("/x"));
    assert_eq!(take(a), None);
    assert_eq!(take(b), Some(LimitRefusal::RateLimited));
}

#[test]
fn windows_are_evicted_by_their_own_length() {
    use ls_agent_token::limits::{Per, Rate};
    let counter = LimitCounter::default();
    let hour = Rate {
        max: 1,
        per: Per::Hour,
    };
    let second = Rate {
        max: 1,
        per: Per::Second,
    };
    let key = |n: u128| (Uuid::from_u128(n), Uuid::nil(), 0, 0);
    let now = 1_000_000;
    assert!(counter.take_all(&[(key(0), hour)], now));
    // Fill the map with per-second windows that end at once.
    for n in 1..MAX_WINDOWS as u128 {
        assert!(counter.take_all(&[(key(n), second)], now));
    }
    // A second later the map is full; the ended per-second windows go, the live hour window stays.
    assert!(counter.take_all(&[(key(u128::MAX), second)], now + 1));
    assert!(
        !counter.take_all(&[(key(0), hour)], now + 1),
        "the hour's call is still counted"
    );
    assert!(counter.windows.lock().unwrap().len() < 10);
}

#[test]
fn limits_answer_for_each_kind_of_access_and_the_strictest_holds() {
    let secret = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    let relay = |docs| vec![limited_grant(secret, docs, 1)];
    let none = vec![grant(secret, MODE_RELAY, None)];
    let empty = vec![limited_grant(
        secret,
        serde_json::json!([{"v": 1, "rules": []}]),
        0,
    )];
    let some = vec![limited_grant(
        secret,
        serde_json::json!([{"v": 1, "rules": [{"effect": "allow"}]}]),
        1,
    )];
    for open in [&none, &empty] {
        assert_eq!(git_access(open, secret, now), Some(GitAccess::Allow));
        assert_eq!(database_access(open, secret, now), Some(Effect::Allow));
        assert!(allows_mcp(open, secret, now));
    }
    // Rules alone speak of HTTP calls: every other way of using the key is refused.
    assert!(allows_relay(&some, secret, now));
    assert_eq!(git_access(&some, secret, now), Some(GitAccess::Deny));
    assert_eq!(database_access(&some, secret, now), Some(Effect::Deny));
    assert!(!allows_mcp(&some, secret, now));

    let v2 = |git: &str, databases: &str, mcp: &str| {
        serde_json::json!({"v": 2, "rules": [{"effect": "deny"}], "git": git,
                "databases": databases, "cloud": "approve", "mcp": mcp})
    };
    let agent = v2("approve_delete", "allow", "rules");
    let one = relay(serde_json::json!([agent.clone()]));
    assert_eq!(
        git_access(&one, secret, now),
        Some(GitAccess::ApproveDelete)
    );
    assert_eq!(database_access(&one, secret, now), Some(Effect::Allow));
    assert!(allows_mcp(&one, secret, now));
    let both = relay(serde_json::json!([
        agent,
        v2("approve_push", "approve", "deny")
    ]));
    assert_eq!(git_access(&both, secret, now), Some(GitAccess::ApprovePush));
    assert_eq!(database_access(&both, secret, now), Some(Effect::Approve));
    assert!(!allows_mcp(&both, secret, now));

    // Cloud credentials are of a grant to delegate, and no grant is no access.
    assert_eq!(cloud_access(&both, secret, now), None);
    assert_eq!(git_access(&both, Uuid::now_v7(), now), None);
    let mut delegate = both;
    delegate[0].mode = MODE_DELEGATE.into();
    assert_eq!(cloud_access(&delegate, secret, now), Some(Effect::Approve));
    delegate[0].expires_at = Some(now - time::Duration::seconds(1));
    assert_eq!(cloud_access(&delegate, secret, now), None);
}

#[test]
fn allows_relay_needs_an_unexpired_relay_grant_for_the_secret() {
    let secret = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    let past = Some(now - time::Duration::seconds(1));
    let future = Some(now + time::Duration::seconds(60));
    assert!(allows_relay(&[grant(secret, "relay", None)], secret, now));
    assert!(allows_relay(&[grant(secret, "relay", future)], secret, now));
    assert!(!allows_relay(&[], secret, now));
    assert!(!allows_relay(&[grant(secret, "relay", past)], secret, now));
    assert!(
        !allows_relay(&[grant(secret, "relay", Some(now))], secret, now),
        "expiry is exclusive"
    );
    assert!(!allows_relay(&[grant(secret, "inject", None)], secret, now));
    assert!(!allows_relay(
        &[grant(Uuid::now_v7(), "relay", None)],
        secret,
        now
    ));
}

#[test]
fn cache_ttl_is_at_most_ten_seconds() {
    let src = Arc::new(testkit::StubGrants::default());
    let c = GrantCache::new(
        src.clone(),
        GrantCacheSettings {
            ttl: Duration::from_secs(3600),
            max_entries: 10,
        },
    );
    assert_eq!(c.ttl(), MAX_CACHE_TTL);
    assert_eq!(MAX_CACHE_TTL, Duration::from_secs(10));
    assert_eq!(
        GrantCache::new(src, GrantCacheSettings::default()).ttl(),
        MAX_CACHE_TTL
    );
}

fn cache(src: Arc<testkit::StubGrants>, max_entries: usize) -> GrantCache {
    GrantCache::new(
        src,
        GrantCacheSettings {
            ttl: MAX_CACHE_TTL,
            max_entries,
        },
    )
}

/// The cache's name for the agent's grants on `secret`.
fn held(secret: Uuid) -> CacheKey {
    (AGENT, KeyName::Id(secret))
}

#[test]
fn cached_set_expires_at_the_ttl() {
    let c = cache(Arc::default(), 10);
    let t0 = Instant::now();
    let secret = Uuid::now_v7();
    let set = vec![grant(secret, "relay", None)];
    c.insert_at(held(secret), set.clone(), t0);
    assert_eq!(
        c.get_at(&held(secret), t0 + Duration::from_millis(9_999)),
        Some(set)
    );
    assert_eq!(
        c.get_at(&held(secret), t0 + MAX_CACHE_TTL),
        None,
        "gone at the TTL"
    );
    assert_eq!(c.get_at(&held(secret), t0), None, "and removed");
}

#[test]
fn cache_is_bounded() {
    let c = cache(Arc::default(), 2);
    let t0 = Instant::now();
    let [a, b, d] = [(); 3].map(|()| held(Uuid::now_v7()));
    c.insert_at(a.clone(), Vec::new(), t0);
    c.insert_at(b.clone(), Vec::new(), t0 + Duration::from_millis(1));
    c.insert_at(d.clone(), Vec::new(), t0 + Duration::from_millis(2));
    let now = t0 + Duration::from_millis(3);
    assert_eq!(c.get_at(&a, now), None, "oldest evicted");
    assert!(c.get_at(&b, now).is_some() && c.get_at(&d, now).is_some());
}

#[test]
fn cache_sweeps_expired_entries_only_when_full() {
    let c = cache(Arc::default(), 3);
    let t0 = Instant::now();
    let [a, b, d, e] = [(); 4].map(|()| held(Uuid::now_v7()));
    c.insert_at(a.clone(), Vec::new(), t0);
    c.insert_at(b.clone(), Vec::new(), t0 + Duration::from_secs(5));
    // `a` is stale but the map is below the bound: no sweep, and it is never served.
    let later = t0 + MAX_CACHE_TTL + Duration::from_secs(1);
    c.insert_at(d.clone(), Vec::new(), later);
    assert_eq!(c.lock().len(), 3, "no sweep below the bound");
    // Full: the sweep drops only the stale `a`; the fresh `b` and `d` survive.
    c.insert_at(e.clone(), Vec::new(), later);
    assert_eq!(c.lock().len(), 3);
    assert!(!c.lock().contains_key(&a), "stale entry swept");
    for k in [&b, &d, &e] {
        assert!(c.get_at(k, later).is_some());
    }
    // Refreshing a key already in a full map evicts nothing.
    c.insert_at(e, Vec::new(), later);
    assert_eq!(c.lock().len(), 3);
}

#[tokio::test]
async fn uncached_read_sees_a_revocation_the_cache_still_hides() {
    let src = Arc::new(testkit::StubGrants::default());
    let secret = Uuid::now_v7();
    let key = || key_names([secret]);
    src.set(AGENT, vec![grant(secret, "relay", None)]);
    let c = cache(src.clone(), 10);
    assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1);
    src.set(AGENT, Vec::new());
    let stale = c.grants_on(AGENT, key()).await.unwrap();
    assert_eq!(stale.len(), 1, "cache is stale");
    assert!(c.grants_on_uncached(AGENT, key()).await.unwrap().is_empty());
    let after = c.grants_on(AGENT, key()).await.unwrap();
    assert!(after.is_empty(), "cache refreshed");
}

#[tokio::test]
async fn cache_serves_within_the_ttl_and_never_caches_errors() {
    let src = Arc::new(testkit::StubGrants::default());
    let secret = Uuid::now_v7();
    let key = || key_names([secret]);
    src.set(AGENT, vec![grant(secret, "relay", None)]);
    let c = cache(src.clone(), 10);
    assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1);
    src.set(AGENT, Vec::new());
    assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1, "cached");
    assert_eq!(src.calls(), 1);

    let failing = Arc::new(testkit::StubGrants {
        fail: true,
        ..testkit::StubGrants::default()
    });
    let c = cache(failing.clone(), 10);
    for _ in 0..2 {
        assert_eq!(
            c.grants_on(AGENT, key()).await,
            Err(GrantError::Unavailable)
        );
    }
    assert_eq!(failing.calls(), 2, "errors are not cached");

    let off = GrantCache::new(
        src.clone(),
        GrantCacheSettings {
            ttl: Duration::ZERO,
            max_entries: 10,
        },
    );
    off.grants_on(AGENT, key()).await.unwrap();
    off.grants_on(AGENT, key()).await.unwrap();
    assert_eq!(src.calls(), 3, "zero TTL disables caching");
}

/// Only the keys the cache does not hold are read, that an agent holds no grant on one is kept too, and a key
/// named by its public id is then known by its id.
#[tokio::test]
async fn cache_reads_only_the_keys_it_does_not_hold() {
    let src = Arc::new(testkit::StubGrants::default());
    let (a, b, none) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let public = |id: &str| KeyName::parse(id).unwrap();
    src.set(
        AGENT,
        vec![
            Grant {
                secret_public_id: Some("sec_83nuRe423j3Xn4".to_owned()),
                ..grant(a, "relay", None)
            },
            grant(b, "relay", None),
        ],
    );
    let c = cache(src.clone(), 10);
    let got = c
        .grants_on(AGENT, vec![public("sec_83nuRe423j3Xn4")])
        .await
        .unwrap();
    assert_eq!(got[0].secret_id, a);
    assert_eq!(c.grants_on(AGENT, key_names([a])).await.unwrap(), got);
    assert_eq!(src.calls(), 1, "known by its id");
    assert_eq!(
        c.grants_on(AGENT, key_names([a, b])).await.unwrap().len(),
        2
    );
    assert_eq!(src.calls(), 2, "one read, for the other key");
    for _ in 0..2 {
        assert!(
            c.grants_on(AGENT, key_names([none]))
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(src.calls(), 3, "no grant is kept too");
    assert!(c.grants_on(AGENT, Vec::new()).await.unwrap().is_empty());
    assert_eq!(src.calls(), 3, "no key, no read");
}

fn client(cp: &MockServer) -> ControlPlane {
    ControlPlane::new(
        cp.uri().parse().unwrap(),
        ORG,
        SecretString::from("s".repeat(32)),
    )
    .unwrap()
}

/// A public id for a made-up secret: `sec_` and 14 characters of its own.
fn public_of(secret: Uuid) -> String {
    format!("sec_{}", &secret.simple().to_string()[18..])
}

fn item(secret: Uuid) -> serde_json::Value {
    serde_json::json!({"grant_id": Uuid::now_v7(), "secret_id": secret,
            "secret_public_id": public_of(secret), "secret_name": "PAYMENTS_PROVIDER_API_KEY",
            "project_name": "storefront", "environment_name": "production", "mode": "relay", "scope": null,
            "expires_at": null, "current_version": 3, "limits": [], "agent_docs": 0, "limit_grants": []})
}

/// An agent that may use 5,000 secrets: the check of a call names its keys, so the answer is as small as for an
/// agent with one. Many keys are read in several calls, and grants on other secrets, which a control plane that
/// does not know `secrets` sends, are left out.
#[tokio::test]
async fn a_check_reads_only_the_keys_it_names() {
    let cp = MockServer::start().await;
    let all: Vec<Uuid> = (0..5_000).map(|_| Uuid::now_v7()).collect();
    let asked = all.clone();
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
        .respond_with(move |r: &wiremock::Request| {
            let (_, names) = r.url.query_pairs().find(|(k, _)| k == "secrets").unwrap();
            let names: Vec<&str> = names.split(',').collect();
            assert!(names.len() <= KEYS_PER_READ);
            let stray = Uuid::from_u128(7);
            let items: Vec<_> = asked
                .iter()
                .filter(|s| {
                    names.contains(&s.to_string().as_str())
                        || names.contains(&public_of(**s).as_str())
                })
                .chain([&stray])
                .map(|s| item(*s))
                .collect();
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"agent_id": AGENT, "items": items}))
        })
        .mount(&cp)
        .await;
    let client = client(&cp);
    let public = KeyName::parse(&public_of(all[4_000])).unwrap();
    let got = client.grants_on(AGENT, vec![public]).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].secret_id, all[4_000]);
    let many = client
        .grants_on(AGENT, key_names(all[..120].iter().copied()))
        .await
        .unwrap();
    assert_eq!(many.len(), 120);
    assert_eq!(cp.received_requests().await.unwrap().len(), 1 + 3);
}

/// The whole list is read page by page, and one that never ends is refused.
#[tokio::test]
async fn the_whole_list_is_read_in_pages() {
    let cp = MockServer::start().await;
    let all: Vec<Uuid> = (0..2_500).map(|_| Uuid::now_v7()).collect();
    let secrets = all.clone();
    let cursor = |n: u8| URL_SAFE_NO_PAD.encode([n; 17]);
    Mock::given(method("GET"))
        .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
        .respond_with(move |r: &wiremock::Request| {
            let q: HashMap<_, _> = r.url.query_pairs().into_owned().collect();
            assert_eq!(q["limit"], LIST_PAGE.to_string());
            let at = q
                .get("after")
                .map_or(0, |a| URL_SAFE_NO_PAD.decode(a).unwrap()[0]);
            let mut pages = secrets.chunks(LIST_PAGE).skip(usize::from(at));
            let items: Vec<_> = pages.next().unwrap().iter().map(|s| item(*s)).collect();
            let mut body = serde_json::json!({"agent_id": AGENT, "items": items});
            if pages.next().is_some() {
                body["next"] = cursor(at + 1).into();
            }
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&cp)
        .await;
    let list = whole_list(&client(&cp), AGENT).await.unwrap();
    let ids: Vec<Uuid> = list.iter().map(|g| g.secret_id).collect();
    assert_eq!(ids, all);
    assert_eq!(cp.received_requests().await.unwrap().len(), 3);

    struct Endless;
    impl GrantSource for Endless {
        fn grants_on(
            &self,
            _: Uuid,
            _: Vec<KeyName>,
        ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn page(
            &self,
            _: Uuid,
            _: usize,
            _: Option<String>,
        ) -> BoxFuture<'_, Result<GrantPage, GrantError>> {
            Box::pin(async {
                Ok(GrantPage {
                    items: Vec::new(),
                    next: Some("again".to_owned()),
                })
            })
        }
    }
    assert_eq!(
        whole_list(&Endless, AGENT).await,
        Err(GrantError::BadResponse)
    );
}

#[test]
fn only_ids_of_secrets_and_cursors_go_in_a_url() {
    for bad in [
        "",
        "sec_",
        "sec_abc",
        "sec_83nuRe423j3Xn4x",
        "sec_a,sec_b",
        "sec_a&limit=1",
        "prj_a",
        "STRIPE_KEY",
    ] {
        assert_eq!(KeyName::parse(bad), None, "{bad}");
    }
    assert!(valid_cursor(&URL_SAFE_NO_PAD.encode([1; 17])));
    for bad in ["", "50", "nope", "a&limit=1"] {
        assert!(!valid_cursor(bad), "{bad}");
    }
}

#[test]
fn grants_for_another_agent_are_refused() {
    let body = serde_json::json!({ "agent_id": Uuid::now_v7(), "items": [] }).to_string();
    assert_eq!(
        parse_grants::<Grant>(body.as_bytes(), AGENT).err(),
        Some(GrantError::BadResponse)
    );
}
