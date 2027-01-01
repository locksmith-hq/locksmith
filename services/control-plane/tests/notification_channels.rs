//! What a chat channel may be told (`notify::channel`), read from a real ledger as the app role, and the alert that a
//! channel gets nothing any more.

mod common;

use axum::http::StatusCode;
use common::people::{Person, World};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, attr, kind, outcome};
use ls_control_plane::audit;
use ls_control_plane::db::sql;
use ls_control_plane::notify::Kind;
use ls_control_plane::notify::channel::{self, Group, Notice, Page};
use uuid::Uuid;

async fn ledger(w: &World, org: Uuid, event: Event) {
    w.pg.app_db(Default::default())
        .with_org(org, move |c| {
            Box::pin(async move { audit::append(c, org, &event).await.map(|_| ()) })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
}

async fn read(w: &World, org: Uuid, after: i64, limit: i64) -> Page {
    w.pg.app_db(Default::default())
        .with_org(org, move |c| {
            Box::pin(async move { channel::read(c, org, after, limit).await })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap()
}

/// Where the workspace's ledger ends now, so a test reads only what it writes.
async fn end(w: &World, org: Uuid) -> i64 {
    read(w, org, 0, 1000).await.last_seq.unwrap_or(0)
}

async fn since(w: &World, org: Uuid, after: i64) -> Vec<Notice> {
    read(w, org, after, 1000).await.notices
}

fn event(kind: Code, actor: Actor, target: Option<Target>, attrs: Attrs) -> Event {
    Event {
        kind,
        actor,
        target,
        outcome: outcome::OK,
        attrs,
    }
}

const GATEWAY: Actor = Actor::Service(ls_audit::service::GATEWAY);

async fn bob() -> (World, Person) {
    let w = World::start().await;
    let bob = w.person("bob").await;
    (w, bob)
}

#[tokio::test]
async fn a_user_is_named_by_display_name_and_never_by_email() {
    let (w, bob) = bob().await;
    let start = end(&w, bob.org).await;
    let pause = || audit::agents_paused(Actor::User(bob.id), bob.org, true);
    for (name, shown) in [
        (None, "A user"),
        (Some("Bob Stone"), "Bob Stone"),
        // What some sign-in providers put there.
        (Some("bob@acme.test"), "A user"),
    ] {
        let mut c = w.pg.admin().await;
        sql::query("UPDATE users SET display_name = $2 WHERE id = $1")
            .bind(bob.id)
            .bind(name)
            .execute(&mut c)
            .await
            .unwrap();
        ledger(&w, bob.org, pause()).await;
        let notices = since(&w, bob.org, start).await;
        let last = notices.last().unwrap();
        assert_eq!(last.payload.kind, Kind::AgentsPaused);
        assert_eq!(last.group, Group::Security);
        let words = channel::describe(&last.payload);
        assert!(
            words
                .body
                .starts_with(&format!("{shown} paused every agent"))
        );
        assert!(!format!("{:?}", last.payload).contains("bob@"));
    }
    // The member a change is about, too.
    let changed = event(
        kind::MEMBER_ROLE_CHANGED,
        Actor::User(bob.id),
        Some(Target::Org(bob.org)),
        Attrs::new().id(attr::MEMBER_ID, bob.id),
    );
    ledger(&w, bob.org, changed).await;
    let notices = since(&w, bob.org, start).await;
    let last = notices.last().unwrap();
    assert!(!format!("{:?}", last.payload).contains("bob@"));
    assert_eq!(last.about, Some(bob.id));
}

#[tokio::test]
async fn a_secrets_event_names_its_project_by_public_id_and_can_hide_every_name() {
    let (w, bob) = bob().await;
    let mut m = w.pg.make(bob.org).await;
    let place = m.place("shop", "live").await;
    let secret = m.secret(place.env, "AWS_KEY").await;
    let agent = m.agent("deploy-bot").await;
    let start = end(&w, bob.org).await;
    ledger(
        &w,
        bob.org,
        event(
            kind::ROTATION_FAILED,
            GATEWAY,
            Some(Target::Secret(secret)),
            Attrs::new().code(attr::REASON, Code::new("limit")),
        ),
    )
    .await;
    ledger(
        &w,
        bob.org,
        event(
            kind::RELAY_DENIED,
            Actor::Agent(agent),
            Some(Target::Secret(secret)),
            Attrs::new()
                .id(attr::SECRET_ID, secret)
                .host(attr::HOST, Host::parse("evil.example").unwrap()),
        ),
    )
    .await;
    let notices = since(&w, bob.org, start).await;
    let [rotation, denied] = notices.as_slice() else {
        panic!("{notices:?}");
    };
    assert_eq!(rotation.group, Group::Attention);
    assert_eq!(rotation.project, Some(place.project));
    assert_eq!(
        channel::describe(&rotation.payload).title,
        "live / AWS_KEY was not rotated"
    );
    let public: String = {
        let mut c = w.pg.admin().await;
        sql::query_scalar("SELECT public_id FROM projects WHERE id = $1")
            .bind(place.project)
            .fetch_one(&mut c)
            .await
            .unwrap()
    };
    assert_eq!(
        rotation.payload.link,
        format!("/secrets/{public}/rotation"),
        "never an internal id"
    );
    assert_eq!(denied.group, Group::Activity);
    assert_eq!(denied.project, Some(place.project));
    assert_eq!(denied.about, Some(agent));
    assert_eq!(
        channel::details(&denied.payload),
        [
            ("Agent", "deploy-bot"),
            ("Secret", "live / AWS_KEY"),
            ("Host", "evil.example")
        ]
    );
    for notice in &notices {
        let hidden = notice.clone().without_names().payload;
        let words = channel::describe(&hidden);
        let all = format!("{}{}{hidden:?}", words.title, words.body);
        for name in ["AWS_KEY", "deploy-bot", "evil.example", "live"] {
            assert!(!all.contains(name), "{name}: {all}");
        }
    }
}

#[tokio::test]
async fn a_channel_hears_of_an_approval_only_when_another_step_waits() {
    let (w, bob) = bob().await;
    let mut m = w.pg.make(bob.org).await;
    let place = m.place("shop", "live").await;
    let secret = m.secret(place.env, "AWS_KEY").await;
    let start = end(&w, bob.org).await;
    for decision in ["more_needed", "next_step", "last"] {
        let given = audit::secret_change_approval_given(
            Actor::User(bob.id),
            secret,
            Uuid::now_v7(),
            Code::new("value"),
            Code::new(decision),
        );
        ledger(&w, bob.org, given).await;
    }
    let notices = since(&w, bob.org, start).await;
    let [next] = notices.as_slice() else {
        panic!("{notices:?}");
    };
    assert_eq!(next.group, Group::Requests);
    // The change itself is not in the database here, so its secret has no name.
    assert_eq!(
        channel::describe(&next.payload).title,
        "A change to a secret waits for its next approval"
    );
}

#[tokio::test]
async fn what_only_one_user_is_told_never_reaches_a_channel() {
    let (w, bob) = bob().await;
    let mut m = w.pg.make(bob.org).await;
    let own = m.user_agent("laptop", bob.id).await;
    let identity = m.agent("ci-bot").await;
    let start = end(&w, bob.org).await;
    let asks = |agent| {
        event(
            kind::AGENT_APPROVAL_REQUESTED,
            Actor::Agent(agent),
            Some(Target::Agent(agent)),
            Attrs::new().id(attr::REQUEST_ID, Uuid::now_v7()),
        )
    };
    // A user's own agent asks that user; an agent identity asks the owners and admins.
    ledger(&w, bob.org, asks(own)).await;
    ledger(&w, bob.org, asks(identity)).await;
    for kind in [
        kind::MCP_REQUEST_DECIDED,
        kind::SECRET_CHANGE_DECIDED,
        kind::AGENT_APPROVAL_DECIDED,
        kind::AGENT_SIGN_IN_ENDING,
        kind::NOTIFICATION_CHANNEL_FAILING,
    ] {
        ledger(
            &w,
            bob.org,
            event(
                kind,
                Actor::User(bob.id),
                Some(Target::Agent(own)),
                Attrs::new(),
            ),
        )
        .await;
    }
    let notices = since(&w, bob.org, start).await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].group, Group::Requests);
    assert_eq!(
        channel::describe(&notices[0].payload).title,
        "ci-bot is waiting for approval"
    );
    // Nor once the agent is gone, when nothing says whose it was.
    w.exec("DELETE FROM agents WHERE id = $1", &[own]).await;
    let titles: Vec<_> = since(&w, bob.org, start)
        .await
        .iter()
        .map(|n| channel::describe(&n.payload).title)
        .collect();
    assert_eq!(titles, ["ci-bot is waiting for approval"]);
}

#[tokio::test]
async fn a_read_goes_on_from_the_last_row_it_looked_at_told_or_not() {
    let (w, bob) = bob().await;
    let start = end(&w, bob.org).await;
    let quiet = || {
        event(
            kind::NOTIFICATION_RULES_CHANGED,
            Actor::User(bob.id),
            Some(Target::Org(bob.org)),
            Attrs::new(),
        )
    };
    ledger(&w, bob.org, quiet()).await;
    ledger(&w, bob.org, quiet()).await;
    ledger(
        &w,
        bob.org,
        audit::agents_paused(Actor::User(bob.id), bob.org, true),
    )
    .await;
    let first = read(&w, bob.org, start, 2).await;
    assert!(first.notices.is_empty());
    let next = read(&w, bob.org, first.last_seq.unwrap(), 2).await;
    assert_eq!(next.notices.len(), 1);
    assert_eq!(Some(next.notices[0].seq), next.last_seq);
    let done = read(&w, bob.org, next.last_seq.unwrap(), 2).await;
    assert_eq!((done.notices.len(), done.last_seq), (0, None));
}

#[tokio::test]
async fn owners_and_admins_hear_what_their_identity_provider_needs() {
    let (w, bob) = bob().await;
    let (carol, dave) = (w.person("carol").await, w.person("dave").await);
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;
    let certificate = |reason: &'static str| {
        Attrs::new().code(attr::REASON, Code::new(reason)).host(
            attr::HOST,
            ls_audit::Host::parse("login.acme.test").unwrap(),
        )
    };
    for (kind, attrs) in [
        ("scim.needs_attention", Attrs::new().int(attr::COUNT, 3)),
        (
            "sso.needs_attention",
            Attrs::new()
                .code(attr::REASON, Code::new("refused"))
                .int(attr::COUNT, 1),
        ),
        (
            "sso.needs_attention",
            certificate("certificate").int(attr::DAYS_LEFT, 29),
        ),
        ("sso.needs_attention", certificate("expired")),
    ] {
        let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
        let needs = event(Code::new(kind), actor, Some(Target::Org(bob.org)), attrs);
        ledger(&w, bob.org, needs).await;
    }
    let told = async |who: &str| -> Vec<serde_json::Value> {
        let page = w.as_(who).org(bob.org).get("/v1/notifications").await;
        let page = page.expect(StatusCode::OK).body;
        let items = page["items"].as_array().unwrap().iter();
        items
            .filter(|i| i["kind"].as_str().unwrap().ends_with(".needs_attention"))
            .cloned()
            .collect()
    };
    for who in ["bob", "carol"] {
        let items = told(who).await;
        let line = |i: &serde_json::Value| {
            let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
            (
                text(&i["title"]),
                text(&i["payload"]["link"]),
                text(&i["level"]),
            )
        };
        let mut lines: Vec<_> = items.iter().map(line).collect();
        lines.sort();
        let expected = [
            (
                "SCIM provisioning needs attention",
                "/settings/scim",
                "action",
            ),
            (
                "The single sign-on certificate of login.acme.test expires in 29 days",
                "/settings/sso",
                "action",
            ),
            (
                "The single sign-on certificate of login.acme.test has expired",
                "/settings/sso",
                "urgent",
            ),
            (
                "Users are refused at single sign-on",
                "/settings/sso",
                "action",
            ),
        ]
        .map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned()));
        assert_eq!(lines, expected, "{who}");
        let said = |start: &str| {
            items
                .iter()
                .any(|i| i["body"].as_str().unwrap().starts_with(start))
        };
        assert!(
            said("3 issues have been open for over an hour"),
            "{items:?}"
        );
        assert!(said("An issue has been open for over an hour"), "{items:?}");
    }
    assert!(told("dave").await.is_empty());
}

#[tokio::test]
async fn owners_and_admins_hear_that_a_channel_gets_no_alerts() {
    let (w, bob) = bob().await;
    let (carol, dave) = (w.person("carol").await, w.person("dave").await);
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;
    for (app, reason) in [("teams", "removed"), ("slack", "refused")] {
        ledger(
            &w,
            bob.org,
            event(
                kind::NOTIFICATION_CHANNEL_FAILING,
                Actor::Service(ls_audit::service::NOTIFICATIONS),
                Some(Target::Org(bob.org)),
                Attrs::new()
                    .id(attr::CHANNEL_ID, Uuid::now_v7())
                    .code(attr::CHANNEL, Code::new(app))
                    .code(attr::REASON, Code::new(reason)),
            ),
        )
        .await;
    }
    let told = async |who: &str| -> Vec<(String, String, String)> {
        let page = w
            .as_(who)
            .org(bob.org)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body;
        let text = |v: &serde_json::Value| v.as_str().unwrap().to_owned();
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"] == "notification_channel.failing")
            .map(|i| {
                (
                    text(&i["title"]),
                    text(&i["body"]),
                    text(&i["payload"]["link"]),
                )
            })
            .collect()
    };
    for who in ["bob", "carol"] {
        let mut items = told(who).await;
        items.sort();
        assert_eq!(items.len(), 2, "{who}: {items:?}");
        assert_eq!(items[0].0, "Alerts no longer reach Microsoft Teams");
        assert!(items[0].1.contains("was removed"), "{items:?}");
        assert_eq!(items[1].0, "Alerts no longer reach Slack");
        assert!(items[1].1.contains("may be archived"), "{items:?}");
        assert_eq!(items[0].2, "/notifications/channels");
    }
    assert!(told("dave").await.is_empty());
}
