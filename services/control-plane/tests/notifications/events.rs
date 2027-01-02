//! What each event tells, and to whom.

use super::*;

/// Self-host trial 4: a first-use pin reaches the owners, naming the secret and the host; a blocked relay names the
/// secret and says why.
#[tokio::test]
async fn a_first_use_pin_and_a_blocked_relay_name_the_secret_the_host_and_the_reason() {
    let Setup { w, bob, .. } = setup().await;
    let (agent, project, env, secret) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    w.exec(
        "INSERT INTO agents (org_id, id, name) \
         VALUES ($1, $2, 'deploy-bot')",
        &[bob.org, agent],
    )
    .await;
    w.exec(
        "INSERT INTO projects (org_id, id, name) VALUES ($1, $2, 'payments')",
        &[bob.org, project],
    )
    .await;
    w.exec(
        "INSERT INTO environments (org_id, project_id, id, name) VALUES ($1, $2, $3, 'development')",
        &[bob.org, project, env],
    )
    .await;
    w.exec(
        "INSERT INTO secrets (org_id, project_id, environment_id, id, name) \
         VALUES ($1, $2, $3, $4, 'STRIPE_KEY')",
        &[bob.org, project, env, secret],
    )
    .await;
    let host = Text::parse("evil.example").unwrap();
    let kind_text = Text::parse("http").unwrap();
    ledger(
        &w,
        bob.org,
        audit::binding_pinned(agent, bob.org, Uuid::now_v7(), kind_text, secret, host),
    )
    .await;
    let denied = Event {
        kind: ls_audit::Code::new("relay.denied"),
        actor: Actor::Agent(agent),
        target: Some(ls_audit::Target::Secret(secret)),
        outcome: ls_audit::Code::new("denied_address"),
        attrs: Attrs::new()
            .id(attr::AGENT_ID, agent)
            .id(attr::SECRET_ID, secret),
    };
    ledger(&w, bob.org, denied).await;
    let page = inbox(&w, "bob").await;
    let pinned = items(&page)
        .iter()
        .find(|i| i["kind"] == "binding.pinned")
        .expect("the owner is told about the pin");
    assert_eq!(
        pinned["title"],
        "development / STRIPE_KEY was bound to evil.example on first use"
    );
    assert_eq!(pinned["payload"]["link"], "/access/bindings");
    let blocked = items(&page)
        .iter()
        .find(|i| i["kind"] == "relay.denied")
        .expect("the blocked call is there too");
    assert_eq!(
        blocked["title"],
        "deploy-bot was blocked from using development / STRIPE_KEY"
    );
    assert!(
        blocked["body"]
            .as_str()
            .unwrap()
            .contains("private or internal address"),
        "{}",
        blocked["body"]
    );
    assert_eq!(blocked["payload"]["reason"], "denied_address");

    // What refused the call, when the gateway says it, is told in place of the plain outcome.
    let limited = Event {
        kind: ls_audit::Code::new("relay.denied"),
        actor: Actor::Agent(agent),
        target: Some(ls_audit::Target::Secret(secret)),
        outcome: ls_audit::Code::new("denied"),
        attrs: Attrs::new().code(attr::REASON, ls_audit::Code::new("rate_limited")),
    };
    ledger(&w, bob.org, limited).await;
    let page = inbox(&w, "bob").await;
    assert!(
        items(&page)
            .iter()
            .any(|i| i["kind"] == "relay.denied" && i["payload"]["reason"] == "rate_limited"),
        "{page}"
    );
}

#[tokio::test]
async fn an_email_shows_the_time_in_the_owners_saved_zone() {
    let Setup { w, outbox, bob, .. } = setup().await;
    w.as_("bob")
        .patch(
            "/v1/me",
            serde_json::json!({ "time_zone": "Asia/Jerusalem" }),
        )
        .await
        .expect(StatusCode::OK);

    ledger(&w, bob.org, paused(&bob, bob.org)).await;
    assert!(has_kind(&inbox(&w, "bob").await, "agents.paused"));

    let mail = outbox.sent().pop().unwrap();
    // December in Israel is standard time.
    assert!(mail.text.contains(" IST\n"), "{}", mail.text);
    assert!(!mail.text.contains(" GMT\n"), "{}", mail.text);
}

/// Workspace holds: owners are told in their inbox when any hold stops the workspace and when it
/// lifts, named for the service that placed it; the owners' own agent pause keeps `agents.paused`
/// and is not told twice.
#[tokio::test]
async fn a_hold_and_its_release_reach_the_owners_inbox_once() {
    let Setup { w, bob, .. } = setup().await;
    let billing = Actor::Service(ls_audit::service::CONTROL_PLANE);
    let key = || Text::parse("billing.suspension").unwrap();
    ledger(
        &w,
        bob.org,
        audit::workspace_hold(
            billing,
            bob.org,
            key(),
            Some(Text::parse("agents,changes").unwrap()),
        ),
    )
    .await;
    // The owners' own pause: its hold is recorded too, and only `agents.paused` speaks for it.
    ledger(
        &w,
        bob.org,
        audit::workspace_hold(
            Actor::User(bob.id),
            bob.org,
            Text::parse("admin.agents").unwrap(),
            Some(Text::parse("agents").unwrap()),
        ),
    )
    .await;
    ledger(
        &w,
        bob.org,
        audit::workspace_hold(billing, bob.org, key(), None),
    )
    .await;

    let page = inbox(&w, "bob").await;
    let held: Vec<&Value> = items(&page)
        .iter()
        .filter(|i| i["kind"] == "workspace.held")
        .collect();
    assert_eq!(held.len(), 1, "{page}");
    assert_eq!(held[0]["title"], "Activity is paused in this workspace");
    let body = held[0]["body"].as_str().unwrap();
    assert!(
        body.starts_with(
            "Billing paused activity in this workspace: its agents are stopped and nothing in it can be changed."
        ),
        "{body}"
    );
    assert_eq!(held[0]["level"], "urgent");
    assert_eq!(held[0]["payload"]["hold"], "billing.suspension");
    let released = items(&page)
        .iter()
        .find(|i| i["kind"] == "workspace.released")
        .expect("the owner is told the hold lifted");
    assert_eq!(
        released["body"],
        "Billing ended the pause, so what it stopped works again."
    );
}

#[tokio::test]
async fn a_project_restore_tells_the_owners_with_the_project_and_the_changes() {
    let Setup { w, outbox, bob, .. } = setup().await;
    let project = Uuid::now_v7();
    w.exec(
        "INSERT INTO projects (org_id, id, name) VALUES ($1, $2, 'shop')",
        &[bob.org, project],
    )
    .await;
    let restore = Uuid::now_v7();
    ledger(
        &w,
        bob.org,
        audit::project_restored(
            Actor::User(bob.id),
            bob.org,
            project,
            restore,
            1_700_000_000,
            14,
        ),
    )
    .await;
    let page = inbox(&w, "bob").await;
    let item = items(&page)
        .iter()
        .find(|i| i["kind"] == "project.restored")
        .expect("the owner is told");
    assert_eq!(item["title"], "shop was restored to an earlier moment");
    assert!(
        item["body"]
            .as_str()
            .unwrap()
            .contains("restored 14 changes in shop")
    );
    assert_eq!(item["payload"]["count"], 14);
    assert!(
        item["payload"]["link"]
            .as_str()
            .unwrap()
            .ends_with("/history"),
        "{item}"
    );
    // And by email, on the plan's default rules.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !outbox.sent().iter().any(|m| m.subject.contains("shop")) {
        assert!(std::time::Instant::now() < deadline, "no email");
        w.as_("bob").get("/v1/notifications").await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_login_that_cannot_be_removed_tells_the_owners_and_admins_which_secret_and_why() {
    let Setup { w, bob, .. } = setup().await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;
    let (project, environment, secret) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    w.exec(
        "INSERT INTO projects (org_id, id, name) VALUES ($1, $2, 'shop')",
        &[bob.org, project],
    )
    .await;
    w.exec(
        "INSERT INTO environments (org_id, id, project_id, name) VALUES ($1, $2, $3, 'live')",
        &[bob.org, environment, project],
    )
    .await;
    w.exec(
        "INSERT INTO secrets (org_id, id, project_id, environment_id, name, kind) \
         VALUES ($1, $2, $3, $4, 'ORDERS_DB', 'dynamic')",
        &[bob.org, secret, project, environment],
    )
    .await;
    let event = Event {
        kind: ls_audit::kind::LEASE_CLEANUP_FAILED,
        actor: Actor::Service(ls_audit::service::GATEWAY),
        target: Some(ls_audit::Target::Secret(secret)),
        outcome: ls_audit::outcome::ERROR,
        attrs: ls_audit::Attrs::new()
            .id(ls_audit::attr::LEASE_ID, Uuid::now_v7())
            .code(ls_audit::attr::REASON, ls_audit::Code::new("sign_in")),
    };
    ledger(&w, bob.org, event).await;
    let inbox_in = async |who: &str| {
        w.as_(who)
            .org(bob.org)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body
    };
    for who in ["bob", "carol"] {
        let page = inbox_in(who).await;
        let item = items(&page)
            .iter()
            .find(|i| i["kind"] == "lease.cleanup_failed")
            .unwrap_or_else(|| panic!("{who} is told"));
        assert_eq!(
            item["title"],
            "A login of live / ORDERS_DB could not be removed"
        );
        assert!(
            item["body"]
                .as_str()
                .unwrap()
                .contains("refused the admin login"),
            "{item}"
        );
        assert_eq!(
            item["payload"]["link"],
            format!("/secrets/{project}/dynamic")
        );
    }
    assert!(!has_kind(&inbox_in("dave").await, "lease.cleanup_failed"));
}

#[tokio::test]
async fn a_failing_sync_tells_the_owners_and_admins_with_the_connection_and_the_fix() {
    let Setup { w, bob, .. } = setup().await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;
    let project = Uuid::now_v7();
    let connection = Uuid::now_v7();
    w.exec(
        "INSERT INTO projects (org_id, id, name) VALUES ($1, $2, 'shop')",
        &[bob.org, project],
    )
    .await;
    w.exec(
        "INSERT INTO integration_connections (org_id, id, project_id, name, provider, auth_method) \
         VALUES ($1, $2, $3, 'Render production', 'render', 'api-key')",
        &[bob.org, connection, project],
    )
    .await;
    let facts = audit::IntegrationFacts {
        org_id: bob.org,
        project_id: Some(project),
        connection_id: connection,
        provider: "render".into(),
        sync: Some((Uuid::now_v7(), Uuid::now_v7())),
    };
    ledger(
        &w,
        bob.org,
        audit::integration_sync_failing(
            Actor::Service(ls_audit::service::CONTROL_PLANE),
            &facts,
            ls_audit::Code::new("auth"),
        ),
    )
    .await;
    let inbox_in = async |who: &str| {
        w.as_(who)
            .org(bob.org)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body
    };
    for who in ["bob", "carol"] {
        let page = inbox_in(who).await;
        let item = items(&page)
            .iter()
            .find(|i| i["kind"] == "integration.sync_failing")
            .unwrap_or_else(|| panic!("{who} is told"));
        assert_eq!(item["title"], "A sync to Render production is failing");
        assert!(
            item["body"].as_str().unwrap().contains("Sign in again"),
            "{item}"
        );
        assert_eq!(item["payload"]["link"], format!("/secrets/{project}/syncs"));
    }
    // A member is not: only owners and admins can fix a connection.
    assert!(!has_kind(
        &inbox_in("dave").await,
        "integration.sync_failing"
    ));
}

#[tokio::test]
async fn every_owner_hears_of_a_custom_role_change_and_no_rule_turns_it_off() {
    let Setup { w, outbox, bob, .. } = setup().await;
    let erin = w.person("erin").await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    w.plant(bob.org, erin.id, "owner").await;
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;

    // A rule cannot name it, and every rule and email alert the workspace has may be off.
    let refused = w
        .as_("bob")
        .put(
            "/v1/notification-rules",
            json!({ "rules": [{ "kind": "role.changed", "channel": "email", "enabled": false }] }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    w.exec(
        "INSERT INTO notification_rules (org_id, kind, channel, audience, enabled) \
         VALUES ($1, 'role.changed', 'inbox', 'owner', false), ($1, 'role.changed', 'email', 'owner', false)",
        &[bob.org],
    )
    .await;
    w.exec(
        "UPDATE notification_rules SET enabled = false WHERE org_id = $1",
        &[bob.org],
    )
    .await;
    let rules = w
        .as_("bob")
        .get("/v1/notification-rules")
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(!rules.to_string().contains("role.changed"), "{rules}");

    let role = Uuid::now_v7();
    let event = |kind, attrs| Event {
        kind,
        actor: Actor::User(carol.id),
        target: Some(ls_audit::Target::Org(bob.org)),
        outcome: ls_audit::outcome::OK,
        attrs,
    };
    let attrs = || ls_audit::Attrs::new().id(ls_audit::attr::ROLE_ID, role);
    ledger(&w, bob.org, event(ls_audit::kind::ROLE_CHANGED, attrs())).await;
    for change in ["given", "somehow"] {
        ledger(
            &w,
            bob.org,
            event(
                ls_audit::kind::MEMBER_CUSTOM_ROLE_CHANGED,
                attrs()
                    .id(ls_audit::attr::MEMBER_ID, dave.id)
                    .code(ls_audit::attr::CHANGE, ls_audit::Code::new(change)),
            ),
        )
        .await;
    }

    let titles = async |who: &str| -> Vec<String> {
        let page = w
            .as_(who)
            .org(bob.org)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body;
        items(&page)
            .iter()
            .map(|i| i["title"].as_str().unwrap().to_owned())
            .collect()
    };
    for owner in ["bob", "erin"] {
        let got = titles(owner).await;
        assert_eq!(got.len(), 3, "{owner}: {got:?}");
        assert!(
            got.contains(&"A custom role was changed".to_owned()),
            "{got:?}"
        );
        assert!(
            got.iter().any(|t| t.ends_with(" got a custom role")),
            "{got:?}"
        );
        // A change the words do not know is still told, without repeating it.
        assert!(
            got.iter().any(|t| t.starts_with("The custom role of ")),
            "{got:?}"
        );
    }
    for other in ["carol", "dave"] {
        assert!(titles(other).await.is_empty(), "{other}");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while outbox
        .sent()
        .iter()
        .filter(|m| m.subject.contains("custom role"))
        .count()
        < 6
    {
        assert!(std::time::Instant::now() < deadline, "no email");
        w.as_("bob").get("/v1/notifications").await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Who runs the workspace and who reaches production: as a custom role, every owner hears of it.
#[tokio::test]
async fn every_owner_hears_of_a_new_admin_and_of_production_access() {
    let Setup { w, bob, .. } = setup().await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "member").await;
    let project = w.pg.make(bob.org).await.project("shop").await;
    w.exec(
        "INSERT INTO groups (org_id, id, name) VALUES ($1, $2, 'Platform')",
        &[bob.org, project],
    )
    .await;

    for role in ["admin", "owner", "member", "emperor"] {
        let role = Text::parse(role).unwrap();
        ledger(
            &w,
            bob.org,
            audit::member_role_changed(carol.id, bob.org, dave.id, role),
        )
        .await;
    }
    for (user, group) in [(Some(dave.id), None), (None, Some(project)), (None, None)] {
        let actor = Actor::User(carol.id);
        ledger(
            &w,
            bob.org,
            audit::production_access_given(actor, bob.org, project, user, group, None),
        )
        .await;
    }

    let page = w.as_("bob").get("/v1/notifications").await;
    let page = page.expect(StatusCode::OK).body;
    let titles: Vec<&str> = items(&page)
        .iter()
        .map(|i| i["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles.len(), 7, "{titles:?}");
    for end in [
        " is now an admin",
        " is now an owner",
        " is now a member",
        " has another role",
    ] {
        assert!(titles.iter().any(|t| t.ends_with(end)), "{end}: {titles:?}");
    }
    assert!(
        titles.contains(&"Platform got production access"),
        "{titles:?}"
    );
    assert!(
        titles.contains(&"Someone got production access"),
        "{titles:?}"
    );
    assert!(!page.to_string().contains("emperor"));
    for other in ["carol", "dave"] {
        let page = w.as_(other).org(bob.org).get("/v1/notifications").await;
        assert!(
            items(&page.expect(StatusCode::OK).body).is_empty(),
            "{other}"
        );
    }
}

/// An owner someone appointed from outside the workspace: its admins hear of it too, for it may have had no owner.
#[tokio::test]
async fn owners_and_admins_hear_of_an_owner_appointed_from_outside() {
    let Setup { w, bob, .. } = setup().await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    let erin = w.person("erin").await;
    // No user of this workspace.
    let frank = w.person("frank").await;
    w.plant(bob.org, carol.id, "admin").await;
    w.plant(bob.org, dave.id, "owner").await;
    w.plant(bob.org, erin.id, "member").await;
    let text = |s: &str| Text::parse(s).unwrap();
    let event = audit::owner_appointed(
        frank.id,
        bob.org,
        dave.id,
        text("owner"),
        text("The last owner left"),
    );
    ledger(&w, bob.org, event).await;

    for told in ["bob", "carol", "dave"] {
        let page = w.as_(told).org(bob.org).get("/v1/notifications").await;
        let page = page.expect(StatusCode::OK).body;
        let one = &items(&page)[0];
        let title = one["title"].as_str().unwrap();
        assert!(title.ends_with(" is now an owner"), "{told}: {title}");
        let body = one["body"].as_str().unwrap();
        assert!(
            body.starts_with("An owner of the main workspace made dave@"),
            "{told}: {body}"
        );
        assert!(!page.to_string().contains("A member"), "{told}: {page}");
        // What someone wrote is in the log, not in a notice.
        assert!(!page.to_string().contains("last owner left"), "{told}");
    }
    let page = w.as_("erin").org(bob.org).get("/v1/notifications").await;
    assert!(items(&page.expect(StatusCode::OK).body).is_empty());
}

/// A build whose process sleeps between requests has a queue call this for the workspace that changed.
#[tokio::test]
async fn a_queued_job_notifies_one_org_and_says_when_a_failed_email_is_due_again() {
    use ls_control_plane::work::{Job, run};
    let outbox = Arc::new(Outbox::default());
    let mailer = outbox.clone();
    let mut kept = None;
    let w = World::start_with(|s| {
        let s = s.with_mailer(mailer);
        kept = Some(s.clone());
        s
    })
    .await;
    let state = kept.unwrap();
    let (bob, alice) = (w.person("bob").await, w.person("alice").await);
    ledger(&w, bob.org, paused(&bob, bob.org)).await;
    ledger(&w, alice.org, paused(&alice, alice.org)).await;

    assert_eq!(run(&state, bob.org, Job::Notify).await, Ok(None));
    let to: Vec<String> = outbox.sent().into_iter().map(|m| m.to).collect();
    assert_eq!(to, ["bob@acme.test"], "the other workspace has its own job");

    *outbox.fail.lock().unwrap() = Some(MailError {
        code: MailErrorCode::Unreachable,
        permanent: false,
    });
    let wait = run(&state, alice.org, Job::Notify).await.unwrap().unwrap();
    assert!(
        (25..=30).contains(&wait.as_secs()),
        "about 30 s, not {wait:?}"
    );

    w.exec(
        "UPDATE orgs SET deleted_at = now() WHERE id = $1",
        &[alice.org],
    )
    .await;
    assert_eq!(run(&state, alice.org, Job::Notify).await, Ok(None));
}

/// A pass reads a limited number of ledger rows, and most of them tell nobody anything.
#[tokio::test]
async fn a_queued_job_comes_back_until_the_whole_ledger_is_read() {
    use ls_control_plane::work::{Job, run};
    let mut kept = None;
    let w = World::start_with(|s| {
        kept = Some(s.clone());
        s
    })
    .await;
    let state = kept.unwrap();
    let bob = w.person("bob").await;
    let org = bob.org;
    w.pg.app_db(Default::default())
        .with_org(org, move |c| {
            Box::pin(async move {
                for _ in 0..500 {
                    let quiet = audit::project_created(Actor::User(bob.id), org, Uuid::now_v7());
                    audit::append(c, org, &quiet).await?;
                }
                audit::append(
                    c,
                    org,
                    &audit::agents_paused(Actor::User(bob.id), org, true),
                )
                .await
            })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
    let mut passes = 1;
    while run(&state, org, Job::Notify).await.unwrap().is_some() {
        passes += 1;
    }
    assert_eq!(passes, 2);
    assert!(has_kind(&inbox(&w, "bob").await, "agents.paused"));
}

#[tokio::test]
async fn a_rotation_tells_the_owners_the_admins_and_the_projects_admins() {
    let Setup { w, bob, .. } = setup().await;
    let (carol, dave, erin, frank) = (
        w.person("carol").await,
        w.person("dave").await,
        w.person("erin").await,
        w.person("frank").await,
    );
    w.plant(bob.org, carol.id, "admin").await;
    for member in [&dave, &erin, &frank] {
        w.plant(bob.org, member.id, "member").await;
    }
    let mut m = w.pg.make(bob.org).await;
    let place = m.place("shop", "live").await;
    let secret = m.secret(place.env, "AWS_KEY").await;
    // Frank has the role through a group.
    let group = Uuid::now_v7();
    w.exec(
        "INSERT INTO groups (org_id, id, name) VALUES ($1, $2, 'Platform')",
        &[bob.org, group],
    )
    .await;
    w.exec(
        "INSERT INTO group_members (org_id, group_id, user_id) VALUES ($1, $2, $3)",
        &[bob.org, group, frank.id],
    )
    .await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, group_id, role) VALUES ($1, $2, $3, 'admin')",
        &[bob.org, place.project, group],
    )
    .await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'admin')",
        &[bob.org, place.project, erin.id],
    )
    .await;
    for (kind, reason) in [
        (ls_audit::kind::ROTATION_FAILED, Some("limit")),
        (ls_audit::kind::ROTATION_OLD_VALUE_KEPT, Some("in_use")),
        (ls_audit::kind::ROTATION_DUE, None),
    ] {
        let mut attrs = ls_audit::Attrs::new()
            .id(ls_audit::attr::ROTATION_ID, Uuid::now_v7())
            .id(ls_audit::attr::ENVIRONMENT_ID, place.env);
        // An event that leaves the project out is about its secret's.
        if kind != ls_audit::kind::ROTATION_DUE {
            attrs = attrs.id(ls_audit::attr::PROJECT_ID, place.project);
        }
        if let Some(reason) = reason {
            attrs = attrs.code(ls_audit::attr::REASON, ls_audit::Code::new(reason));
        }
        let event = Event {
            kind,
            actor: Actor::Service(ls_audit::service::GATEWAY),
            target: Some(ls_audit::Target::Secret(secret)),
            outcome: ls_audit::outcome::OK,
            attrs,
        };
        ledger(&w, bob.org, event).await;
    }
    let inbox_in = async |who: &str| {
        w.as_(who)
            .org(bob.org)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body
    };
    for who in ["bob", "carol", "erin", "frank"] {
        let page = inbox_in(who).await;
        for (kind, title, says) in [
            (
                "rotation.failed",
                "live / AWS_KEY was not rotated",
                "Remove the one nobody uses",
            ),
            (
                "rotation.old_value_kept",
                "The old value of live / AWS_KEY still works",
                "Something still uses it",
            ),
            (
                "rotation.due",
                "live / AWS_KEY is due to be replaced",
                "save it in Locksmith",
            ),
        ] {
            let item = items(&page)
                .iter()
                .find(|i| i["kind"] == kind)
                .unwrap_or_else(|| panic!("{who} is told of {kind}"));
            assert_eq!(item["title"], title);
            assert!(item["body"].as_str().unwrap().contains(says), "{item}");
            assert_eq!(
                item["payload"]["link"],
                format!("/secrets/{}/rotation", place.project)
            );
        }
    }
    assert!(!has_kind(&inbox_in("dave").await, "rotation.failed"));
}

/// The catalog the owner reviews (`src/notify/catalog.rs`) says which emails a new workspace gets.
#[tokio::test]
async fn a_new_workspace_gets_the_emails_the_catalog_says() {
    let Setup { w, .. } = setup().await;
    let rules = w
        .as_("bob")
        .get("/v1/notification-rules")
        .await
        .expect(StatusCode::OK)
        .body;
    let catalog: Value =
        serde_json::from_str(include_str!("../../src/notify/email_catalog.json")).unwrap();
    for email in catalog.as_array().unwrap() {
        let (id, sent) = (
            email["id"].as_str().unwrap(),
            email["sent"].as_str().unwrap(),
        );
        // No rule governs an email about the user's own account, one every owner gets, or the test.
        if sent == "always" || id == "notification.test" {
            continue;
        }
        let rule = rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == id && r["channel"] == "email");
        assert_eq!(
            rule.map(|r| r["enabled"].clone()),
            Some(json!(sent == "on")),
            "{id}"
        );
    }
}

#[tokio::test]
async fn every_owner_hears_that_the_sign_in_rules_changed_and_what_that_means() {
    let Setup {
        w,
        outbox,
        bob,
        alice,
    } = setup().await;
    w.plant(bob.org, alice.id, "owner").await;
    let before = ls_control_plane::users::SignInRules {
        allow_password: true,
        allow_google: true,
        allow_github: false,
        require_email_code: true,
    };
    let rules = |code: bool, github: bool| ls_control_plane::users::SignInRules {
        allow_password: true,
        allow_google: true,
        allow_github: github,
        require_email_code: code,
    };
    let mailer: Arc<dyn Mailer> = outbox.clone();
    for (after, title) in [
        (
            // The looser half of a change is what the owners are told.
            rules(false, true),
            "Two-factor authentication is no longer required",
        ),
        (rules(true, true), "Users can sign in another way"),
    ] {
        let event = audit::org_sign_in_rules_changed(bob.id, bob.org, &before, &after);
        ledger(&w, bob.org, event).await;
        ls_control_plane::notify::catch_up(
            &w.pg.app_db(Default::default()),
            bob.org,
            Some(&mailer),
            Some("https://console.example.test"),
        )
        .await;
        let sent = std::mem::take(&mut *outbox.sent.lock().unwrap());
        let told: Vec<_> = sent.iter().filter(|m| m.subject.contains(title)).collect();
        assert_eq!(told.len(), 2, "{title}: {}", sent.len());
        assert!(
            told[0]
                .text
                .contains("https://console.example.test/#/settings/sign-in"),
            "{}",
            told[0].text
        );
    }
}
