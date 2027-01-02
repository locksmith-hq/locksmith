//! Users' own accounts at a server.

use super::*;

#[tokio::test]
async fn each_user_sees_and_changes_only_their_own_accounts() {
    let s = setup("oauth-accounts").await;
    let server = s.server().await;
    s.open_to_everyone(server).await;
    member(&s.w, s.org.id, "mia", "member").await;
    let base = format!("{SERVERS}/{server}/accounts");
    let as_ = |who: &'static str| as_in(&s.w, who, s.org.id);

    let olga = s.accounts("olga", server).await;
    assert_eq!(names(&olga), [("Account", true)]);
    let olgas = olga["items"][0]["id"].as_str().unwrap().to_owned();
    // By its public id too, as the console names it.
    let public =
        s.w.public_id("mcp_server_accounts", olgas.parse().unwrap())
            .await;
    assert!(public.starts_with("mca_"), "{public}");
    as_("olga")
        .patch(&format!("{base}/{public}"), json!({ "name": "Account" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(names(&s.accounts("mia", server).await), []);
    let of_mia = as_("mia").get(SERVERS).await.expect(StatusCode::OK).body;
    assert_eq!(
        of_mia["items"][0]["my_sign_in"], "not_connected",
        "{of_mia}"
    );

    // Several accounts, the first one the default.
    s.add_account("mia", server, json!({ "name": "Work" }))
        .await;
    s.add_account("mia", server, json!({ "name": "Home" }))
        .await;
    s.add_account("mia", server, json!({})).await;
    let mia = s.accounts("mia", server).await;
    assert_eq!(
        names(&mia),
        [("Work", true), ("Account", false), ("Home", false)]
    );
    let id = |list: &Value, name: &str| {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (work, home) = (id(&mia, "Work"), id(&mia, "Home"));

    let flows = format!("{base}/oauth-flows");
    let start = |body: Value| as_("mia").post(&flows, body);
    start(json!({ "name": "Work" }))
        .await
        .expect(StatusCode::CONFLICT);
    start(json!({ "name": "x", "account_id": work }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    start(json!({ "account_id": olgas }))
        .await
        .expect(StatusCode::NOT_FOUND);

    // Another user's account does not exist, for an owner too.
    for (who, account) in [("mia", &olgas), ("olga", &work)] {
        let uri = format!("{base}/{account}");
        as_(who)
            .patch(&uri, json!({ "name": "Mine" }))
            .await
            .expect(StatusCode::NOT_FOUND);
        as_(who).delete(&uri).await.expect(StatusCode::NOT_FOUND);
    }

    let homes = format!("{base}/{home}");
    let change = |body: Value| as_("mia").patch(&homes, body);
    change(json!({ "name": "Work" }))
        .await
        .expect(StatusCode::CONFLICT);
    change(json!({ "name": "" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    change(json!({ "is_default": false }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let changed = change(json!({ "name": "Private", "is_default": true }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        (changed["name"].as_str(), changed["is_default"].as_bool()),
        (Some("Private"), Some(true))
    );

    // The default one goes: the oldest left takes its place.
    as_("mia")
        .delete(&format!("{base}/{home}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        names(&s.accounts("mia", server).await),
        [("Work", true), ("Account", false)]
    );
    assert_eq!(
        names(&s.accounts("olga", server).await),
        [("Account", true)]
    );
    let events = kinds(&s.w, s.org.id).await;
    let count = |k: &str| events.iter().filter(|e| *e == k).count();
    assert_eq!(count("mcp.account_connected"), 4, "{events:?}");
    assert_eq!(count("mcp.account_removed"), 1, "{events:?}");
}

#[tokio::test]
async fn an_agent_uses_its_own_users_account_and_the_one_picked_for_it() {
    let s = setup("oauth-agents").await;
    let server = s.server().await;
    s.open_to_everyone(server).await;
    let mia = member(&s.w, s.org.id, "mia", "member").await;
    let bot = agent(&s.w, s.org.id, "mia-bot", Some(mia)).await;
    let service = agent(&s.w, s.org.id, "service", None).await;

    // Olga's account is hers: neither a member's agent nor one with no user gets it.
    let none = |status: &str| json!({ "status": status, "account": null });
    assert_eq!(s.agent_account(server, bot).await, none("not_connected"));
    assert_eq!(s.agent_account(server, service).await, none("no_user"));

    let work = s
        .add_account("mia", server, json!({ "name": "Work" }))
        .await;
    let home = s
        .add_account("mia", server, json!({ "name": "Home" }))
        .await;
    let got = s.agent_account(server, bot).await;
    assert_eq!(got["status"], "connected");
    assert_eq!(got["account"]["credential_id"], work.to_string());
    assert_eq!(
        got["account"]["client"]["token_endpoint"],
        "https://auth.example.com/token"
    );

    let list = s.accounts("mia", server).await;
    assert_eq!(list["agents"].as_array().unwrap().len(), 1, "{list}");
    let home_id = list["items"][1]["id"].clone();
    let uri = format!("{SERVERS}/{server}/agents/{bot}/account");
    let pick = |who: &'static str, account: Value| {
        as_in(&s.w, who, s.org.id).put(&uri, json!({ "account_id": account }))
    };
    pick("olga", home_id.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    let olgas = s.accounts("olga", server).await["items"][0]["id"].clone();
    pick("mia", olgas).await.expect(StatusCode::NOT_FOUND);
    pick("mia", home_id.clone())
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.agent_account(server, bot).await["account"]["credential_id"],
        home.to_string()
    );
    assert_eq!(
        s.accounts("mia", server).await["agents"][0]["account_id"],
        home_id
    );
    pick("mia", Value::Null)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.agent_account(server, bot).await["account"]["credential_id"],
        work.to_string()
    );

    // A picked account that is disconnected leaves the agent with the default.
    pick("mia", home_id.clone())
        .await
        .expect(StatusCode::NO_CONTENT);
    as_in(&s.w, "mia", s.org.id)
        .delete(&format!(
            "{SERVERS}/{server}/accounts/{}",
            home_id.as_str().unwrap()
        ))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!s.kept(home).await);
    assert_eq!(s.material(home).await, StatusCode::NOT_FOUND);
    assert_eq!(
        s.agent_account(server, bot).await["account"]["credential_id"],
        work.to_string()
    );

    // Leaving the workspace takes the accounts and their token sets along.
    let mia = s.w.user_public(mia).await;
    as_in(&s.w, "olga", s.org.id)
        .delete(&format!("/v1/orgs/current/members/{mia}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(!s.kept(work).await);
}

#[tokio::test]
async fn one_gateway_refreshes_an_account_at_a_time_and_an_ended_sign_in_asks_for_another() {
    let s = setup("oauth-refresh").await;
    let server = s.server().await;
    let olga = s.w.person("olga").await.id;
    let bot = agent(&s.w, s.org.id, "olga-bot", Some(olga)).await;
    let got = s.agent_account(server, bot).await;
    let account = got["account"]["account_id"].as_str().unwrap().to_owned();
    let first: Uuid = got["account"]["credential_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let to_ref = ls_control_plane::public_id::to_ref;
    let base = format!("/internal/v1/mcp-accounts/{account}");
    let (refresh_uri, store_uri, ended_uri) = (
        format!("{base}/oauth-refresh"),
        format!("{base}/oauth-credential"),
        format!("{base}/sign-in-ended"),
    );
    let lease = |body: Value| gateway(&s.w, s.org.id).post(&refresh_uri, body);
    let ask = json!({ "credential_ref": to_ref(first) });
    let granted = lease(ask.clone()).await.expect(StatusCode::OK).body;
    assert_eq!(granted["status"], "granted");
    assert_eq!(
        lease(ask.clone()).await.expect(StatusCode::OK).body["status"],
        "busy"
    );
    lease(json!({ "credential_ref": to_ref(first), "release": true }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        lease(ask.clone()).await.expect(StatusCode::OK).body["status"],
        "granted"
    );

    let next = Uuid::now_v7();
    let store = || {
        gateway(&s.w, s.org.id).put(
            &store_uri,
            json!({ "replaces": to_ref(first), "token_set": s.sealed(next) }),
        )
    };
    store().await.expect(StatusCode::NO_CONTENT);
    store().await.expect(StatusCode::CONFLICT);
    assert!(!s.kept(first).await, "the replaced token set is gone");
    assert_eq!(s.material(next).await, StatusCode::OK);
    assert_eq!(
        lease(ask).await.expect(StatusCode::OK).body,
        json!({ "status": "replaced", "credential_ref": to_ref(next) })
    );

    // A late word about the token set before changes nothing; one about this one asks for a new sign-in.
    // The gateway says here that the authorization server refused the client too.
    let ended = |c: Uuid| {
        let body = json!({ "credential_ref": to_ref(c), "client_refused": c == next });
        gateway(&s.w, s.org.id).post(&ended_uri, body)
    };
    ended(first).await.expect(StatusCode::NO_CONTENT);
    assert_eq!(s.agent_account(server, bot).await["status"], "connected");
    ended(next).await.expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.agent_account(server, bot).await,
        json!({ "status": "needs_sign_in", "account": null })
    );
    let list = s.accounts("olga", server).await;
    assert_eq!(list["items"][0]["status"], "needs_sign_in");
    let seen = as_in(&s.w, "olga", s.org.id)
        .get(&format!("{SERVERS}/{server}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(seen["my_sign_in"], "needs_sign_in");

    let started = s
        .start_account(
            "olga",
            server,
            json!({ "account_id": list["items"][0]["id"] }),
        )
        .await;
    let (flow, told) = s.open(&started).await;
    assert_eq!(told["mcp"]["client"], Value::Null, "registers another");
    s.register(flow, registered(None)).await;
    let again = s.come_back(&started, flow).await;
    let now = s.agent_account(server, bot).await;
    assert_eq!(now["account"]["credential_id"], again.to_string());
    assert_eq!(now["account"]["account_id"], account, "the same account");
    assert!(!s.kept(next).await);

    // Another workspace's gateway call finds no account.
    let other = workspace(&s.w, "oauth-refresh-other").await;
    gateway(&s.w, other.id)
        .post(
            &format!("{base}/oauth-refresh"),
            json!({ "credential_ref": to_ref(again) }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
}
