//! Members and invites (T6): role changes, removal, leaving, and invites that are created,
//! listed, revoked and accepted, against a real Postgres as the app role. Ported from the NestJS
//! API's `members.test.ts` and `member-actions.test.ts` when the routes moved to Rust (AR-7).

mod common;

use axum::http::StatusCode;
use common::people::{Person, Reply, World};
use ls_control_plane::db::sql::{self, Row as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const MEMBERS: &str = "/v1/orgs/current/members";
const INVITES: &str = "/v1/orgs/current/invites";
const ACCEPT: &str = "/v1/invites/accept";

struct Cast {
    w: World,
    alice: Person,
    bob: Person,
    carol: Person,
    dave: Person,
    /// Each person's user public id, by uuid.
    public: std::collections::HashMap<Uuid, String>,
}

async fn cast() -> Cast {
    let w = World::start().await;
    let (alice, bob, carol, dave) = (
        w.person("alice").await,
        w.person("bob").await,
        w.person("carol").await,
        w.person("dave").await,
    );
    let mut public = std::collections::HashMap::new();
    for p in [alice, bob, carol, dave] {
        public.insert(p.id, w.user_public(p.id).await);
    }
    Cast {
        w,
        alice,
        bob,
        carol,
        dave,
        public,
    }
}

/// Bob's first workspace is the org under test: he is the caller, in whatever role the superuser
/// gives him; alice is a second owner and carol a member. Dave belongs to his own org only.
async fn bobs_org() -> Cast {
    let c = cast().await;
    c.w.plant(c.bob.org, c.alice.id, "owner").await;
    c.w.plant(c.bob.org, c.carol.id, "member").await;
    c
}

fn member_path(id: impl std::fmt::Display) -> String {
    format!("{MEMBERS}/{id}")
}

fn role(r: &str) -> Value {
    json!({ "role": r })
}

type Entry = (String, String, Option<String>, String);

/// A ledger entry of `org` by `actor`, with `attrs` as the JSON the ledger stores.
fn entry(
    kind: &str,
    actor: Uuid,
    org: Uuid,
    attrs: &Value,
) -> (String, String, Option<String>, Value) {
    (
        kind.to_owned(),
        format!("user:{actor}"),
        Some(format!("org:{org}")),
        attrs.clone(),
    )
}

/// The ledger stores each attribute under its type tag (`{"id": ..}`, `{"text": ..}`); the tests
/// compare the values.
fn untagged(attrs: &str) -> Value {
    let stored: serde_json::Map<String, Value> = serde_json::from_str(attrs).unwrap();
    let plain = stored.into_iter().map(|(name, tagged)| {
        let value = tagged.as_object().and_then(|o| o.values().next().cloned());
        (name, value.expect("a tagged attribute"))
    });
    Value::Object(plain.collect())
}

fn parsed(ledger: Vec<Entry>) -> Vec<(String, String, Option<String>, Value)> {
    ledger
        .into_iter()
        .map(|(k, a, t, attrs)| (k, a, t, untagged(&attrs)))
        .collect()
}

impl Cast {
    /// `/v1/orgs/current/members/<user public id>`.
    async fn member(&self, user: Uuid) -> String {
        member_path(self.w.user_public(user).await)
    }

    /// A person's user public id.
    fn u(&self, user: Uuid) -> String {
        self.public[&user].clone()
    }

    /// The ledger of `org` without the sign-in events of its people.
    async fn events(&self, org: Uuid) -> Vec<(String, String, Option<String>, Value)> {
        parsed(self.w.ledger(org).await)
            .into_iter()
            .filter(|e| !e.0.starts_with("auth.") && e.0 != "org.created")
            .collect()
    }

    async fn invite(&self, who: &str, email: &str, role: &str) -> (Uuid, String) {
        let r = self
            .w
            .as_(who)
            .post(INVITES, json!({ "email": email, "role": role }))
            .await
            .expect(StatusCode::CREATED);
        (
            self.w
                .internal_id(r.body["invite"]["id"].as_str().unwrap())
                .await,
            r.body["token"].as_str().unwrap().to_owned(),
        )
    }

    async fn accept(&self, who: &str, token: &str) -> Reply {
        self.w
            .as_(who)
            .post(ACCEPT, json!({ "token": token }))
            .await
    }

    async fn invite_row(&self, id: Uuid) -> sql::PgRow {
        self.w
            .row(
                "SELECT org_id, encode(token_hash, 'hex') AS hash, accepted_at IS NOT NULL AS accepted, \
                        revoked_at IS NOT NULL AS revoked FROM invites WHERE id = $1::uuid",
                &id.to_string(),
            )
            .await
    }
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// A well-formed token nobody was given.
fn unknown_token() -> String {
    "Z".repeat(43)
}

#[tokio::test]
async fn members_are_listed_with_email_and_role_in_pages_and_only_for_the_bound_org() {
    let c = bobs_org().await;
    let list = c.w.as_("bob").get(MEMBERS).await.expect(StatusCode::OK);
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let carol = items
        .iter()
        .find(|m| m["user_id"] == json!(c.u(c.carol.id)))
        .unwrap();
    assert_eq!(carol["email"], "carol@acme.test");
    assert_eq!(carol["role"], "member");
    let mut keys: Vec<_> = carol.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "agents_blocked",
            "agents_blocked_until",
            "avatar",
            "created_at",
            "display_name",
            "email",
            "groups",
            "role",
            "user_id"
        ]
    );
    assert_eq!(carol["agents_blocked"], false);
    assert_eq!(carol["groups"], json!([]));

    let first = c.w.as_("bob").get(&format!("{MEMBERS}?limit=2")).await;
    let first = first.expect(StatusCode::OK).body;
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    let next = first["next"].as_str().unwrap();
    let rest =
        c.w.as_("bob")
            .get(&format!("{MEMBERS}?limit=2&cursor={next}"))
            .await;
    let rest = rest.expect(StatusCode::OK).body;
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert!(rest.get("next").is_none());
    let bad = c.w.as_("bob").get(&format!("{MEMBERS}?limit=101")).await;
    bad.expect(StatusCode::BAD_REQUEST);

    // Dave's own org holds dave alone; the dev header reads a list too.
    let own = c.w.as_("dave").get(MEMBERS).await.expect(StatusCode::OK);
    assert_eq!(
        own.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["user_id"].clone())
            .collect::<Vec<_>>(),
        [json!(c.u(c.dave.id))]
    );
    let dev = c.w.anonymous().dev(c.bob.org).get(MEMBERS).await;
    assert_eq!(
        dev.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

/// Carol is in the group "Platform" of bob's org, and the org has the projects "web" and "api".
async fn with_group_and_projects(c: &Cast) -> Uuid {
    c.w.exec(
        "INSERT INTO groups (org_id, name) VALUES ($1, 'Platform')",
        &[c.bob.org],
    )
    .await;
    c.w.exec(
        "INSERT INTO group_members (org_id, group_id, user_id) \
         SELECT $1, id, $2 FROM groups WHERE org_id = $1 AND name = 'Platform'",
        &[c.bob.org, c.carol.id],
    )
    .await;
    c.w.exec(
        "INSERT INTO projects (org_id, name) VALUES ($1, 'web'), ($1, 'api')",
        &[c.bob.org],
    )
    .await;
    let row =
        c.w.row(
            "SELECT id::text FROM groups WHERE org_id = $1::uuid",
            &c.bob.org.to_string(),
        )
        .await;
    row.get::<String, _>(0).parse().unwrap()
}

#[tokio::test]
async fn groups_are_listed_on_every_plan_and_the_user_page_shows_groups_and_projects() {
    let c = bobs_org().await;
    let group = with_group_and_projects(&c).await;
    let platform = json!([{ "id": group, "name": "Platform" }]);

    // The list names each member's groups, with no plan that has the `groups` feature.
    let list = c.w.as_("bob").get(MEMBERS).await.expect(StatusCode::OK);
    let items = list.body["items"].as_array().unwrap();
    let of = |id: Uuid| {
        items
            .iter()
            .find(|m| m["user_id"] == json!(c.u(id)))
            .unwrap()
    };
    assert_eq!(of(c.carol.id)["groups"], platform);
    assert_eq!(of(c.alice.id)["groups"], json!([]));

    // An owner reads carol's page: her groups, and the projects she opens (the open build makes
    // every member an admin of every project), by name.
    let page = c.w.as_("bob").get(&c.member(c.carol.id).await).await;
    let page = page.expect(StatusCode::OK).body;
    assert_eq!(page["email"], "carol@acme.test");
    assert_eq!(page["role"], "member");
    assert_eq!(page["groups"], platform);
    let projects: Vec<_> = page["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].clone(), p["role"].clone(), p["granted"].clone()))
        .collect();
    assert_eq!(
        projects,
        [
            (json!("api"), json!("admin"), json!(false)),
            (json!("web"), json!("admin"), json!(false))
        ]
    );

    // A member reads their own page, not another member's; nobody reads a stranger's.
    c.w.as_("carol")
        .org(c.bob.org)
        .get(&c.member(c.carol.id).await)
        .await
        .expect(StatusCode::OK);
    let refused =
        c.w.as_("carol")
            .org(c.bob.org)
            .get(&c.member(c.alice.id).await)
            .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    c.w.as_("bob")
        .get(&c.member(c.dave.id).await)
        .await
        .expect(StatusCode::NOT_FOUND);
    // The dev header reads it as it reads the list.
    c.w.anonymous()
        .dev(c.bob.org)
        .get(&c.member(c.carol.id).await)
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_member_reads_the_list_but_cannot_change_a_role_remove_anyone_or_touch_invites() {
    let c = bobs_org().await;
    c.w.plant(c.bob.org, c.bob.id, "member").await;
    c.w.as_("bob").get(MEMBERS).await.expect(StatusCode::OK);
    let bob = || c.w.as_("bob");
    let refused = [
        bob()
            .patch(&c.member(c.carol.id).await, role("admin"))
            .await,
        bob().delete(&c.member(c.carol.id).await).await,
        bob()
            .post(
                INVITES,
                json!({ "email": "dave@acme.test", "role": "member" }),
            )
            .await,
        bob().get(INVITES).await,
        bob().delete(&format!("{INVITES}/{}", c.alice.id)).await,
    ];
    for r in refused {
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
        assert_eq!(r.headers["content-type"], "application/problem+json");
        assert_eq!(r.body["type"], "urn:locksmith:problem:forbidden");
    }
    assert_eq!(
        c.w.role_of(c.bob.org, c.carol.id).await.as_deref(),
        Some("member")
    );
    // Four of them asked for a change; the refused read leaves nothing.
    let refused = |permission: &str| {
        entry(
            "member.permission_refused",
            c.bob.id,
            c.bob.org,
            &json!({ "permission": permission }),
        )
    };
    assert_eq!(
        c.events(c.bob.org).await,
        [
            refused("members.roles"),
            refused("members.remove"),
            refused("members.invite"),
            refused("members.invite"),
        ]
    );
}

#[tokio::test]
async fn an_admin_changes_and_removes_members_but_cannot_make_change_or_remove_an_owner() {
    let c = bobs_org().await;
    c.w.plant(c.bob.org, c.bob.id, "admin").await;
    let bob = || c.w.as_("bob");
    let res = bob()
        .patch(&c.member(c.carol.id).await, role("admin"))
        .await;
    let res = res.expect(StatusCode::OK);
    assert_eq!(res.body["user_id"], json!(c.u(c.carol.id)));
    assert_eq!(res.body["email"], "carol@acme.test");
    assert_eq!(res.body["role"], "admin");
    let changed = entry(
        "member.role_changed",
        c.bob.id,
        c.bob.org,
        &json!({ "member_id": c.carol.id, "role": "admin" }),
    );
    assert_eq!(c.events(c.bob.org).await, std::slice::from_ref(&changed));
    for r in [
        bob()
            .patch(&c.member(c.carol.id).await, role("owner"))
            .await,
        bob()
            .patch(&c.member(c.alice.id).await, role("member"))
            .await,
        bob().delete(&c.member(c.alice.id).await).await,
        bob()
            .post(
                INVITES,
                json!({ "email": "dave@acme.test", "role": "owner" }),
            )
            .await,
    ] {
        r.expect(StatusCode::FORBIDDEN);
    }
    assert_eq!(
        c.w.role_of(c.bob.org, c.alice.id).await.as_deref(),
        Some("owner")
    );
    assert_eq!(
        c.w.role_of(c.bob.org, c.carol.id).await.as_deref(),
        Some("admin")
    );

    let gone = bob().delete(&c.member(c.carol.id).await).await;
    gone.expect(StatusCode::NO_CONTENT);
    assert_eq!(c.w.role_of(c.bob.org, c.carol.id).await, None);
    let removed = entry(
        "member.removed",
        c.bob.id,
        c.bob.org,
        &json!({ "member_id": c.carol.id }),
    );
    let refused = |permission: &str| {
        entry(
            "member.permission_refused",
            c.bob.id,
            c.bob.org,
            &json!({ "permission": permission }),
        )
    };
    assert_eq!(
        c.events(c.bob.org).await,
        [
            changed,
            refused("owners.manage"),
            refused("owners.manage"),
            refused("owners.manage"),
            refused("owners.manage"),
            removed,
        ]
    );
}

#[tokio::test]
async fn an_owner_promotes_and_demotes_owners_and_an_unchanged_role_writes_no_event() {
    let c = bobs_org().await;
    let patch = async |who: Uuid, to: &'static str| {
        let path = c.member(who).await;
        let r = c.w.as_("bob").patch(&path, role(to)).await;
        r.expect(StatusCode::OK);
    };
    patch(c.carol.id, "owner").await;
    patch(c.alice.id, "admin").await;
    let attrs: Vec<Value> = c.events(c.bob.org).await.into_iter().map(|e| e.3).collect();
    assert_eq!(
        attrs,
        [
            json!({ "member_id": c.carol.id, "role": "owner" }),
            json!({ "member_id": c.alice.id, "role": "admin" })
        ]
    );
    patch(c.alice.id, "admin").await;
    assert_eq!(c.events(c.bob.org).await.len(), 2);
}

#[tokio::test]
async fn the_last_owner_cannot_be_demoted_removed_or_leave() {
    let c = bobs_org().await;
    c.w.plant(c.bob.org, c.alice.id, "admin").await;
    for r in [
        c.w.as_("bob")
            .patch(&c.member(c.bob.id).await, role("member"))
            .await,
        c.w.as_("bob").delete(&c.member(c.bob.id).await).await,
    ] {
        let r = r.expect(StatusCode::CONFLICT);
        assert_eq!(r.body["type"], "urn:locksmith:problem:conflict");
    }
    assert!(c.events(c.bob.org).await.is_empty());
    // With a second owner bob is no longer the last one. There is one kind of workspace (decision WA-2): the one
    // sign-up made for bob is like any other, so the other owner can remove him from it.
    c.w.plant(c.bob.org, c.alice.id, "owner").await;
    let bob_path = c.member(c.bob.id).await;
    let by_alice = c.w.as_("alice").org(c.bob.org).delete(&bob_path).await;
    by_alice.expect(StatusCode::NO_CONTENT);
    assert_eq!(c.w.role_of(c.bob.org, c.bob.id).await, None);
    let kinds: Vec<String> = c.events(c.bob.org).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds, ["member.removed"]);
}

#[tokio::test]
async fn two_owners_demoting_each_other_at_once_leave_exactly_one_owner() {
    let c = bobs_org().await;
    let (bob_path, alice_path) = (c.member(c.bob.id).await, c.member(c.alice.id).await);
    let (a, b) = tokio::join!(
        c.w.as_("alice")
            .org(c.bob.org)
            .patch(&bob_path, role("admin")),
        c.w.as_("bob").patch(&alice_path, role("admin")),
    );
    let mut statuses = [a.status.as_u16(), b.status.as_u16()];
    statuses.sort_unstable();
    // The one that waited on the owner lock finds its own role changed (409); if the two did not
    // overlap at all, the second is simply an admin trying to change an owner (403).
    assert!(
        statuses == [200, 409] || statuses == [200, 403],
        "{statuses:?}"
    );
    assert_eq!(
        c.w.count("memberships", c.bob.org, "role = 'owner'").await,
        1
    );
    let mut events = c.events(c.bob.org).await;
    events.retain(|e| e.0 == "member.role_changed");
    assert_eq!(events.len(), 1);
}

#[tokio::test]
async fn a_member_leaves_a_workspace_and_its_last_owner_cannot() {
    let c = bobs_org().await;
    let carol = c.w.as_("carol").org(c.bob.org);
    let left = carol.delete(&c.member(c.carol.id).await).await;
    left.expect(StatusCode::NO_CONTENT);
    assert_eq!(c.w.role_of(c.bob.org, c.carol.id).await, None);
    assert_eq!(
        c.events(c.bob.org).await,
        [entry(
            "member.left",
            c.carol.id,
            c.bob.org,
            &json!({ "member_id": c.carol.id })
        )]
    );
    // Alice alone owns it now: she cannot leave.
    c.w.plant(c.bob.org, c.bob.id, "member").await;
    let alice = c.w.as_("alice").org(c.bob.org);
    let stay = alice.delete(&c.member(c.alice.id).await).await;
    stay.expect(StatusCode::CONFLICT);
    assert_eq!(
        c.w.role_of(c.bob.org, c.alice.id).await.as_deref(),
        Some("owner")
    );
}

#[tokio::test]
async fn not_a_member_or_a_malformed_id_is_404_and_a_bad_body_400() {
    let c = bobs_org().await;
    let bob = || c.w.as_("bob");
    for r in [
        bob().patch(&c.member(c.dave.id).await, role("admin")).await,
        bob().delete(&c.member(c.dave.id).await).await,
        bob().patch(&member_path("nope"), role("admin")).await,
        bob().delete(&member_path("nope")).await,
    ] {
        r.expect(StatusCode::NOT_FOUND);
    }
    for body in [
        role("boss"),
        json!({}),
        json!({ "role": "admin", "extra": 1 }),
    ] {
        let r = bob().patch(&c.member(c.carol.id).await, body).await;
        r.expect(StatusCode::BAD_REQUEST);
    }
    assert!(c.events(c.bob.org).await.is_empty());
}

#[tokio::test]
async fn writes_need_a_signed_in_person_the_dev_header_and_a_bad_credential_are_401() {
    let c = bobs_org().await;
    let dev = || c.w.anonymous().dev(c.bob.org);
    for r in [
        dev()
            .patch(&c.member(c.carol.id).await, role("admin"))
            .await,
        dev().delete(&c.member(c.carol.id).await).await,
        dev()
            .post(INVITES, json!({ "email": "a@b.test", "role": "member" }))
            .await,
        dev().get(INVITES).await,
        dev().post(ACCEPT, json!({ "token": "A".repeat(43) })).await,
        c.w.anonymous()
            .patch(&c.member(c.carol.id).await, role("admin"))
            .await,
        c.w.anonymous()
            .header("authorization", "Bearer NOT-A-TOKEN")
            .delete(&c.member(c.carol.id).await)
            .await,
    ] {
        r.expect(StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        c.w.role_of(c.bob.org, c.carol.id).await.as_deref(),
        Some("member")
    );
}

#[tokio::test]
async fn a_stranger_changes_removes_and_reads_nothing_of_another_org() {
    let c = bobs_org().await;
    // Carol is a member of bob's org, not of dave's: to dave she does not exist.
    for r in [
        c.w.as_("dave")
            .patch(&c.member(c.carol.id).await, role("admin"))
            .await,
        c.w.as_("dave").delete(&c.member(c.carol.id).await).await,
        c.w.as_("dave")
            .patch(&c.member(c.bob.id).await, role("member"))
            .await,
        // Naming bob's org does not help someone who is not in it.
        c.w.as_("dave")
            .org(c.bob.org)
            .patch(&c.member(c.carol.id).await, role("admin"))
            .await,
    ] {
        r.expect(StatusCode::NOT_FOUND);
    }
    assert_eq!(
        c.w.role_of(c.bob.org, c.carol.id).await.as_deref(),
        Some("member")
    );
    assert_eq!(
        c.w.role_of(c.bob.org, c.bob.id).await.as_deref(),
        Some("owner")
    );
    assert!(c.events(c.bob.org).await.is_empty());
}

// From here alice's first workspace is the org under test: she is its owner and the caller who invites.

#[tokio::test]
async fn an_invite_token_is_returned_once_and_stored_only_as_its_sha256() {
    let c = cast().await;
    let res =
        c.w.as_("alice")
            .post(
                INVITES,
                json!({ "email": "  Bob@Acme.Test ", "role": "member" }),
            )
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(res.headers["cache-control"], "no-store");
    let token = res.body["token"].as_str().unwrap();
    assert_eq!(token.len(), 43);
    assert!(
        token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    let mut keys: Vec<_> = res.body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["emailed", "invite", "token"]);
    let created = &res.body["invite"];
    assert_eq!(created["email"], "bob@acme.test");
    assert_eq!(created["role"], "member");
    assert_eq!(created["invited_by"], json!(c.u(c.alice.id)));
    assert_eq!(created["accepted_at"], Value::Null);
    assert_eq!(created["revoked_at"], Value::Null);
    let at = |field: &str| {
        let text = created[field].as_str().unwrap();
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
    };
    assert_eq!((at("expires_at") - at("created_at")).whole_days(), 7);

    let id: Uuid = c.w.internal_id(created["id"].as_str().unwrap()).await;
    let row = c.invite_row(id).await;
    assert_eq!(row.get::<Uuid, _>("org_id"), c.alice.org);
    assert_eq!(row.get::<String, _>("hash"), sha256_hex(token));
    let events = c.events(c.alice.org).await;
    assert_eq!(
        events,
        [entry(
            "member.invited",
            c.alice.id,
            c.alice.org,
            &json!({ "invite_id": id, "role": "member" })
        )]
    );

    // Listed without the token or its hash; the ledger names the invite, never the address.
    let list = c.w.as_("alice").get(INVITES).await.expect(StatusCode::OK);
    assert_eq!(list.body["items"], json!([created]));
    let listed = list.body.to_string();
    assert!(!listed.contains(token) && !listed.contains(&sha256_hex(token)));
    assert!(!listed.contains("token") && !listed.contains("hash"));
    let ledger = format!("{events:?}");
    assert!(!ledger.contains(token) && !ledger.contains("acme.test"));
}

#[tokio::test]
async fn a_bad_address_or_body_is_400_and_writes_nothing() {
    let c = cast().await;
    for body in [
        json!({ "email": "not-an-address", "role": "member" }),
        json!({ "email": "", "role": "member" }),
        json!({ "email": format!("{}@b.test", "a".repeat(250)), "role": "member" }),
        json!({ "email": "a@b.test", "role": "boss" }),
        json!({ "email": "a@b.test" }),
        json!({ "email": "a@b.test", "role": "member", "token": "x" }),
    ] {
        let r = c.w.as_("alice").post(INVITES, body).await;
        r.expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(c.w.count("invites", c.alice.org, "true").await, 0);
    let bad = c.w.as_("alice").get(&format!("{INVITES}?limit=0")).await;
    bad.expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_invite_list_pages_by_id() {
    let c = cast().await;
    for email in ["one@acme.test", "two@acme.test"] {
        c.invite("alice", email, "member").await;
    }
    let first = c.w.as_("alice").get(&format!("{INVITES}?limit=1")).await;
    let first = first.expect(StatusCode::OK).body;
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let next = first["next"].as_str().unwrap();
    let rest =
        c.w.as_("alice")
            .get(&format!("{INVITES}?limit=50&cursor={next}"))
            .await;
    let rest = rest.expect(StatusCode::OK).body;
    assert_eq!(rest["items"].as_array().unwrap().len(), 1);
    assert_ne!(rest["items"][0]["id"], first["items"][0]["id"]);
}

#[tokio::test]
async fn an_invite_is_accepted_once_by_the_invited_verified_address_and_by_nobody_else() {
    let c = cast().await;
    let (id, token) = c.invite("alice", "bob@acme.test", "admin").await;
    // Every refusal is the same 404 body: a wrong address, an unknown token, a malformed one.
    let refusals = [
        c.accept("carol", &token).await,
        c.accept("bob", &unknown_token()).await,
        c.accept("bob", "short").await,
        c.accept("bob", &format!("{token}x")).await,
    ];
    for r in &refusals {
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.body, refusals[0].body);
    }
    assert_eq!(c.w.role_of(c.alice.org, c.carol.id).await, None);
    assert_eq!(c.w.role_of(c.alice.org, c.bob.id).await, None);
    assert_eq!(c.events(c.alice.org).await.len(), 1, "only member.invited");
    let empty = c.w.as_("bob").post(ACCEPT, json!({})).await;
    empty.expect(StatusCode::BAD_REQUEST);

    // An unverified address is refused before any invite is looked at (as on every route).
    c.accept("xbob", &token).await.expect(StatusCode::FORBIDDEN);

    let ok = c.accept("bob", &token).await.expect(StatusCode::OK);
    let alice_org = c.w.public_id("orgs", c.alice.org).await;
    assert_eq!(ok.body, json!({ "org_id": alice_org, "role": "admin" }));
    assert_eq!(
        c.w.role_of(c.alice.org, c.bob.id).await.as_deref(),
        Some("admin")
    );
    assert!(c.invite_row(id).await.get::<bool, _>("accepted"));
    let events = c.events(c.alice.org).await;
    assert_eq!(
        events[1],
        entry(
            "invite.accepted",
            c.bob.id,
            c.alice.org,
            &json!({ "invite_id": id, "member_id": c.bob.id, "role": "admin" })
        )
    );
    assert!(!format!("{events:?}").contains(&token));
    // Nothing was written to the ledger of the org bob was bound to while he accepted.
    assert!(c.events(c.bob.org).await.is_empty());
    // Bob now shows in alice's member list, and can act in her org; the token is spent.
    let members = c.w.as_("alice").get(MEMBERS).await.expect(StatusCode::OK);
    assert!(
        members.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["user_id"] == json!(c.u(c.bob.id)))
    );
    let in_org = c.w.as_("bob").org(c.alice.org).get(INVITES).await;
    in_org.expect(StatusCode::OK);
    assert_eq!(c.accept("bob", &token).await.body, refusals[0].body);
    c.accept("carol", &token)
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_expired_a_revoked_and_an_already_a_member_invite_are_the_same_404() {
    let c = cast().await;
    // Bob is invited, then made a member some other way before he accepts.
    let (_, again_token) = c.invite("alice", "bob@acme.test", "owner").await;
    c.w.plant(c.alice.org, c.bob.id, "admin").await;
    let (expired, expired_token) = c.invite("alice", "carol@acme.test", "member").await;
    c.w.exec(
        "UPDATE invites SET expires_at = now() - interval '1 second' WHERE id = $1",
        &[expired],
    )
    .await;
    let (revoked, revoked_token) = c.invite("alice", "carol@acme.test", "member").await;
    let uri = format!("{INVITES}/{}", c.w.public_id("invites", revoked).await);
    c.w.as_("alice")
        .delete(&uri)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        c.events(c.alice.org).await.last().unwrap(),
        &entry(
            "invite.revoked",
            c.alice.id,
            c.alice.org,
            &json!({ "invite_id": revoked })
        )
    );
    // Bob is a member already: a new invite is refused, and the old one cannot make him one twice or change his
    // role.
    c.w.as_("alice")
        .post(
            INVITES,
            json!({ "email": "bob@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CONFLICT);

    let unknown = c.accept("carol", &unknown_token()).await;
    for r in [
        c.accept("carol", &expired_token).await,
        c.accept("carol", &revoked_token).await,
        c.accept("bob", &again_token).await,
    ] {
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.body, unknown.body);
    }
    assert_eq!(c.w.role_of(c.alice.org, c.carol.id).await, None);
    assert_eq!(
        c.w.role_of(c.alice.org, c.bob.id).await.as_deref(),
        Some("admin")
    );
    // Revoking is for an open invite of this org only.
    for path in [
        uri,
        format!("{INVITES}/{}", c.alice.id),
        format!("{INVITES}/nope"),
    ] {
        let r = c.w.as_("alice").delete(&path).await;
        r.expect(StatusCode::NOT_FOUND);
    }
    assert!(c.invite_row(revoked).await.get::<bool, _>("revoked"));
    assert!(!c.invite_row(expired).await.get::<bool, _>("accepted"));
}

#[tokio::test]
async fn an_address_gets_one_open_invite_and_a_member_none() {
    let c = cast().await;
    c.invite("alice", "Frank@acme.test", "member").await;
    for email in ["frank@acme.test", " FRANK@acme.test ", "alice@acme.test"] {
        c.w.as_("alice")
            .post(INVITES, json!({ "email": email, "role": "member" }))
            .await
            .expect(StatusCode::CONFLICT);
    }
    let filter = "lower(email) = 'frank@acme.test'";
    assert_eq!(c.w.count("invites", c.alice.org, filter).await, 1);
}

#[tokio::test]
async fn two_invites_to_one_address_at_once_make_one_and_an_expired_one_is_replaced() {
    let c = cast().await;
    let body = json!({ "email": "gina@acme.test", "role": "member" });
    let (a, b) = tokio::join!(
        c.w.as_("alice").post(INVITES, body.clone()),
        c.w.as_("alice").post(INVITES, body.clone())
    );
    let mut statuses = [a.status.as_u16(), b.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409]);
    let open = "email = 'gina@acme.test' AND accepted_at IS NULL AND revoked_at IS NULL";
    assert_eq!(c.w.count("invites", c.alice.org, open).await, 1);
    // Once it expires, a new invite takes its place and the old one is revoked, not deleted.
    c.w.exec(
        "UPDATE invites SET expires_at = now() - interval '1 second' WHERE org_id = $1",
        &[c.alice.org],
    )
    .await;
    c.invite("alice", "gina@acme.test", "member").await;
    assert_eq!(c.w.count("invites", c.alice.org, open).await, 1);
    let all = "email = 'gina@acme.test'";
    assert_eq!(c.w.count("invites", c.alice.org, all).await, 2);
}

#[tokio::test]
async fn two_accepts_of_one_token_at_once_make_one_membership() {
    let c = cast().await;
    let (_, token) = c.invite("alice", "dave@acme.test", "member").await;
    let (a, b) = tokio::join!(c.accept("dave", &token), c.accept("dave", &token));
    let mut statuses = [a.status.as_u16(), b.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 404]);
    let filter = format!("user_id = '{}'", c.dave.id);
    assert_eq!(c.w.count("memberships", c.alice.org, &filter).await, 1);
}

#[tokio::test]
async fn invites_stay_inside_their_org() {
    let c = cast().await;
    let (id, _) = c.invite("alice", "erin@acme.test", "member").await;
    // Dave is bound to his own org.
    let list = c.w.as_("dave").get(INVITES).await.expect(StatusCode::OK);
    assert_eq!(list.body["items"], json!([]));
    let pid = c.w.public_id("invites", id).await;
    let r = c.w.as_("dave").delete(&format!("{INVITES}/{pid}")).await;
    r.expect(StatusCode::NOT_FOUND);
    assert!(!c.invite_row(id).await.get::<bool, _>("revoked"));
    let (mine, _) = c.invite("dave", "erin@acme.test", "member").await;
    assert_eq!(
        c.invite_row(mine).await.get::<Uuid, _>("org_id"),
        c.dave.org
    );

    // As the app role with dave's org bound, no invite or membership row of alice's org is
    // visible or writable.
    let db = c.w.pg.app_db(Default::default());
    let (alice_org, dave_org, dave_id) = (c.alice.org, c.dave.org, c.dave.id);
    let (orgs, updated) = db
        .with_org(dave_org, move |conn| {
            Box::pin(async move {
                let orgs: Vec<Uuid> = sql::query_scalar(
                    "SELECT org_id FROM invites UNION SELECT org_id FROM memberships",
                )
                .fetch_all(&mut *conn)
                .await?;
                let updated = sql::query("UPDATE invites SET revoked_at = now() WHERE id = $1")
                    .bind(id)
                    .execute(conn)
                    .await?
                    .rows_affected();
                Ok::<_, sql::Error>((orgs, updated))
            })
        })
        .await
        .unwrap();
    assert_eq!(orgs, [dave_org]);
    assert_eq!(updated, 0);
    let planted = db
        .with_org(dave_org, move |conn| {
            Box::pin(async move {
                sql::query(
                    "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')",
                )
                .bind(alice_org)
                .bind(dave_id)
                .execute(conn)
                .await?;
                Ok::<_, sql::Error>(())
            })
        })
        .await;
    let refused = planted.unwrap_err().to_string();
    assert!(refused.contains("row-level security"), "{refused}");
}
