//! Who may change an MCP server and its rules, and what each agent then gets, as tables (the MCP gateway access
//! model). Every cell is one request and the exact answer it must get: `201`/`200`/`204`, `403 forbidden`,
//! `403 policy-denied`, `403 plan-feature` or `404 not-found`.
//!
//! The cast, in one workspace olga owns: an admin, a plain member, the server's steward, the admin of project P,
//! the admin of project Q, a developer of P, dave (a member who connected the agent `daves`), and the dev org header
//! with no person. Each server has four tools the gateway reported: `r1` (reviewed read), `w1` (write), `x1`
//! (destructive) and `u1` (never reviewed); `project_grant_max` is `read` unless a table says otherwise.

mod common;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::{Call, Reply, World};
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use uuid::Uuid;

/// One test per actor, so the matrix runs on several test threads (one test for all nine took about 110 s).
macro_rules! per_actor {
    ($run:ident: $($name:ident => $actor:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                $run($actor).await;
            }
        )*
    };
}

#[path = "mcp_policy_matrix/answers.rs"]
mod answers;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Actor {
    Owner,
    Admin,
    Dev,
    Steward,
    AdminOfP,
    AdminOfQ,
    DeveloperOfP,
    Connector,
    Member,
}

use Actor::*;

const ACTORS: [Actor; 9] = [
    Owner,
    Admin,
    Dev,
    Steward,
    AdminOfP,
    AdminOfQ,
    DeveloperOfP,
    Connector,
    Member,
];

/// What a request must get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    /// The action's success status.
    Done,
    Forbidden,
    Policy,
    Plan,
    NotFound,
}

use Want::*;

struct Cast {
    org: Org,
    p: Uuid,
    q: Uuid,
    group: Uuid,
    stewards: Uuid,
    dave: Uuid,
    daves: Uuid,
    service: Uuid,
}

async fn cast(w: &World, name: &str) -> Cast {
    let org = workspace(w, name).await;
    member(w, org.id, "adam", "admin").await;
    let mona = member(w, org.id, "mona", "member").await;
    let stew = member(w, org.id, "stew", "member").await;
    let pam = member(w, org.id, "pam", "member").await;
    let quin = member(w, org.id, "quin", "member").await;
    let devon = member(w, org.id, "devon", "member").await;
    let dave = member(w, org.id, "dave", "member").await;
    let p = project(w, org.id, "P").await;
    let q = project(w, org.id, "Q").await;
    for (project, user, role) in [(p, pam, "admin"), (q, quin, "admin")] {
        project_member(w, project, user, role).await;
    }
    project_member(w, p, devon, "developer").await;
    let group = group_of(w, org.id, "devs", &[mona]).await;
    let stewards = group_of(w, org.id, "stewards", &[stew]).await;
    let daves = agent(w, org.id, "daves", Some(dave)).await;
    let service = agent(w, org.id, "ci", None).await;
    Cast {
        org,
        p,
        q,
        group,
        stewards,
        dave,
        daves,
        service,
    }
}

async fn project_member(w: &World, project: Uuid, user: Uuid, role: &str) {
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, id, $2, $3 FROM projects WHERE id = $1",
    )
    .bind(project)
    .bind(user)
    .bind(role)
    .execute(&mut c)
    .await
    .unwrap();
}

fn call<'w>(w: &'w World, x: &Cast, actor: Actor) -> Call<'w> {
    let who = match actor {
        Dev => return w.anonymous().dev(x.org.id),
        Owner => "olga",
        Admin => "adam",
        Steward => "stew",
        AdminOfP => "pam",
        AdminOfQ => "quin",
        DeveloperOfP => "devon",
        Connector => "dave",
        Member => "mona",
    };
    as_in(w, who, x.org.id)
}

#[track_caller]
fn check(r: &Reply, want: Want, done: StatusCode, what: &str) {
    let (status, kind) = match want {
        Done => {
            assert_eq!(r.status, done, "{what}: {}", r.body);
            return;
        }
        Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
        Policy => (StatusCode::FORBIDDEN, "policy-denied"),
        Plan => (StatusCode::FORBIDDEN, "plan-feature"),
        NotFound => (StatusCode::NOT_FOUND, "not-found"),
    };
    assert_eq!(r.status, status, "{what}: {}", r.body);
    assert_eq!(
        r.body["type"],
        format!("urn:locksmith:problem:{kind}"),
        "{what}: {}",
        r.body
    );
}

/// A server olga connects, with the four tools reported and three of them reviewed; stewarded by the stewards.
async fn server(w: &World, x: &Cast, slug: &str) -> Uuid {
    let id = connect(w, x.org.id, open_server(slug)).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[id, x.stewards],
    )
    .await;
    decisions(
        w,
        x.org.id,
        id,
        x.service,
        json!([
            seen("r1", 'a'),
            seen("w1", 'b'),
            seen("x1", 'c'),
            seen("u1", 'd')
        ]),
    )
    .await;
    for (tool, risk) in [("r1", "read"), ("w1", "write"), ("x1", "destructive")] {
        review(w, x.org.id, id, tool, risk).await;
    }
    id
}

// ---------------------------------------------------------------------------------------------------------------
// Servers and tools

#[tokio::test]
async fn who_may_change_a_server_and_review_its_tools() {
    let w = world().await;
    let x = cast(&w, "server-matrix").await;
    let shared = server(&w, &x, "shared").await;
    let path = format!("{SERVERS}/{shared}");

    // actor, connect, change name / url / credential / grant ceiling, turn on or off, remove, review, read
    #[rustfmt::skip]
    let table = [
        (Owner,        Done,      Done,      Done,      Done,      Done,      Done),
        (Admin,        Done,      Done,      Done,      Done,      Done,      Done),
        (Dev,          Done,      Done,      Done,      Done,      Done,      Done),
        (Steward,      Forbidden, Forbidden, Done,      Forbidden, Done,      Done),
        (AdminOfP,     Forbidden, Forbidden, Forbidden, Forbidden, Forbidden, Done),
        (AdminOfQ,     Forbidden, Forbidden, Forbidden, Forbidden, Forbidden, Done),
        (DeveloperOfP, Forbidden, Forbidden, Forbidden, Forbidden, Forbidden, Done),
        (Connector,    Forbidden, Forbidden, Forbidden, Forbidden, Forbidden, Done),
        (Member,       Forbidden, Forbidden, Forbidden, Forbidden, Forbidden, Done),
    ];
    assert_eq!(table.len(), ACTORS.len());
    for (n, (actor, connect_, change, toggle, remove, review_, read)) in
        table.into_iter().enumerate()
    {
        let who = format!("{actor:?}");
        let r = call(&w, &x, actor)
            .post(SERVERS, open_server(&format!("new-{n}")))
            .await;
        check(
            &r,
            connect_,
            StatusCode::CREATED,
            &format!("{who} connects"),
        );

        for body in [
            json!({ "display_name": format!("by {n}") }),
            json!({ "url": format!("https://mcp.example.com/v{n}") }),
            json!({ "credential": { "auth": "none" } }),
            json!({ "project_grant_max": "read" }),
            json!({ "display_name": "both", "enabled": true }),
        ] {
            let r = call(&w, &x, actor).patch(&path, body.clone()).await;
            check(&r, change, StatusCode::OK, &format!("{who} changes {body}"));
        }
        for enabled in [false, true] {
            let r = call(&w, &x, actor)
                .patch(&path, json!({ "enabled": enabled }))
                .await;
            check(
                &r,
                toggle,
                StatusCode::OK,
                &format!("{who} sets enabled {enabled}"),
            );
        }

        let doomed = server(&w, &x, &format!("doomed-{n}")).await;
        let r = call(&w, &x, actor)
            .delete(&format!("{SERVERS}/{doomed}"))
            .await;
        check(
            &r,
            remove,
            StatusCode::NO_CONTENT,
            &format!("{who} removes"),
        );

        for (tool, risk) in [("u1", "write"), ("u1", "unreviewed")] {
            let r = call(&w, &x, actor)
                .put(
                    &format!("{path}/tools/{tool}/risk"),
                    json!({ "risk": risk }),
                )
                .await;
            check(
                &r,
                review_,
                StatusCode::OK,
                &format!("{who} reviews {tool} {risk}"),
            );
        }
        // A tool never reported is not found, for those who may review; the others are refused first.
        let r = call(&w, &x, actor)
            .put(
                &format!("{path}/tools/never/risk"),
                json!({ "risk": "read" }),
            )
            .await;
        let unseen = if review_ == Done { NotFound } else { review_ };
        check(
            &r,
            unseen,
            StatusCode::OK,
            &format!("{who} reviews an unseen tool"),
        );

        for read_path in [
            SERVERS.to_owned(),
            path.clone(),
            format!("{path}/tools"),
            format!("{path}/rules"),
        ] {
            let r = call(&w, &x, actor).get(&read_path).await;
            check(
                &r,
                read,
                StatusCode::OK,
                &format!("{who} reads {read_path}"),
            );
        }
        // Checking one agent's access is for the workspace's managers and the agent's own people (dave): anyone
        // else learns nothing about the agent, as on its access page.
        let sees_daves = matches!(actor, Owner | Admin | Dev | Connector);
        let r = call(&w, &x, actor)
            .get(&format!("{path}/check?agent_id={}", x.daves))
            .await;
        check(
            &r,
            if sees_daves { read } else { NotFound },
            StatusCode::OK,
            &format!("{who} checks dave's agent"),
        );
    }
    // A server that does not exist is not found, for every actor.
    let missing = format!("{SERVERS}/{}", Uuid::now_v7());
    for actor in ACTORS {
        check(
            &call(&w, &x, actor).get(&missing).await,
            NotFound,
            StatusCode::OK,
            &format!("{actor:?} reads a missing server"),
        );
        check(
            &call(&w, &x, actor)
                .patch(&missing, json!({ "enabled": false }))
                .await,
            NotFound,
            StatusCode::OK,
            &format!("{actor:?} changes a missing server"),
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Adding rules

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subj {
    Everyone,
    UserAgents,
    AgentIdentities,
    /// dave.
    User,
    Group,
    ProjectP,
    ProjectQ,
    /// The agent dave connected.
    AgentDaves,
    /// The agent identity.
    AgentService,
}

const SUBJECTS: [Subj; 9] = [
    Subj::Everyone,
    Subj::UserAgents,
    Subj::AgentIdentities,
    Subj::User,
    Subj::Group,
    Subj::ProjectP,
    Subj::ProjectQ,
    Subj::AgentDaves,
    Subj::AgentService,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    All,
    Risk(&'static str),
    Named(&'static [&'static str]),
}

const SHAPES: [Shape; 9] = [
    Shape::All,
    Shape::Risk("read"),
    Shape::Risk("write"),
    Shape::Risk("destructive"),
    Shape::Named(&["r1"]),
    Shape::Named(&["w1"]),
    Shape::Named(&["x1"]),
    Shape::Named(&["u1"]),
    Shape::Named(&["r1", "never"]),
];

const EFFECTS: [&str; 3] = ["allow", "approve", "deny"];

fn rule_body(x: &Cast, subject: Subj, effect: &str, shape: Shape) -> Value {
    let (kind, id) = match subject {
        Subj::Everyone => ("everyone", None),
        Subj::UserAgents => ("user_agents", None),
        Subj::AgentIdentities => ("agent_identities", None),
        Subj::User => ("user", Some(x.dave)),
        Subj::Group => ("group", Some(x.group)),
        Subj::ProjectP => ("project", Some(x.p)),
        Subj::ProjectQ => ("project", Some(x.q)),
        Subj::AgentDaves => ("agent", Some(x.daves)),
        Subj::AgentService => ("agent", Some(x.service)),
    };
    let mut b = json!({ "subject_kind": kind, "effect": effect });
    if let Some(id) = id {
        b["subject_id"] = json!(id);
    }
    match shape {
        Shape::All => b["tools"] = json!("all"),
        Shape::Risk(r) => {
            b["tools"] = json!("risk");
            b["risk_max"] = json!(r);
        }
        Shape::Named(names) => {
            b["tools"] = json!("named");
            b["tool_names"] = json!(names);
        }
    }
    b
}

/// The rank of a reviewed risk; `None` for a tool not reviewed or never seen.
fn risk_rank(risk: &str) -> Option<u8> {
    match risk {
        "read" | "r1" => Some(1),
        "write" | "w1" => Some(2),
        "destructive" | "x1" => Some(3),
        _ => None,
    }
}

/// Whether a project admin may give `shape` under the server's `ceiling` (`none`, `read`, `write`, `destructive`):
/// reviewed tools up to the ceiling, `all` only under `destructive`.
fn within(ceiling: &str, shape: Shape) -> bool {
    let Some(max) = risk_rank(ceiling) else {
        return false;
    };
    match shape {
        Shape::All => max == 3,
        Shape::Risk(r) => risk_rank(r).is_some_and(|r| r <= max),
        Shape::Named(names) => names.iter().all(|n| risk_rank(n).is_some_and(|r| r <= max)),
    }
}

/// What adding a rule gives `actor`, the group's Team plan aside. A project the actor has no role in is not found.
fn may_write(actor: Actor, subject: Subj, effect: &str, shape: Shape, ceiling: &str) -> Want {
    let unseen_project = matches!(subject, Subj::ProjectP | Subj::ProjectQ);
    let project_admin = |mine: Subj| match subject {
        s if s == mine => {
            if effect == "deny" || within(ceiling, shape) {
                Done
            } else {
                Policy
            }
        }
        Subj::ProjectP | Subj::ProjectQ => NotFound,
        _ => Policy,
    };
    match actor {
        Owner | Admin | Dev | Steward => Done,
        AdminOfP => project_admin(Subj::ProjectP),
        AdminOfQ => project_admin(Subj::ProjectQ),
        // Sees P, but does not manage it.
        DeveloperOfP => match subject {
            Subj::ProjectQ => NotFound,
            _ => Policy,
        },
        // Narrows the agent they connected: deny or approve, never allow.
        Connector => match subject {
            Subj::AgentDaves if effect != "allow" => Done,
            _ if unseen_project => NotFound,
            _ => Policy,
        },
        Member => {
            if unseen_project {
                NotFound
            } else {
                Policy
            }
        }
    }
}

/// What adding a rule through the API gives `actor`: a group's rule is the Team plan's, for everyone.
fn may_add(actor: Actor, subject: Subj, effect: &str, shape: Shape, ceiling: &str) -> Want {
    if subject == Subj::Group {
        return Plan;
    }
    may_write(actor, subject, effect, shape, ceiling)
}

per_actor! {
    who_may_add_which_rule:
    who_may_add_which_rule_owner => Owner,
    who_may_add_which_rule_admin => Admin,
    who_may_add_which_rule_dev => Dev,
    who_may_add_which_rule_steward => Steward,
    who_may_add_which_rule_admin_of_p => AdminOfP,
    who_may_add_which_rule_admin_of_q => AdminOfQ,
    who_may_add_which_rule_developer_of_p => DeveloperOfP,
    who_may_add_which_rule_connector => Connector,
    who_may_add_which_rule_member => Member,
}

async fn who_may_add_which_rule(actor: Actor) {
    let w = world().await;
    let x = cast(&w, "add-matrix").await;
    let mut cells = 0;
    {
        let n = ACTORS.iter().position(|a| *a == actor).unwrap();
        let server = server(&w, &x, &format!("add-{n}")).await;
        for subject in SUBJECTS {
            for effect in EFFECTS {
                for shape in SHAPES {
                    let body = rule_body(&x, subject, effect, shape);
                    let r = add_rule_as(&w, &x, actor, server, body).await;
                    let want = may_add(actor, subject, effect, shape, "read");
                    check(
                        &r,
                        want,
                        StatusCode::CREATED,
                        &format!("{actor:?} adds {effect} {shape:?} for {subject:?}"),
                    );
                    if want == Done {
                        // The rule is kept as sent, and names its author.
                        assert_eq!(r.body["effect"], effect);
                        let by = r.body["created_by"].as_str().map(str::to_owned);
                        assert_eq!(by.is_none(), actor == Dev, "{actor:?}: {}", r.body);
                    }
                    cells += 1;
                }
            }
        }
    }
    assert_eq!(cells, 9 * 3 * 9);
}

async fn add_rule_as(w: &World, x: &Cast, actor: Actor, server: Uuid, body: Value) -> Reply {
    call(w, x, actor).post(&rules_uri(server), body).await
}

/// A project admin under each `project_grant_max`.
#[tokio::test]
async fn a_project_admin_gives_reviewed_tools_up_to_the_servers_ceiling_and_denies_anything() {
    let w = world().await;
    let x = cast(&w, "ceiling-matrix").await;
    for ceiling in ["none", "read", "write", "destructive"] {
        let server = server(&w, &x, &format!("ceiling-{ceiling}")).await;
        as_in(&w, "olga", x.org.id)
            .patch(
                &format!("{SERVERS}/{server}"),
                json!({ "project_grant_max": ceiling }),
            )
            .await
            .expect(StatusCode::OK);
        for effect in EFFECTS {
            for shape in SHAPES {
                let r = add_rule_as(
                    &w,
                    &x,
                    AdminOfP,
                    server,
                    rule_body(&x, Subj::ProjectP, effect, shape),
                )
                .await;
                check(
                    &r,
                    may_add(AdminOfP, Subj::ProjectP, effect, shape, ceiling),
                    StatusCode::CREATED,
                    &format!("under {ceiling}: {effect} {shape:?}"),
                );
            }
        }
    }
    // Spot checks the table must agree with, written out.
    #[rustfmt::skip]
    let spots = [
        ("none",        "allow",   Shape::Risk("read"),        Policy),
        ("none",        "deny",    Shape::All,                 Done),
        ("read",        "allow",   Shape::Named(&["r1"]),      Done),
        ("read",        "approve", Shape::Named(&["w1"]),      Policy),
        ("read",        "allow",   Shape::Named(&["u1"]),      Policy),
        ("read",        "allow",   Shape::Named(&["r1", "never"]), Policy),
        ("write",       "approve", Shape::Risk("write"),       Done),
        ("write",       "allow",   Shape::All,                 Policy),
        ("destructive", "allow",   Shape::All,                 Done),
        ("destructive", "allow",   Shape::Named(&["u1"]),      Policy),
    ];
    for (ceiling, effect, shape, want) in spots {
        assert_eq!(
            may_add(AdminOfP, Subj::ProjectP, effect, shape, ceiling),
            want,
            "{ceiling} {effect} {shape:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Removing rules

/// What removing a rule gives `actor`. Removing an allow takes what adding a deny would; removing a deny or approve
/// takes what adding an allow would, except that dave removes a deny or approve he put on his own agent. The Team
/// plan does not stop anyone removing a group's rule.
fn may_remove(actor: Actor, subject: Subj, effect: &str, shape: Shape, by_dave: bool) -> Want {
    if actor == Connector && by_dave && subject == Subj::AgentDaves && effect != "allow" {
        return Done;
    }
    let inverse = if effect == "allow" { "deny" } else { "allow" };
    match (actor, subject) {
        (Owner | Admin | Dev | Steward, _) => Done,
        (_, Subj::Group) => Policy,
        _ => may_write(actor, subject, inverse, shape, "read"),
    }
}

per_actor! {
    who_may_remove_which_rule:
    who_may_remove_which_rule_owner => Owner,
    who_may_remove_which_rule_admin => Admin,
    who_may_remove_which_rule_dev => Dev,
    who_may_remove_which_rule_steward => Steward,
    who_may_remove_which_rule_admin_of_p => AdminOfP,
    who_may_remove_which_rule_admin_of_q => AdminOfQ,
    who_may_remove_which_rule_developer_of_p => DeveloperOfP,
    who_may_remove_which_rule_connector => Connector,
    who_may_remove_which_rule_member => Member,
}

async fn who_may_remove_which_rule(actor: Actor) {
    let w = world().await;
    let x = cast(&w, "remove-matrix").await;
    let shapes = [Shape::All, Shape::Risk("read"), Shape::Named(&["w1"])];
    {
        let n = ACTORS.iter().position(|a| *a == actor).unwrap();
        let server = server(&w, &x, &format!("remove-{n}")).await;
        // (subject, effect, shape, made by dave, id)
        let mut made = Vec::new();
        for subject in SUBJECTS {
            for effect in EFFECTS {
                for shape in shapes {
                    let id = if subject == Subj::Group {
                        group_rule(&w, &x, server, effect, shape).await
                    } else {
                        rule(&w, x.org.id, server, rule_body(&x, subject, effect, shape)).await
                    };
                    made.push((subject, effect, shape, false, id));
                }
            }
        }
        for effect in ["deny", "approve"] {
            for shape in shapes {
                let r = add_rule_as(
                    &w,
                    &x,
                    Connector,
                    server,
                    rule_body(&x, Subj::AgentDaves, effect, shape),
                )
                .await;
                let id = w
                    .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
                    .await;
                made.push((Subj::AgentDaves, effect, shape, true, id));
            }
        }
        for (subject, effect, shape, by_dave, id) in made {
            let r = call(&w, &x, actor)
                .delete(&format!("{}/{id}", rules_uri(server)))
                .await;
            check(
                &r,
                may_remove(actor, subject, effect, shape, by_dave),
                StatusCode::NO_CONTENT,
                &format!(
                    "{actor:?} removes {effect} {shape:?} for {subject:?} (by dave: {by_dave})"
                ),
            );
        }
        // A rule that is gone, and a rule of another server, are not found for those who could remove them.
        let r = call(&w, &x, actor)
            .delete(&format!("{}/{}", rules_uri(server), Uuid::now_v7()))
            .await;
        check(
            &r,
            NotFound,
            StatusCode::NO_CONTENT,
            &format!("{actor:?} removes a missing rule"),
        );
    }
}

#[tokio::test]
async fn a_rule_of_another_server_is_not_found_and_the_remove_spec_holds() {
    let w = world().await;
    let x = cast(&w, "remove-matrix").await;
    let a = server(&w, &x, "remove-a").await;
    let b = server(&w, &x, "remove-b").await;
    let on_a = rule(
        &w,
        x.org.id,
        a,
        rule_body(&x, Subj::Everyone, "allow", Shape::All),
    )
    .await;
    as_in(&w, "olga", x.org.id)
        .delete(&format!("{}/{on_a}", rules_uri(b)))
        .await
        .expect(StatusCode::NOT_FOUND);
    // The spec, written out for the cases that matter most.
    #[rustfmt::skip]
    let spots = [
        (Connector, Subj::AgentDaves, "deny",    true,  Done),
        (Connector, Subj::AgentDaves, "approve", true,  Done),
        (Connector, Subj::AgentDaves, "deny",    false, Policy),
        (Connector, Subj::AgentDaves, "approve", false, Policy),
        (Connector, Subj::AgentDaves, "allow",   false, Done),
        (Member,    Subj::AgentDaves, "deny",    true,  Policy),
        (AdminOfP,  Subj::ProjectP,   "allow",   false, Done),
        (AdminOfP,  Subj::ProjectQ,   "allow",   false, NotFound),
        (Steward,   Subj::Group,      "deny",    false, Done),
        (AdminOfP,  Subj::Group,      "allow",   false, Policy),
    ];
    for (actor, subject, effect, by_dave, want) in spots {
        assert_eq!(
            may_remove(actor, subject, effect, Shape::All, by_dave),
            want,
            "{actor:?} {subject:?} {effect} {by_dave}"
        );
    }
}

/// A group's rule, which only a paid build adds through the API, written straight to the table.
async fn group_rule(w: &World, x: &Cast, server: Uuid, effect: &str, shape: Shape) -> Uuid {
    let (tools, risk, names): (&str, Option<&str>, Vec<&str>) = match shape {
        Shape::All => ("all", None, Vec::new()),
        Shape::Risk(r) => ("risk", Some(r), Vec::new()),
        Shape::Named(n) => ("named", None, n.to_vec()),
    };
    let mut c = w.pg.admin().await;
    sql::query_scalar(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, group_id, tools, risk_max, tool_names, effect) \
         VALUES ($1, $2, 'group', $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(x.org.id)
    .bind(server)
    .bind(x.group)
    .bind(tools)
    .bind(risk)
    .bind(names)
    .bind(effect)
    .fetch_one(&mut c)
    .await
    .unwrap()
}
