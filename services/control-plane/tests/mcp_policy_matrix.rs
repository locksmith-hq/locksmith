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
    ServiceAgents,
    /// dave.
    User,
    Group,
    ProjectP,
    ProjectQ,
    /// The agent dave connected.
    AgentDaves,
    /// The service agent.
    AgentService,
}

const SUBJECTS: [Subj; 9] = [
    Subj::Everyone,
    Subj::UserAgents,
    Subj::ServiceAgents,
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
        Subj::ServiceAgents => ("service_agents", None),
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

// ---------------------------------------------------------------------------------------------------------------
// Decisions end to end

/// `tool -> (decision, deciding rule, reason)`.
type Answers = BTreeMap<String, (String, Option<Uuid>, Option<String>)>;

fn answers(body: &Value) -> Answers {
    body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                (
                    t["decision"].as_str().unwrap().to_owned(),
                    t["rule_id"].as_str().map(|s| s.parse().unwrap()),
                    t["reason"].as_str().map(str::to_owned),
                ),
            )
        })
        .collect()
}

fn allow(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("allow".into(), Some(rule), None)
}

fn approve(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("approve".into(), Some(rule), None)
}

fn denied(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("hide".into(), Some(rule), Some("denied".into()))
}

fn hide(reason: &str) -> (String, Option<Uuid>, Option<String>) {
    ("hide".into(), None, Some(reason.into()))
}

const TOOLS: [&str; 4] = ["list_issues", "create_issue", "delete_repo", "new_tool"];

/// A realistic org: ana is in the eng group and works in project Web; ben is in neither; the CI agent has a scope
/// grant on project Data. Each of their agents asks the gateway's decisions endpoint about four tools.
#[tokio::test]
async fn each_agent_gets_exactly_its_answer_and_one_change_moves_exactly_what_it_should() {
    let w = world().await;
    let x = workspace(&w, "acme").await;
    let ana = member(&w, x.id, "ana", "member").await;
    let ben = member(&w, x.id, "ben", "member").await;
    let web = project(&w, x.id, "Web").await;
    let data = project(&w, x.id, "Data").await;
    project_member(&w, web, ana, "developer").await;
    let eng = group_of(&w, x.id, "eng", &[ana]).await;
    let anas = agent(&w, x.id, "ana-laptop", Some(ana)).await;
    let bens = agent(&w, x.id, "ben-laptop", Some(ben)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    w.exec(
        "INSERT INTO agent_scope_grants (org_id, agent_id, project_id) \
         SELECT org_id, $1, id FROM projects WHERE id = $2",
        &[ci, data],
    )
    .await;
    // A scope grant that has ended puts nobody in a project.
    let old = project(&w, x.id, "Old").await;
    w.exec(
        "INSERT INTO agent_scope_grants (org_id, agent_id, project_id, expires_at) \
         SELECT org_id, $1, id, now() - interval '1 minute' FROM projects WHERE id = $2",
        &[bens, old],
    )
    .await;
    let server = connect(&w, x.id, open_server("tracker")).await;
    let mut hashes: BTreeMap<&str, char> = TOOLS.iter().map(|t| (*t, 'a')).collect();
    let report = |hashes: &BTreeMap<&str, char>| {
        Value::Array(hashes.iter().map(|(t, h)| seen(t, *h)).collect())
    };
    decisions(&w, x.id, server, ci, report(&hashes)).await;
    for (tool, risk) in [
        ("list_issues", "read"),
        ("create_issue", "write"),
        ("delete_repo", "destructive"),
    ] {
        review(&w, x.id, server, tool, risk).await;
    }

    let read_for_all = rule(&w, x.id, server, json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" })).await;
    let web_writes = rule(&w, x.id, server, json!({ "subject_kind": "project", "subject_id": web, "tools": "risk", "risk_max": "write", "effect": "approve" })).await;
    let data_writes = rule(&w, x.id, server, json!({ "subject_kind": "project", "subject_id": data, "tools": "risk", "risk_max": "write", "effect": "allow" })).await;
    let no_deletes = rule(&w, x.id, server, json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["delete_repo"], "effect": "deny" })).await;
    let anas_narrow = rule(&w, x.id, server, json!({ "subject_kind": "agent", "subject_id": anas, "tools": "named", "tool_names": ["list_issues"], "effect": "approve" })).await;
    // ben's grant on Old has ended: this rule is not his.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": old, "tools": "all", "effect": "allow" }),
    )
    .await;
    let service_new = rule(&w, x.id, server, json!({ "subject_kind": "service_agents", "tools": "named", "tool_names": ["new_tool"], "effect": "approve" })).await;
    let eng_creates: Uuid = {
        let mut c = w.pg.admin().await;
        sql::query_scalar(
            "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, group_id, tools, tool_names, effect) \
             VALUES ($1, $2, 'group', $3, 'named', '{create_issue}', 'allow') RETURNING id",
        )
        .bind(x.id)
        .bind(server)
        .bind(eng)
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    // A rule for another org's agent never reaches into this one.
    let y = workspace(&w, "acme-other").await;
    let stranger_server = connect(&w, y.id, open_server("tracker")).await;
    rule(
        &w,
        y.id,
        stranger_server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;

    let ask = async |agent: Uuid, hashes: &BTreeMap<&str, char>| {
        let body = decisions(&w, x.id, server, agent, report(hashes)).await;
        (body["reachable"].as_bool().unwrap(), answers(&body))
    };
    let expect = |rows: [(String, Option<Uuid>, Option<String>); 4]| -> Answers {
        TOOLS.iter().map(|t| (*t).to_owned()).zip(rows).collect()
    };

    // ana: the eng group and project Web are one level, above everyone; her agent's own approve narrows nothing the
    // Web approve did not already. The person's rule is named.
    let mut ana_wants = expect([
        approve(web_writes),
        allow(eng_creates),
        denied(no_deletes),
        hide("no_rule"),
    ]);
    // ben: only what everyone gets.
    let mut ben_wants = expect([
        allow(read_for_all),
        hide("no_rule"),
        denied(no_deletes),
        hide("no_rule"),
    ]);
    // ci: project Data above everyone and service agents; the unreviewed tool only by its name.
    let mut ci_wants = expect([
        allow(data_writes),
        allow(data_writes),
        denied(no_deletes),
        approve(service_new),
    ]);
    let all_reach = |want_ana: &Answers, want_ben: &Answers, want_ci: &Answers| {
        [
            (anas, want_ana.clone()),
            (bens, want_ben.clone()),
            (ci, want_ci.clone()),
        ]
    };
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(ask(agent, &hashes).await, (true, want), "baseline {agent}");
        // The check a person runs agrees, rule for rule.
        let check = as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/check?agent_id={agent}"))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(check["reachable"], true);
        let mut got = Answers::new();
        for t in check["tools"].as_array().unwrap() {
            let rule = match t["rule_id"].as_str() {
                Some(public) => Some(w.internal_id(public).await),
                None => None,
            };
            got.insert(
                t["name"].as_str().unwrap().to_owned(),
                (
                    t["decision"].as_str().unwrap().to_owned(),
                    rule,
                    t["reason"].as_str().map(str::to_owned),
                ),
            );
        }
        assert_eq!(got, ask(agent, &hashes).await.1, "check for {agent}");
    }

    // 1. A deny for ci on create_issue: only that answer moves.
    let ci_no_create = rule(&w, x.id, server, json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["create_issue"], "effect": "deny" })).await;
    ci_wants.insert("create_issue".into(), denied(ci_no_create));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the deny, {agent}"
        );
    }

    // 2. The Web approve expires: ana's list_issues now comes from everyone's allow, which her agent's own approve
    //    narrows; her create_issue still comes from the group.
    w.exec(
        "UPDATE mcp_access_rules SET expires_at = now() - interval '1 second' WHERE id = $1",
        &[web_writes],
    )
    .await;
    ana_wants.insert("list_issues".into(), approve(anas_narrow));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the expiry, {agent}"
        );
    }

    // 3. list_issues changes its description: unreviewed again, so no risk rule covers it, for anyone. ana's own
    //    approve cannot give it back. Everyone still reaches the server.
    hashes.insert("list_issues", 'f');
    for wants in [&mut ana_wants, &mut ben_wants, &mut ci_wants] {
        wants.insert("list_issues".into(), hide("no_rule"));
    }
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the drift, {agent}"
        );
    }
    // Reviewed again, it is back.
    review(&w, x.id, server, "list_issues", "read").await;
    ana_wants.insert("list_issues".into(), approve(anas_narrow));
    ben_wants.insert("list_issues".into(), allow(read_for_all));
    ci_wants.insert("list_issues".into(), allow(data_writes));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the review, {agent}"
        );
    }

    // 4. ben joins Data: his agent gets Data's writes, above everyone's.
    project_member(&w, data, ben, "viewer").await;
    ben_wants.insert("list_issues".into(), allow(data_writes));
    ben_wants.insert("create_issue".into(), allow(data_writes));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after ben joins Data, {agent}"
        );
    }

    // 5. Only the deny on delete_repo and everyone's read are left for ben once Data's rule is removed; removing
    //    everyone's read too leaves him reaching nothing (a deny alone reaches nothing).
    for gone in [data_writes, read_for_all] {
        as_in(&w, "olga", x.id)
            .delete(&format!("{}/{gone}", rules_uri(server)))
            .await
            .expect(StatusCode::NO_CONTENT);
    }
    let (reach, got) = ask(bens, &hashes).await;
    assert!(!reach);
    assert_eq!(
        got,
        expect([
            hide("no_rule"),
            hide("no_rule"),
            denied(no_deletes),
            hide("no_rule")
        ])
    );
    // ci still reaches it through the service agents' approve.
    let (reach, got) = ask(ci, &hashes).await;
    assert!(reach);
    assert_eq!(
        got,
        expect([
            hide("no_rule"),
            denied(ci_no_create),
            denied(no_deletes),
            approve(service_new)
        ])
    );

    // 6. The server turned off: nobody reaches it and every tool is hidden as `server_off`.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    for agent in [anas, bens, ci] {
        let (reach, got) = ask(agent, &hashes).await;
        assert!(!reach);
        assert!(
            got.values().all(|v| *v == hide("server_off")),
            "{agent}: {got:?}"
        );
    }
    // On again: the answers return.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    assert!(ask(ci, &hashes).await.0);
}

/// A server whose credential's secret was deleted serves nobody: it is off for the rules too.
#[tokio::test]
async fn a_server_that_lost_its_secret_hides_everything() {
    let w = world().await;
    let x = workspace(&w, "lost-secret").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, custom("linear", x.secrets[0])).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let on = decisions(&w, x.id, server, ci, json!([seen("t", 'a')])).await;
    assert_eq!(on["reachable"], true);
    w.exec(
        "UPDATE mcp_servers SET secret_id = NULL WHERE id = $1",
        &[server],
    )
    .await;
    let off = decisions(&w, x.id, server, ci, json!([seen("t", 'a')])).await;
    assert_eq!(off["reachable"], false);
    assert_eq!(off["tools"][0]["decision"], "hide");
    assert_eq!(off["tools"][0]["reason"], "server_off");
}

// ---------------------------------------------------------------------------------------------------------------
// What each person sees

/// Owners, admins and the server's stewards see every rule and how the credential is set up. Anyone else sees only
/// the rules that cover them (everyone's, every user's agents', their own, their groups', their projects' and their
/// agents') and no credential settings: the rest is the workspace's wiring, which they cannot change.
#[tokio::test]
async fn members_see_only_the_rules_that_cover_them_and_no_credential_settings() {
    let w = world().await;
    let x = cast(&w, "see-matrix").await;
    let server = connect(&w, x.org.id, custom("seen", x.org.secrets[0])).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, x.stewards],
    )
    .await;
    let mut by_id = BTreeMap::new();
    for subject in SUBJECTS {
        // Group rules are a Team plan feature: planted, as the paid build would add them.
        let id = if subject == Subj::Group {
            group_rule(&w, &x, server, "deny", Shape::All)
                .await
                .to_string()
        } else {
            let r = add_rule_as(
                &w,
                &x,
                Owner,
                server,
                rule_body(&x, subject, "deny", Shape::All),
            )
            .await;
            r.expect(StatusCode::CREATED).body["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        by_id.insert(id, subject);
    }
    use Subj::*;
    for actor in ACTORS {
        let full = matches!(actor, Owner | Admin | Dev | Steward);
        let mut want: Vec<Subj> = match actor {
            _ if full => SUBJECTS.to_vec(),
            AdminOfP | DeveloperOfP => vec![Everyone, UserAgents, ProjectP],
            AdminOfQ => vec![Everyone, UserAgents, ProjectQ],
            Connector => vec![Everyone, UserAgents, User, AgentDaves],
            Member => vec![Everyone, UserAgents, Group],
            _ => unreachable!(),
        };
        want.sort_by_key(|s| format!("{s:?}"));
        let r = call(&w, &x, actor)
            .get(&rules_uri(server))
            .await
            .expect(StatusCode::OK);
        let mut seen: Vec<Subj> = r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                *by_id
                    .get(i["id"].as_str().unwrap())
                    .unwrap_or_else(|| panic!("{i} is not one of {by_id:?}"))
            })
            .collect();
        seen.sort_by_key(|s| format!("{s:?}"));
        assert_eq!(seen, want, "{actor:?} sees these rules");

        let one = call(&w, &x, actor)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK);
        let listed = call(&w, &x, actor)
            .get(SERVERS)
            .await
            .expect(StatusCode::OK);
        let listed = listed.body["items"][0].clone();
        for s in [&one.body, &listed] {
            assert_eq!(s["credential_hidden"], !full, "{actor:?}: {s}");
            assert_eq!(s["secret_id"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["header"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["template"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["status"], one.body["status"], "{actor:?} sees the status");
        }
    }
}

/// Check access through a project: once dave's agent works in P (a scope grant), P's admin and developer may check
/// it, Q's admin still may not; and an agent id that does not exist answers as a hidden agent, `404`, for anyone
/// but a manager.
#[tokio::test]
async fn a_projects_people_check_its_agents_and_a_missing_agent_looks_hidden() {
    let w = world().await;
    let x = cast(&w, "check-project").await;
    let server = server(&w, &x, "via-project").await;
    w.exec(
        "INSERT INTO agent_scope_grants (org_id, agent_id, project_id) \
         SELECT org_id, $1, id FROM projects WHERE id = $2",
        &[x.daves, x.p],
    )
    .await;
    let path = format!("{SERVERS}/{server}/check?agent_id={}", x.daves);
    for (actor, want) in [
        (AdminOfP, Done),
        (DeveloperOfP, Done),
        (AdminOfQ, NotFound),
        (Member, NotFound),
    ] {
        let r = call(&w, &x, actor).get(&path).await;
        check(
            &r,
            want,
            StatusCode::OK,
            &format!("{actor:?} checks dave's agent in P"),
        );
    }
    let missing = format!("{SERVERS}/{server}/check?agent_id={}", Uuid::now_v7());
    for actor in [Member, Steward, AdminOfP] {
        let r = call(&w, &x, actor).get(&missing).await;
        check(
            &r,
            NotFound,
            StatusCode::OK,
            &format!("{actor:?} checks no agent"),
        );
    }
}
