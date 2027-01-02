//! The list of what each route asks for, `authz.lock`, and the rule that a check names a permission, never a role.
//! No database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ls_control_plane::app;
use ls_control_plane::authz::Permission;
use ls_control_plane::authz::key_access::RULES;
use ls_control_plane::authz::routes::{FIELDS, Need, ROUTES, declared, need_of};

/// Where a role is read or compared on purpose. Anywhere else a check asks for a [`Permission`].
const ROLE_FILES: &[(&str, &str)] = &[
    ("auth.rs", "defines the roles and reads the caller's"),
    ("authz.rs", "says what each role holds"),
    (
        "api/members.rs",
        "compares two users' roles: who may manage whom",
    ),
    (
        "api/members/change.rs",
        "changes roles, and keeps a workspace's last owner",
    ),
    (
        "api/members/invites.rs",
        "the role an invite gives decides the permission it asks for",
    ),
    (
        "api/agent_control.rs",
        "an admin never blocks an owner's agents",
    ),
    (
        "api/permissions.rs",
        "tells the caller their role, gives no access",
    ),
    (
        "api/me_setup.rs",
        "picks the setup guide's steps, gives no access",
    ),
    (
        "api/hub_oauth.rs",
        "an app's areas are bounded by its user's role",
    ),
    (
        "hub_step_up.rs",
        "an app's areas are bounded by its user's role",
    ),
    (
        "new_workspace.rs",
        "invites a new workspace's first owner, checks nobody",
    ),
    (
        "mcp_endpoint.rs",
        "an app's areas are bounded by its user's role",
    ),
    (
        "project_access.rs",
        "hands the role to the project role source",
    ),
    (
        "notify/told.rs",
        "says in an email what a user's new role may do, gives no access",
    ),
    (
        "notify/catalog.rs",
        "writes sample emails, one for each role",
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every source file outside `authz`, by its path in `src`, without comments and unit tests.
fn sources() -> BTreeMap<String, String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let src = root().join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    files
        .into_iter()
        .map(|path| {
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
            let code: Vec<&str> = code
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect();
            (name, code.join("\n"))
        })
        .filter(|(name, _)| {
            let test = name.ends_with("_tests.rs")
                || name.ends_with("/tests.rs")
                || name.contains("/tests/");
            !name.starts_with("authz/") && !test
        })
        .collect()
}

#[test]
fn every_operation_says_once_what_it_asks_for() {
    let spec = app::openapi();
    let served: BTreeSet<String> = spec["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|item| item.as_object().unwrap().values())
        .filter_map(|op| op["operationId"].as_str().map(str::to_owned))
        .collect();
    let (listed, twice) = declared();
    assert!(twice.is_empty(), "listed twice in ROUTES: {twice:?}");
    let missing: Vec<_> = served
        .iter()
        .filter(|op| !listed.contains(op.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "add to ROUTES in src/authz/routes.rs, or nobody can call them: {missing:?}"
    );
    let gone: Vec<_> = listed.iter().filter(|op| !served.contains(**op)).collect();
    assert!(gone.is_empty(), "in ROUTES but not served: {gone:?}");
}

#[test]
fn internal_routes_and_no_others_are_for_services() {
    let spec = app::openapi();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for op in item.as_object().unwrap().values() {
            let Some(id) = op["operationId"].as_str() else {
                continue;
            };
            assert_eq!(
                path.starts_with("/internal/"),
                need_of(id) == Some(Need::Service),
                "{id}"
            );
        }
    }
}

#[test]
fn a_check_names_a_permission_not_a_role() {
    const ROLE_CHECKS: [&str; 3] = ["OrgRole::Owner", "OrgRole::Admin", "org.role"];
    let found: Vec<String> = sources()
        .into_iter()
        .filter(|(name, _)| !ROLE_FILES.iter().any(|(file, _)| file == name))
        .flat_map(|(name, code)| {
            ROLE_CHECKS
                .into_iter()
                .filter(|c| code.contains(c))
                .map(|c| format!("src/{name}: {c}"))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(
        found.is_empty(),
        "ask for a permission (src/authz.rs) instead of a role:\n{}",
        found.join("\n")
    );
}

/// What each permission opens: the routes that ask for it, and how many checks in each file name it.
fn lock() -> String {
    let sources = sources();
    let mut text = String::from(
        "# What each permission opens. Generated: UPDATE_AUTHZ_LOCK=1 cargo test -p ls-control-plane --test authz_routes\n\
         # A new line under a permission gives everyone who holds it something more.\n",
    );
    for p in Permission::ALL {
        let spec = p.spec();
        text.push_str(&format!("\n{} ({:?})\n", p.key(), spec.holder));
        for i in spec.includes {
            text.push_str(&format!("  includes {}\n", i.key()));
        }
        let mut routes: Vec<&str> = ROUTES
            .iter()
            .filter(|(need, _)| *need == Need::Permission(p))
            .flat_map(|(_, ops)| ops.iter().copied())
            .collect();
        routes.sort_unstable();
        for r in routes {
            text.push_str(&format!("  route {r}\n"));
        }
        for (_, schema, fields) in FIELDS.iter().filter(|(of, _, _)| *of == p) {
            text.push_str(&format!("  field {schema}: {}\n", fields.join(", ")));
        }
        let name = format!("{p:?}");
        for (file, code) in &sources {
            let n = code
                .split("Permission::")
                .skip(1)
                .filter(|rest| {
                    let end = rest.find(|c: char| !c.is_ascii_alphanumeric());
                    rest[..end.unwrap_or(rest.len())] == name
                })
                .count();
            if n > 0 {
                text.push_str(&format!("  check {file} {n}\n"));
            }
        }
    }
    text.push_str(
        "\n# What an API key may call, by what the key must have. `Agents` is a service account's with `manage_agents`; `SendOut` is given to no key yet.\n",
    );
    for (rule, ops) in RULES {
        text.push_str(&format!("\n{rule:?}\n"));
        let mut ops = ops.to_vec();
        ops.sort_unstable();
        for op in ops {
            text.push_str(&format!("  route {op}\n"));
        }
    }
    text
}

/// A key acts for a user in a workspace, so no rule is for a route that asks for less or for a service.
#[test]
fn every_rule_for_a_key_names_a_route_once() {
    let ops: Vec<&str> = RULES
        .iter()
        .flat_map(|(_, ops)| ops.iter().copied())
        .collect();
    let once: BTreeSet<&str> = ops.iter().copied().collect();
    assert_eq!(once.len(), ops.len(), "listed twice in RULES");
    for op in once {
        assert!(
            !matches!(
                need_of(op),
                None | Some(Need::Public | Need::Service | Need::SignedIn)
            ),
            "{op}: {:?}",
            need_of(op)
        );
    }
}

#[test]
fn the_lock_file_lists_what_each_permission_opens() {
    let path = root().join("authz.lock");
    let now = lock();
    if std::env::var_os("UPDATE_AUTHZ_LOCK").is_some_and(|v| v == "1") {
        std::fs::write(&path, &now).unwrap();
        return;
    }
    assert!(
        std::fs::read_to_string(&path).unwrap_or_default() == now,
        "what a permission opens changed. If that is intended, run: \
         UPDATE_AUTHZ_LOCK=1 cargo test -p ls-control-plane --test authz_routes"
    );
}

/// Fields that name an address or a device but take no permission to see, and why: they are not about a user or an
/// agent, or the only one who can read them is the user they are about.
const NOT_PERSONAL: &[(&str, &str, &str)] = &[
    (
        "ApiKey",
        "last_used_ip",
        "a user's own keys; everyone's only with `api_keys.manage`",
    ),
    (
        "CertificateNames",
        "ip",
        "the addresses a certificate is for",
    ),
    ("Device", "ip", "a user's own devices, read by that user"),
    (
        "Device",
        "location",
        "a user's own devices, read by that user",
    ),
];

/// An answer that gains an address or a User-Agent says who may see it, in [`FIELDS`]. The tests of each route check
/// that the handler leaves the fields out.
#[test]
fn a_field_with_an_address_says_who_sees_it() {
    let spec = app::openapi();
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    for (p, schema, fields) in FIELDS {
        for f in *fields {
            assert!(
                !schemas[*schema]["properties"][*f].is_null(),
                "{} lists {schema}.{f}, which no answer has",
                p.key()
            );
        }
    }
    // What a public route may answer: every schema its responses reach.
    fn refs(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                if let Some(r) = m.get("$ref").and_then(|r| r.as_str()) {
                    out.push(r.rsplit('/').next().unwrap().to_owned());
                }
                m.values().for_each(|x| refs(x, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
            _ => {}
        }
    }
    let mut todo = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        if !path.starts_with("/internal/") {
            for op in item.as_object().unwrap().values() {
                refs(&op["responses"], &mut todo);
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut open = Vec::new();
    while let Some(name) = todo.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let schema = &schemas[&name];
        refs(schema, &mut todo);
        for field in schema["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(f, _)| f)
        {
            let personal = field.split('_').any(|w| w == "ip" || w == "location")
                || field.ends_with("user_agent");
            let listed = FIELDS
                .iter()
                .any(|(_, s, fields)| *s == name && fields.contains(&field.as_str()));
            let exempt = NOT_PERSONAL
                .iter()
                .any(|(s, f, _)| *s == name && f == field);
            if personal && !listed && !exempt {
                open.push(format!("{name}.{field}"));
            }
        }
    }
    assert!(
        open.is_empty(),
        "add to FIELDS in src/authz/routes.rs: {open:?}"
    );
}

/// A permission nothing asks for would be offered to people and do nothing.
#[test]
fn every_permission_is_checked_somewhere() {
    let lock = lock();
    let (permissions, _) = lock.split_once("\n# What an API key").unwrap();
    for section in permissions.split("\n\n").skip(1) {
        assert!(section.contains("  check "), "nothing asks for {section}");
    }
}
