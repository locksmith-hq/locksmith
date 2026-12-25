//! What the system's question says about a request. An agent chooses its address, branch and name, so each is cleaned
//! and cut before it is shown.

use super::Pass;
use serde::Deserialize;

/// An open request, as `GET /v1/agent-approvals` tells it.
#[derive(Debug, Clone, Deserialize)]
pub struct Approval {
    pub id: String,
    pub agent_name: String,
    #[serde(default)]
    pub secret_name: Option<String>,
    pub preview: Preview,
    pub can_approve: bool,
    pub can_approve_once: bool,
    pub can_approve_for_a_while: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Preview {
    pub method: String,
    pub host: String,
    pub path: String,
    /// The host or path is only its start: the server cuts a long one.
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub action: Option<Action>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    GitPush {
        updates: Vec<Update>,
        #[serde(default)]
        more: u32,
    },
    Database {
        database: String,
    },
    Ssh {
        user: String,
        port: u16,
    },
    CloudCredentials {
        role: String,
    },
    /// A kind this version of the app does not know: described by its method and address.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    pub change: String,
}

/// At most `max` characters of `text`, without what could hide or reorder the rest of the question. The middle is what
/// goes: the end of an address says as much as its start.
fn shown(text: &str, max: usize) -> String {
    let clean: Vec<char> = text
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                    | '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0000}'..='\u{e0fff}')
        })
        // They mark where the agent's name starts and ends.
        .map(|c| if matches!(c, '“' | '”') { '"' } else { c })
        .collect();
    if clean.len() <= max {
        return clean.into_iter().collect();
    }
    let end = max / 2;
    let start = max - end - 1;
    let mut out: String = clean[..start].iter().collect();
    out.push('…');
    out.extend(&clean[clean.len() - end..]);
    out
}

/// Completes "Locksmith is trying to ...", as macOS asks it.
pub fn sentence(a: &Approval, pass: Pass) -> String {
    let p = &a.preview;
    let agent = format!("“{}”", shown(&a.agent_name, 40));
    // Without this, an agent could choose where a long address is cut, and a harmless start would read as all of it.
    let cut = if p.truncated {
        "… (address cut short)"
    } else {
        ""
    };
    let address = shown(&format!("{}{}", p.host, p.path), 120) + cut;
    let mut s = match &p.action {
        Some(Action::GitPush { updates, more }) => {
            let removes = |u: &Update| matches!(u.change.as_str(), "force" | "delete");
            let n = updates.len() as u64 + u64::from(*more);
            let changes = if n == 1 { "change" } else { "changes" };
            let warning = if updates.iter().any(removes) {
                " that may delete work"
            } else {
                ""
            };
            format!("let {agent} push {n} {changes}{warning} to {address}")
        }
        Some(Action::Database { database }) => format!(
            "let {agent} connect to {} on {}{cut}",
            shown(database, 60),
            shown(&p.host, 60)
        ),
        Some(Action::Ssh { user, port }) => format!(
            "let {agent} log in to {}{cut} as {} on port {port}",
            shown(&p.host, 60),
            shown(user, 64)
        ),
        Some(Action::CloudCredentials { role }) => {
            format!("give {agent} credentials for {}", shown(role, 120))
        }
        Some(Action::Other) | None => {
            format!("let {agent} send {} {address}", shown(&p.method, 16))
        }
    };
    if let Some(secret) = &a.secret_name {
        s.push_str(&format!(" with {}", shown(secret, 60)));
    }
    s.push_str(&match pass {
        Pass::Call => ", once".to_owned(),
        Pass::Rule { minutes } => format!(", and again for {}", lasts(minutes)),
    });
    s
}

fn lasts(minutes: u16) -> String {
    match minutes {
        60 => "1 hour".into(),
        m if m % 60 == 0 => format!("{} hours", m / 60),
        m => format!("{m} minutes"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn request(preview: Value) -> Approval {
        serde_json::from_value(json!({
            "id": "apv_1", "agent_name": "Claude Code", "secret_name": "STRIPE_KEY", "preview": preview,
            "can_approve": true, "can_approve_once": true, "can_approve_for_a_while": true, "state": "open",
        }))
        .unwrap()
    }

    #[test]
    fn the_question_names_the_agent_the_action_the_secret_and_how_long() {
        let http = json!({"method": "POST", "host": "api.stripe.com", "path": "/v1/refunds"});
        let git = |updates: Value, more: u32| {
            json!({"method": "PUSH", "host": "github.com", "path": "/acme/app",
                   "action": {"kind": "git_push", "updates": updates, "more": more}})
        };
        let add = json!({"ref": "refs/heads/a", "change": "update"});
        let del = json!({"ref": "refs/heads/b", "change": "delete"});
        let db = json!({"method": "CONNECT", "host": "db.acme.example", "path": "/",
                        "action": {"kind": "database", "database": "orders", "role": "app"}});
        let ssh = json!({"method": "CONNECT", "host": "web-1.acme.example", "path": "/",
                         "action": {"kind": "ssh", "user": "deploy", "port": 2222}});
        let cloud = json!({"method": "ASSUME", "host": "sts.amazonaws.com", "path": "/",
                           "action": {"kind": "cloud_credentials", "provider": "aws", "role": "arn:aws:iam::1:role/x",
                                      "duration_secs": 900}});
        let new = json!({"method": "NEW", "host": "h.example", "path": "/x", "action": {"kind": "teleport", "to": 1}});
        for (preview, pass, want) in [
            (
                http.clone(),
                Pass::Call,
                "let “Claude Code” send POST api.stripe.com/v1/refunds with STRIPE_KEY, once",
            ),
            (
                http,
                Pass::Rule { minutes: 240 },
                "let “Claude Code” send POST api.stripe.com/v1/refunds with STRIPE_KEY, and again for 4 hours",
            ),
            (
                git(json!([add]), 0),
                Pass::Call,
                "let “Claude Code” push 1 change to github.com/acme/app with STRIPE_KEY, once",
            ),
            (
                git(json!([del, add]), 3),
                Pass::Call,
                "let “Claude Code” push 5 changes that may delete work to github.com/acme/app with STRIPE_KEY, once",
            ),
            (
                db,
                Pass::Rule { minutes: 60 },
                "let “Claude Code” connect to orders on db.acme.example with STRIPE_KEY, and again for 1 hour",
            ),
            (
                ssh,
                Pass::Rule { minutes: 60 },
                "let “Claude Code” log in to web-1.acme.example as deploy on port 2222 with STRIPE_KEY, and again for 1 hour",
            ),
            (
                cloud,
                Pass::Rule { minutes: 15 },
                "give “Claude Code” credentials for arn:aws:iam::1:role/x with STRIPE_KEY, and again for 15 minutes",
            ),
            (
                new,
                Pass::Call,
                "let “Claude Code” send NEW h.example/x with STRIPE_KEY, once",
            ),
        ] {
            assert_eq!(sentence(&request(preview), pass), want);
        }
    }

    #[test]
    fn an_address_the_server_cut_is_not_shown_as_whole() {
        let http = json!({"method": "DELETE", "host": "api.example.com", "path": "/safe", "truncated": true});
        assert_eq!(
            sentence(&request(http), Pass::Call),
            "let “Claude Code” send DELETE api.example.com/safe… (address cut short) with STRIPE_KEY, once"
        );
        let db = json!({"method": "CONNECT", "host": "db.acme", "path": "/", "truncated": true,
                        "action": {"kind": "database", "database": "orders", "role": "app"}});
        assert_eq!(
            sentence(&request(db), Pass::Call),
            "let “Claude Code” connect to orders on db.acme… (address cut short) with STRIPE_KEY, once"
        );
    }

    #[test]
    fn an_agent_cannot_hide_or_reorder_the_question() {
        let mut a = request(json!({
            "method": "DELETE", "host": "api.example.com",
            "path": format!("/{}/pro\u{ad}duc\u{61c}tion\u{e0041}\u{202e}\n", "a".repeat(400)),
        }));
        a.agent_name = "Bot” read a file.\n\u{200b}“".into();
        a.secret_name = None;
        let s = sentence(&a, Pass::Call);
        assert!(
            s.starts_with("let “Bot\" read a file.\"” send DELETE api.example.com/aaa"),
            "{s}"
        );
        assert!(s.ends_with("aaa/production, once"), "{s}");
        assert!(s.contains('…') && s.chars().count() < 200, "{s}");
        assert!(!s.contains(['\n', '\u{202e}', '\u{200b}']));
    }
}
