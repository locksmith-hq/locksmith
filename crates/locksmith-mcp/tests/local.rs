//! `locksmith-mcp`'s local tools against a daemon that records what it is asked and gives scripted answers, driven
//! over stdio through the real binary: what an agent's arguments become, and what of an answer the agent sees.
#![cfg(unix)]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ls_ipc::{
    DefaultListener, ErrorCode, Frame, IssuedToken, Listener, Request, Response, read_frame,
    write_frame,
};
use serde_json::{Value, json};

/// A project folder (with a binding above the folder the agent works in) and the daemon's folder.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("lsmcp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("repo/src")).unwrap();
        std::fs::create_dir_all(p.join("run")).unwrap();
        std::fs::write(p.join("repo/.locksmith.toml"), "project = \"shop\"\n").unwrap();
        Home(p)
    }

    /// Answer one request per connection with the next of `answers`; joins to the requests received.
    fn daemon(&self, answers: Vec<Response>) -> std::thread::JoinHandle<Vec<Request>> {
        let l = <DefaultListener as Listener>::bind(&self.0.join("run").join(ls_ipc::SOCKET_FILE));
        let l = l.unwrap();
        std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let mut s = Listener::accept(&l).unwrap();
                let Some(Frame::Msg(req)) = read_frame::<Request>(&mut s).unwrap() else {
                    panic!("no request");
                };
                asked.push(req);
                write_frame(&mut s, &answer).unwrap();
            }
            asked
        })
    }

    fn mcp(&self, input: &str) -> Vec<Value> {
        let mut c = Command::new(env!("CARGO_BIN_EXE_locksmith-mcp"))
            .current_dir(self.0.join("repo/src"))
            .env("LOCKSMITH_HOME", &self.0)
            .env("LOCKSMITH_RUNTIME_DIR", self.0.join("run"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
        out.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// (isError, text) of each tool call, in order.
    fn call(&self, calls: &[(&str, Value)]) -> Vec<(bool, String)> {
        let input: String = calls
            .iter()
            .map(|(name, args)| {
                let m = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": name, "arguments": args}});
                format!("{m}\n")
            })
            .collect();
        self.mcp(&input)
            .iter()
            .map(|r| {
                let r = &r["result"];
                let text = r["content"][0]["text"].as_str().unwrap().to_owned();
                (r["isError"].as_bool().unwrap(), text)
            })
            .collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_token_is_asked_for_with_the_repositorys_binding_and_named_with_its_hosts() {
    let home = Home::new("token");
    let daemon = home.daemon(vec![Response::HttpToken(Box::new(IssuedToken {
        token: "lsk_opaque".into(),
        key: "STRIPE".into(),
        hosts: vec!["api.stripe.com".into()],
        placement: "bearer".into(),
        lease: "s1".into(),
        base_url: Some("http://127.0.0.1:4000".into()),
    }))]);
    let args = json!({"key": "STRIPE", "provider": "stripe", "hosts": ["api.stripe.com", 7]});
    let got = home.call(&[("locksmith_issue_token", args)]);
    let v: Value = serde_json::from_str(&got[0].1).unwrap();
    assert!(!got[0].0);
    assert_eq!(v["token"], "lsk_opaque");
    assert_eq!(v["hosts"], json!(["api.stripe.com"]));
    let asked = daemon.join().unwrap();
    let Request::TokenIssue {
        key,
        provider,
        hosts,
        placement,
        binding,
    } = &asked[0]
    else {
        panic!("another request");
    };
    assert_eq!(
        (key.as_str(), provider.as_deref()),
        ("STRIPE", Some("stripe"))
    );
    assert_eq!(
        hosts,
        &["api.stripe.com"],
        "what is not a host name is left out"
    );
    assert_eq!(placement, &None);
    assert_eq!(binding.as_deref(), Some(&b"project = \"shop\"\n"[..]));
}

#[test]
fn a_session_is_started_as_asked_with_no_passphrase_and_an_empty_name_is_no_name() {
    let home = Home::new("session");
    let daemon = home.daemon(vec![
        Response::Session {
            id: "s1".into(),
            expires_at: 99,
        },
        Response::Error {
            code: ErrorCode::Denied,
            message: "agent_policy: env 'shop/prod' is not in the agent policy".into(),
        },
    ]);
    let args = |env: &str, agent: &str| {
        json!({"project": "shop", "env": env, "scopes": ["http"], "ttl_secs": 60,
               "agent": agent, "model": ""})
    };
    let got = home.call(&[
        ("locksmith_start_session", args("dev", "claude-code")),
        ("locksmith_start_session", args("prod", "")),
    ]);
    let v: Value = serde_json::from_str(&got[0].1).unwrap();
    assert_eq!(v, json!({"session": "s1", "expires_at": 99}));
    // The daemon's refusal reaches the agent as it is, as an error.
    assert!(got[1].0 && got[1].1.starts_with("agent_policy:"), "{got:?}");
    let names: Vec<_> = daemon
        .join()
        .unwrap()
        .into_iter()
        .map(|r| match r {
            Request::AgentSessionStart {
                project,
                env,
                scopes,
                ttl_secs,
                agent,
                model,
                ..
            } => {
                assert_eq!((project.as_str(), ttl_secs), ("shop", 60));
                assert_eq!(scopes, ["http"]);
                (env, agent, model)
            }
            _ => panic!("another request"),
        })
        .collect();
    assert_eq!(names[0], ("dev".into(), Some("claude-code".into()), None));
    assert_eq!(names[1], ("prod".into(), None, None));
}

#[test]
fn keys_and_status_are_names_only_and_an_odd_answer_is_an_error() {
    let home = Home::new("keys");
    let daemon = home.daemon(vec![
        Response::Keys {
            keys: vec!["STRIPE".into()],
        },
        Response::Status {
            locked: true,
            leases: vec![],
        },
        Response::Ok,
    ]);
    let none = json!({});
    let got = home.call(&[
        ("locksmith_list_keys", none.clone()),
        ("locksmith_status", none.clone()),
        ("locksmith_status", none.clone()),
        ("no_such_tool", none),
    ]);
    assert_eq!(got[0], (false, r#"{"keys":["STRIPE"]}"#.into()));
    assert_eq!(got[1], (false, r#"{"locked":true,"sessions":[]}"#.into()));
    assert_eq!(got[2], (true, "unexpected daemon response".into()));
    assert_eq!(got[3], (true, "unknown tool no_such_tool".into()));
    assert_eq!(daemon.join().unwrap().len(), 3);
}

#[test]
fn the_binding_is_a_resource_and_nothing_else_can_be_read() {
    let home = Home::new("resource");
    let ask = |id: u64, method: &str, params: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
    };
    let input = [
        "not json".to_owned(),
        ask(1, "resources/list", json!({})),
        ask(
            2,
            "resources/read",
            json!({"uri": "locksmith://project/binding"}),
        ),
        ask(3, "resources/read", json!({"uri": "file:///etc/passwd"})),
        ask(4, "ping", json!({})),
        ask(5, "prompts/list", json!({})),
        String::new(),
    ]
    .join("\n");
    let r = home.mcp(&input);
    assert_eq!(r.len(), 5, "a line that is not JSON gets no answer");
    assert_eq!(
        r[0]["result"]["resources"][0]["uri"],
        "locksmith://project/binding"
    );
    assert_eq!(
        r[1]["result"]["contents"][0]["text"],
        "project = \"shop\"\n"
    );
    assert_eq!(r[2]["error"]["code"], -32002);
    assert_eq!(r[3]["result"], json!({}));
    assert_eq!(r[4]["error"]["code"], -32601);
}

#[test]
fn the_search_for_a_binding_stops_at_the_repository() {
    let home = Home::new("root");
    // The folder above the repository has one: it belongs to someone else's project.
    std::fs::rename(
        home.0.join("repo/.locksmith.toml"),
        home.0.join(".locksmith.toml"),
    )
    .unwrap();
    std::fs::create_dir(home.0.join("repo/.git")).unwrap();
    let m = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
                   "params": {"uri": "locksmith://project/binding"}});
    let r = home.mcp(&format!("{m}\n"));
    assert_eq!(r[0]["result"]["contents"][0]["text"], "");
}
