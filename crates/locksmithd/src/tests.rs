use super::*;
use crate::agent_session::agent_session_start;
use ls_ipc::Passphrase;

fn every_request() -> Vec<Request> {
    let s = || String::from("x");
    let pw = || Passphrase::new(b"pw".to_vec());
    vec![
        Request::Ping,
        Request::Unlock { passphrase: pw() },
        Request::Lock,
        Request::SessionStart {
            passphrase: pw(),
            ttl_secs: 1,
            project: s(),
            env: s(),
            scopes: vec![],
            command: s(),
            binding: None,
        },
        Request::AgentSessionStart {
            project: s(),
            env: s(),
            scopes: vec![],
            ttl_secs: 1,
            command: s(),
            binding: None,
            agent: None,
            model: None,
        },
        Request::SessionEnd,
        Request::Status,
        Request::Revoke { id: None },
        Request::Run(ls_ipc::RunSpec {
            project: None,
            env: None,
            keys: vec![],
            all_keys: false,
            binding: None,
            cmd: vec![],
            cwd: "/".into(),
            environ: vec![],
            gh: None,
            aws: None,
            aws_contained: false,
        }),
        Request::Signal { sig: 2 },
        Request::AuditList { limit: 1 },
        Request::AuditVerify,
        Request::ScanText { text: s() },
        Request::ScanPath { path: "/x".into() },
        Request::GitCredential {
            host: s(),
            repo: s(),
            binding: None,
            remotes: vec![],
        },
        Request::GitInfo,
        Request::DbConnect {
            name: s(),
            binding: None,
        },
        Request::KeyNames {
            project: s(),
            env: s(),
        },
        Request::TokenIssue {
            key: s(),
            provider: None,
            hosts: vec![],
            placement: None,
            binding: None,
        },
        Request::LeaseKeys,
        Request::TokenList,
        Request::TokenRevoke { token: None },
        Request::HttpInfo,
        Request::AwsInfo,
        Request::HookAudit {
            agent: s(),
            event: s(),
            decision: s(),
            rule: s(),
            target: s(),
        },
    ]
}

/// Exhaustive: a new request variant fails to compile here until it is classified.
fn name(r: &Request) -> &'static str {
    match r {
        Request::Ping => "Ping",
        Request::Unlock { .. } => "Unlock",
        Request::Lock => "Lock",
        Request::SessionStart { .. } => "SessionStart",
        Request::AgentSessionStart { .. } => "AgentSessionStart",
        Request::SessionEnd => "SessionEnd",
        Request::Status => "Status",
        Request::Revoke { .. } => "Revoke",
        Request::Run(_) => "Run",
        Request::Signal { .. } => "Signal",
        Request::AuditList { .. } => "AuditList",
        Request::AuditVerify => "AuditVerify",
        Request::ScanText { .. } => "ScanText",
        Request::ScanPath { .. } => "ScanPath",
        Request::GitCredential { .. } => "GitCredential",
        Request::GitInfo => "GitInfo",
        Request::DbConnect { .. } => "DbConnect",
        Request::KeyNames { .. } => "KeyNames",
        Request::LeaseKeys => "LeaseKeys",
        Request::TokenIssue { .. } => "TokenIssue",
        Request::TokenList => "TokenList",
        Request::TokenRevoke { .. } => "TokenRevoke",
        Request::HttpInfo => "HttpInfo",
        Request::AwsInfo => "AwsInfo",
        Request::HookAudit { .. } => "HookAudit",
    }
}

#[test]
fn role_allowlists() {
    for r in every_request() {
        let n = name(&r);
        assert_eq!(
            allowed(Role::Smith, &r),
            n != "AgentSessionStart",
            "smith {n}"
        );
        assert_eq!(
            allowed(Role::Mcp, &r),
            [
                "Ping",
                "Status",
                "LeaseKeys",
                "TokenIssue",
                "AgentSessionStart"
            ]
            .contains(&n),
            "mcp {n}"
        );
        assert_eq!(allowed(Role::Unknown, &r), n == "Ping", "unknown {n}");
    }
}

struct Tmp(std::path::PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn agent_session_start_grants_only_inside_policy() {
    let tmp = Tmp(std::env::temp_dir().join(format!("lsd-agent-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&tmp.0);
    let weak = ls_crypto::kdf::KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    let phrase = ls_crypto::recovery::RecoveryPhrase::generate().unwrap();
    let v = Vault::create(&tmp.0.join("vault"), b"pw", weak, true, &phrase).unwrap();
    let mut st = State {
        vault: None,
        leases: Leases::default(),
        last: Instant::now(),
        pending: Vec::new(),
        agent_policy: None,
    };
    let a = Actor {
        pid: 1,
        start: 1,
        exe: "locksmith-mcp".into(),
        exe_hash: String::new(),
    };
    // `sh` is the agent, with two children: the MCP server (the caller) and a shell command.
    use std::io::BufRead;
    let mut agent = std::process::Command::new("sh")
        .args(["-c", "sleep 30 & echo $!; sleep 30 & echo $!; wait"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(agent.stdout.take().unwrap()).lines();
    let mut kid = || id_of(out.next().unwrap().unwrap().trim().parse().unwrap()).unwrap();
    let (mcp, shell) = (kid(), kid());
    let root = id_of(agent.id()).unwrap();
    let me = id_of(std::process::id()).unwrap();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let report = |agent: &str, model: &str| SelfReport {
        agent: Some(agent.into()),
        model: Some(model.into()),
        reported: true,
    };
    let ask_with = |st: &mut State, caller, env: &str, scopes: &[&str], ttl, r| {
        agent_session_start(
            st,
            caller,
            &a,
            "app".into(),
            env.into(),
            s(scopes),
            ttl,
            "agent".into(),
            None,
            Some(r),
        )
    };
    let ask_as = |st: &mut State, caller, env: &str, scopes: &[&str], ttl| {
        ask_with(
            st,
            caller,
            env,
            scopes,
            ttl,
            report("claude-code", "claude-fable-5-2"),
        )
    };
    let ask = |st: &mut State, env: &str, scopes: &[&str], ttl| ask_as(st, mcp, env, scopes, ttl);
    let code = |r: &Response| match r {
        Response::Error { code, .. } => Some(*code),
        _ => None,
    };

    // M10d: self-reported fields are validated first (BadRequest even while locked).
    for (ag, mo) in [
        ("x".repeat(65), "m".to_string()),
        ("claude-code".into(), "model\n".into()),
        ("claude\u{1b}[2J".into(), "m".into()),
        ("café".into(), "m".into()),
        (String::new(), "m".into()),
    ] {
        assert_eq!(
            code(&ask_with(
                &mut st,
                mcp,
                "dev",
                &["http"],
                60,
                report(&ag, &mo)
            )),
            Some(ErrorCode::BadRequest),
            "{ag:?} {mo:?}"
        );
    }

    assert_eq!(
        code(&ask(&mut st, "dev", &["http"], 60)),
        Some(ErrorCode::Locked)
    );
    st.vault = Some(v);
    assert_eq!(
        code(&ask(&mut st, "dev", &[], 60)),
        Some(ErrorCode::BadRequest)
    );
    assert_eq!(
        code(&ask(&mut st, "dev", &["http"], 0)),
        Some(ErrorCode::BadRequest)
    );
    // Unlocked but no policy file: refused.
    st.agent_policy = Some(Err("no agent policy".into()));
    assert_eq!(
        code(&ask(&mut st, "dev", &["http"], 60)),
        Some(ErrorCode::Denied)
    );

    st.agent_policy = Some(Ok(policy::Policy {
        max_ttl_secs: 600,
        scopes: s(&["http"]),
        relay: Default::default(),
        projects: [(
            "app".to_string(),
            policy::Project {
                envs: s(&["dev"]),
                inject: s(&["OK"]),
                ..Default::default()
            },
        )]
        .into(),
    }));
    for (env, scopes, ttl) in [
        ("prod", &["http"][..], 60),
        ("dev", &["run"], 60),
        ("dev", &["http"], 601),
    ] {
        assert_eq!(
            code(&ask(&mut st, env, scopes, ttl)),
            Some(ErrorCode::Denied),
            "{env} {scopes:?} {ttl}"
        );
    }
    assert!(st.leases.active(now()).is_empty(), "no lease on denial");

    // A caller whose parent cannot be identified (it has exited): refused and audited.
    let (mut c, gone) = {
        // `sleep`, not `true`: a fast-exiting child can be gone before `id_of` runs (macOS).
        let mut c = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = id_of(c.id()).unwrap();
        c.kill().unwrap();
        (c, id)
    };
    c.wait().unwrap();
    assert_eq!(
        code(&ask_as(&mut st, gone, "dev", &["http"], 60)),
        Some(ErrorCode::Denied)
    );
    assert!(st.leases.active(now()).is_empty(), "no lease on denial");

    let Response::Session { id, .. } = ask(&mut st, "dev", &["http"], 600) else {
        panic!("in-policy request not granted")
    };
    // Rooted at the agent: its shell commands and the MCP server are in, the terminal is not.
    for p in [shell, mcp, root] {
        let l = st.leases.find(p, now()).unwrap();
        assert_eq!(
            (l.id.as_str(), l.root, l.project.as_str(), l.env.as_str()),
            (id.as_str(), root, "app", "dev")
        );
    }
    assert!(st.leases.find(me, now()).is_none(), "the agent's parent");
    // M10e D1: the lease carries the policy's inject list (names only) for run and status.
    let l = st.leases.find(root, now()).unwrap();
    assert_eq!(l.inject, Some(s(&["OK"])));
    assert_eq!(l.info(now()).inject, Some(s(&["OK"])));

    // A second start from the same agent replaces the first; policy still applies to it.
    assert_eq!(
        code(&ask(&mut st, "prod", &["http"], 60)),
        Some(ErrorCode::Denied)
    );
    let Response::Session { id: id2, .. } = ask(&mut st, "dev", &["http"], 300) else {
        panic!("replacement not granted")
    };
    assert_ne!(id, id2);
    let active = st.leases.active(now());
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, id2);
    let i = &active[0];
    assert_eq!(i.started_by, ls_ipc::StartedBy::Agent);
    assert_eq!(i.source.kind, ls_ipc::SourceKind::Other);
    // `sh` may be dash or bash on Linux: the label is whatever the kernel names.
    assert_eq!(
        Some(i.source.label.as_str()),
        std::path::Path::new(&i.root_exe)
            .file_name()
            .and_then(|f| f.to_str())
    );
    assert_eq!(i.report, Some(report("claude-code", "claude-fable-5-2")));

    // Nesting: the agent inside a human-started lease, or a same-root human lease, refuses.
    st.leases.revoke(None, now());
    st.leases.start(
        me,
        60,
        "app".into(),
        "dev".into(),
        s(&["http"]),
        "human".into(),
        now(),
    );
    assert_eq!(
        code(&ask(&mut st, "dev", &["http"], 60)),
        Some(ErrorCode::Denied),
        "no nesting under a human lease"
    );
    st.leases.revoke(None, now());
    st.leases.start(
        root,
        60,
        "app".into(),
        "dev".into(),
        s(&["http"]),
        "human".into(),
        now(),
    );
    assert_eq!(
        code(&ask(&mut st, "dev", &["http"], 60)),
        Some(ErrorCode::Denied),
        "a human lease is never replaced by the agent"
    );

    let ev = st.vault.as_ref().unwrap().audit_list(100).unwrap();
    let rows: Vec<_> = ev
        .iter()
        .map(|e| (e.record.action.as_str(), e.record.decision.as_str()))
        .collect();
    let n = |r: (&str, &str)| rows.iter().filter(|x| **x == r).count();
    assert_eq!(n(("BLOCKED", "DENY")), 6, "4 policy, 1 agent_root, 1 prod");
    assert_eq!(n(("SESSION_START", "ALLOW")), 2);
    assert_eq!(n(("REVOKE", "ALLOW")), 1);
    let rule = |a: &str| {
        ev.iter()
            .filter(|e| e.record.action == a)
            .map(|e| e.record.policy_rule.clone())
            .collect::<Vec<_>>()
    };
    assert!(rule("SESSION_START")[0].contains(&format!("root pid {} (", root.pid)));
    assert!(
        !rule("SESSION_START")[0].contains("(?)"),
        "exe name resolved"
    );
    // `sh` is not in the agent table: honest `other`, and the report as the agent gave it.
    assert!(
        rule("SESSION_START")[0]
            .ends_with("; source other; reported agent=\"claude-code\" model=\"claude-fable-5-2\""),
        "{}",
        rule("SESSION_START")[0]
    );
    assert_eq!(
        rule("REVOKE")[0],
        format!("replaced by agent session {id2}")
    );
    assert!(
        rule("BLOCKED")
            .iter()
            .any(|r| r.starts_with("agent_root: "))
    );

    for p in [mcp, shell] {
        let _ = std::process::Command::new("kill")
            .arg(p.pid.to_string())
            .status();
    }
    agent.wait().unwrap();
}
