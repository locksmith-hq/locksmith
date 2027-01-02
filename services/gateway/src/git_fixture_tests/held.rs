//! Pushes that a person decides.

use super::*;

/// A gateway whose agent has `git` as its limit on `acme/widgets`, and a clone of it.
async fn limited(fx: &Fixture, git: &str, work: &Dir) -> (Gateway, PathBuf) {
    let gw = start_gateway(all_bindings(fx.port), &secrets(), None).await;
    let mut g = grant(RW);
    g.limits = vec![limits(git, "allow", "allow")];
    gw.grants.set(AGENT, vec![g]);
    let o = with_token(&gw, &work.0, &["clone", &gw.remote("widgets"), "w"]).await;
    assert!(
        o.status.success(),
        "clone: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    (gw, work.0.join("w"))
}

/// Git with the agent's token on every request.
async fn with_token(gw: &Gateway, dir: &Path, args: &[&str]) -> std::process::Output {
    let mut all = vec!["-c".into(), format!("http.extraHeader={}", gw.bearer())];
    all.extend(s(args));
    run_git(dir.to_owned(), all).await
}

/// Commit a file named `name`, and its commit's name.
pub(super) fn commit(w: &Path, name: &str) -> String {
    std::fs::write(w.join(name), name).unwrap();
    git_ok(w, &["add", "."]);
    git_ok(w, &["commit", "-m", name]);
    git_ok(w, &["rev-parse", "HEAD"]).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn git_push_waits_for_a_person_who_sees_what_it_changes() {
    require_backend!();
    let fx = start_fixture(&[basic(PAT)]).await;
    let work = Dir::new("agent");
    let (gw, w) = limited(&fx, "approve_push", &work).await;
    assert!(gw.approvals.previews().is_empty(), "a clone asks nobody");
    let bare = fx.root.0.join("acme/widgets.git");
    let before = git_ok(&bare, &["rev-parse", "main"]).trim().to_owned();
    let head = commit(&w, "new.txt");
    let push = ["push", "origin", "main"];

    // Waiting: Git shows where a person decides, and nothing reached the server.
    gw.approvals.answers(Held::Waiting);
    let o = with_token(&gw, &w, &push).await;
    let told = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success());
    assert!(
        told.contains(&format!(
            "remote: This push waits for a person's approval: https://console.test/#/access/approvals/{APPROVAL}"
        )),
        "{told}"
    );
    assert!(told.contains("needs approval"), "{told}");
    gw.approvals.answers(Held::Denied);
    let o = with_token(&gw, &w, &push).await;
    assert!(String::from_utf8_lossy(&o.stderr).contains("A person denied it"));
    // Nobody to ask: refused all the same.
    *gw.approvals.answer.lock().unwrap() = None;
    let o = with_token(&gw, &w, &push).await;
    assert!(!o.status.success());
    assert_eq!(git_ok(&bare, &["rev-parse", "main"]).trim(), before);
    let denied = gw.audit.events();
    let refused: Vec<_> = (denied.iter())
        .filter(|e| e.kind == EventKind::GitDenied(Outcome::Denied))
        .map(|e| e.refused_by.unwrap_or_default())
        .collect();
    assert_eq!(
        refused,
        ["approval_required", "approval_denied", "approval_required"]
    );

    // Approved: the same push, whole, with the approval in the ledger.
    gw.approvals.answers(Held::Pass);
    let o = with_token(&gw, &w, &push).await;
    assert!(
        o.status.success(),
        "push: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(git_ok(&bare, &["rev-parse", "main"]).trim(), head);
    let pushed = gw.audit.events().pop().unwrap();
    assert_eq!(pushed.kind, EventKind::GitPush(Outcome::Ok));
    assert_eq!(pushed.approval_id.as_deref(), Some(APPROVAL));

    let previews = gw.approvals.previews();
    assert_eq!(previews.len(), 4);
    assert_eq!(
        previews[0],
        serde_json::json!({
            "method": "PUSH", "host": "127.0.0.1", "path": "/acme/widgets",
            "action": {"kind": "git_push", "more": 0, "options": [], "updates": [
                {"ref": "refs/heads/main", "old": before, "new": head, "change": "update"},
            ]},
        })
    );
    let asked = gw.approvals.asked.lock().unwrap();
    assert!(asked.iter().all(|a| a.target_sha256.is_none()));
    assert!(
        asked
            .iter()
            .all(|a| a.payload_sha256 == asked[0].payload_sha256),
        "the same push is the same action"
    );
    assert!(gw.approvals.released.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn git_push_that_only_adds_goes_through_when_deletes_are_held() {
    require_backend!();
    let fx = start_fixture(&[basic(PAT)]).await;
    let work = Dir::new("agent");
    let (gw, w) = limited(&fx, "approve_delete", &work).await;
    gw.approvals.answers(Held::Waiting);
    for args in [
        &["push", "origin", "main"][..],
        &["push", "origin", "main:refs/heads/topic"],
    ] {
        commit(&w, args[2].rsplit('/').next().unwrap());
        let o = with_token(&gw, &w, args).await;
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(gw.approvals.previews().is_empty());

    git_ok(&w, &["commit", "--amend", "-m", "other"]);
    git_ok(&w, &["reset", "--hard", "HEAD~1"]);
    for (args, change) in [
        (&["push", "--force", "origin", "main:topic"][..], "force"),
        (&["push", "origin", ":topic"], "delete"),
    ] {
        let o = with_token(&gw, &w, args).await;
        assert!(!o.status.success(), "{args:?}");
        let last = gw.approvals.previews().pop().unwrap();
        assert_eq!(last["action"]["updates"][0]["change"], change);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn git_held_push_that_cant_be_read_is_refused_and_limits_can_refuse_git() {
    require_backend!();
    let fx = start_fixture(&[basic(PAT)]).await;
    let work = Dir::new("agent");
    let (gw, _) = limited(&fx, "approve_push", &work).await;
    gw.approvals.answers(Held::Pass);
    let send = |encoding: Option<&'static str>, body: &'static str| {
        let mut r = http()
            .post(format!("{}/git-receive-pack", gw.remote("widgets")))
            .header("authorization", format!("Bearer {}", gw.token))
            .header("content-type", "application/x-git-receive-pack-request")
            .body(body);
        if let Some(e) = encoding {
            r = r.header("content-encoding", e);
        }
        r.send()
    };
    let before = fx.seen.authorized.load(Ordering::SeqCst);
    for (encoding, body) in [(None, "0009hello0000"), (Some("gzip"), "0000")] {
        let r = send(encoding, body).await.unwrap();
        assert_eq!(r.status(), 403);
        assert!(r.text().await.unwrap().contains("push_unreadable"));
    }
    // A client that reads no report gets the answer of any other refusal.
    gw.approvals.answers(Held::Waiting);
    let delete = "00660123456789012345678901234567890123456789 0000000000000000000000000000000000000000 refs/heads/main\x000000";
    let r = send(None, delete).await.unwrap();
    assert_eq!(r.status(), 403);
    let told: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(told["error"], "approval_required");
    assert_eq!(told["approval_id"], APPROVAL);
    assert_eq!(fx.seen.authorized.load(Ordering::SeqCst), before);
    // What Git sends first before a large push changes nothing, and asks nobody.
    let asked = gw.approvals.previews().len();
    assert_eq!(send(None, "0000").await.unwrap().status(), 200);
    assert_eq!(gw.approvals.previews().len(), asked);

    let gw = start_gateway(all_bindings(fx.port), &secrets(), None).await;
    let mut g = grant(RW);
    g.limits = vec![limits("deny", "allow", "allow")];
    gw.grants.set(AGENT, vec![g]);
    let o = with_token(&gw, &work.0, &["ls-remote", &gw.remote("widgets")]).await;
    assert!(!o.status.success());
}
