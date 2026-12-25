//! `smith vault move` through the real binary: the vault's secrets go to a workspace, encrypted on the way, and the
//! vault is deleted only when the workspace has all of them. The server is `common/workspace.rs`.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/desktop.rs"]
mod desktop;
#[path = "common/workspace.rs"]
mod workspace;

use std::sync::Arc;

use common::{Home, PW};
use desktop::{Desktop, desktop};
use serde_json::Value;
use wiremock::MockServer;
use workspace::{Kept, Server, Workspace};

/// A desktop signed in to a workspace, and a vault.
struct Scene {
    desktop: Desktop,
    home: Home,
    mock: MockServer,
    server: Arc<Server>,
}

impl Scene {
    async fn new(secrets: &[(&str, &str, &str, &str)]) -> Option<Self> {
        let desktop = desktop().await?;
        let (server, mock) = Server::start().await;
        let home = Home::new();
        home.ready();
        for (project, env, name, value) in secrets {
            let _ = home.run(&["project", "add", project], "");
            let _ = home.run(&["env", "add", env, "-p", project], "");
            let o = home.run(&["add", name, "--stdin", "-p", project, "-e", env], value);
            assert!(o.status.success(), "{o:?}");
        }
        let scene = Self {
            desktop,
            home,
            mock,
            server,
        };
        let uri = scene.server.uri.clone();
        let sign_in = ["login", "--user", "--control-plane-url", &uri];
        let (code, out, err) = scene.desktop.smith(&scene.home, &sign_in, "").await;
        assert_eq!(code, 0, "{out}{err}");
        Some(scene)
    }

    async fn go(&self, args: &[&str]) -> (i32, String, String) {
        let args = [&["--passphrase-stdin", "vault", "move"], args].concat();
        self.desktop
            .smith(&self.home, &args, &format!("{PW}\n"))
            .await
    }

    fn server(&self) -> std::sync::MutexGuard<'_, Workspace> {
        self.server.state()
    }

    fn holds(&self) -> Vec<String> {
        self.server.holds()
    }

    fn vault_is_there(&self) -> bool {
        self.home.vault().join("vault.header").exists()
    }
}

/// Made up, with the start that says which service it is for.
const LIVE: &str = "sk_live_CANARY1";

const TWO: &[(&str, &str, &str, &str)] = &[
    ("shop", "development", "STRIPE_KEY", LIVE),
    ("shop", "prod", "db.password", "CANARY2 with spaces"),
];

#[tokio::test(flavor = "multi_thread")]
async fn every_secret_moves_encrypted_and_then_the_vault_goes() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    let (code, out, err) = s.go(&["--dry-run"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("shop/prod to shop/prod (new project)")
            && err.contains("db.password  moves as DB_PASSWORD"),
        "{err}"
    );
    assert!(out.contains("Nothing was changed"), "{out}");
    assert!(s.server().projects.is_empty());

    // Nobody is there to say yes.
    let (code, _, err) = s.go(&[]).await;
    assert!(code != 0 && err.contains("nothing moved"), "{err}");
    assert!(s.server().projects.is_empty());

    let (code, out, err) = s.go(&["--yes"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("2 of 2 secret(s) are in the workspace") && out.contains("is unchanged"),
        "{out}"
    );
    let all = [
        format!("shop/development/STRIPE_KEY={LIVE}"),
        "shop/prod/DB_PASSWORD=CANARY2 with spaces".to_owned(),
    ];
    assert_eq!(s.holds(), all);
    // An environment with that name gets the production safeguards.
    let prod = s
        .server()
        .environments
        .iter()
        .any(|(_, n, p)| n == "prod" && *p);
    assert!(prod);
    for r in s.mock.received_requests().await.unwrap() {
        let said = format!("{} {}", r.url, String::from_utf8_lossy(&r.body));
        for value in ["CANARY1", "CANARY2"] {
            assert!(!said.contains(value), "sent readable: {said}");
        }
        if r.url.path().ends_with("sealed-versions") {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            let stripe = body["service"] == "stripe";
            assert!(stripe || body.get("service").is_none(), "{body}");
        }
    }
    assert!(s.vault_is_there());

    // Again: nothing is sent twice, and now the vault may go.
    let (code, out, err) = s.go(&["--yes", "--delete-vault", "--json"]).await;
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(s.holds(), all);
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said["vault_deleted"], true);
    assert_eq!(said["secrets"][1]["to_name"], "DB_PASSWORD");
    assert_eq!(said["secrets"][1]["state"], "moved");
    assert!(!s.home.vault().exists());
    let log = std::fs::read_to_string(said["audit_log"].as_str().unwrap()).unwrap();
    assert!(log.contains("MOVE") && log.contains("shop/prod/db.password"));
    assert!(!log.contains("CANARY"));
    // The chain can still be checked, up to the vault's own end.
    let events: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["action"], "DELETE_VAULT");
    for two in events.windows(2) {
        assert_eq!(two[0]["seq"].as_u64().unwrap() + 1, two[1]["seq"]);
    }
    for e in &events {
        assert_eq!(e["mac"].as_str().unwrap().len(), 64);
        assert_eq!(e["prev_hash"].as_str().unwrap().len(), 64);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_is_too_large_is_not_counted_as_moved_and_older_versions_are_named() {
    let large = "x".repeat(80 * 1024);
    let secrets = [
        ("shop", "development", "A_LARGE", large.as_str()),
        ("shop", "development", "B_SMALL", "CANARY3"),
    ];
    let Some(s) = Scene::new(&secrets).await else {
        return;
    };
    s.server().writes_left = Some(0);
    let (code, _, err) = s.go(&["--yes"]).await;
    assert!(code != 0 && err.contains("0 of 2 secret(s) moved"), "{err}");

    let again = [
        "add",
        "B_SMALL",
        "--stdin",
        "-p",
        "shop",
        "-e",
        "development",
    ];
    let o = s.home.run(&again, "CANARY4");
    assert!(o.status.success(), "{o:?}");
    s.server().writes_left = None;
    let (_, _, err) = s.go(&["--yes"]).await;
    assert!(err.contains("which stay in the vault"), "{err}");
    let (_, out, _) = s.go(&["--dry-run", "--json"]).await;
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said["with_older_versions"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_that_was_interrupted_goes_on_and_sends_nothing_twice() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    s.server().writes_left = Some(1);
    let (code, _, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert!(code != 0 && err.contains("1 of 2 secret(s) moved"), "{err}");
    assert!(!err.contains("not to be shown"), "{err}");
    assert!(s.vault_is_there());
    assert_eq!(s.holds().len(), 1);

    s.server().writes_left = None;
    let (code, _, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds().len(), 2);
    assert_eq!(s.server().secrets.len(), 2, "no secret is made twice");
    assert!(!s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_the_workspace_has_stays_unless_a_new_version_is_asked_for() {
    let Some(s) = Scene::new(&TWO[..1]).await else {
        return;
    };
    {
        let mut w = s.server();
        w.projects.push("shop".into());
        w.environments.push((0, "development".into(), false));
        w.secrets.push(Kept {
            environment: "env_0".into(),
            name: "STRIPE_KEY".into(),
            versions: vec![(1, "by-hand".into(), "theirs".into())],
        });
    }
    let (code, out, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert!(
        code != 0 && err.contains("does not have every secret"),
        "{err}"
    );
    assert!(out.contains("STRIPE_KEY  stays"), "{out}");
    assert!(s.vault_is_there());
    assert_eq!(s.holds(), ["shop/development/STRIPE_KEY=theirs"]);

    let (code, _, err) = s.go(&["--yes", "--new-version", "--delete-vault"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds().len(), 2);
    assert!(!s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_vault_stays_while_the_workspace_does_not_confirm_a_secret() {
    let Some(s) = Scene::new(&TWO[..1]).await else {
        return;
    };
    let delete = ["--yes", "--delete-vault"];
    // A key the server's signer did not sign: no value leaves.
    s.server().forged = true;
    let (code, _, err) = s.go(&delete).await;
    assert!(code != 0 && err.contains("could not be verified"), "{err}");
    let asked = s.mock.received_requests().await.unwrap();
    assert!(
        !asked
            .iter()
            .any(|r| r.url.path().ends_with("sealed-versions"))
    );

    s.server().forged = false;
    s.server().approvals = true;
    let (code, out, err) = s.go(&delete).await;
    assert!(code != 0 && out.contains("1 wait(s)"), "{out}{err}");
    assert!(s.vault_is_there());

    s.server().approvals = false;
    s.server().waiting.clear();
    s.server().forgets = true;
    let (code, _, err) = s.go(&delete).await;
    assert!(code != 0 && err.contains("does not confirm"), "{err}");
    assert!(s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_environment_can_go_to_another_place() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    let from = ["--project", "shop", "--env", "prod"];
    let to = ["--to-project", "store", "--to-env", "live", "--yes"];
    let (code, _, err) = s.go(&[&from[..], &to[..]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds(), ["store/live/DB_PASSWORD=CANARY2 with spaces"]);
    assert!(s.vault_is_there());
    let (code, _, err) = s.go(&["--project", "nothing"]).await;
    assert!(code == 5 && err.contains("no secrets there"), "{err}");
    let (code, _, err) = s.go(&["--json"]).await;
    assert!(code == 2 && err.is_empty(), "{err}");
}
