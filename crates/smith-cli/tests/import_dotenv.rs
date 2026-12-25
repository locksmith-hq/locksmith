//! `smith import dotenv` and the `.env` step of `smith init` through the real binary: a file's values go to a
//! workspace, encrypted on the way, and the file is deleted only when the workspace has every one of them.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/desktop.rs"]
mod desktop;
#[path = "common/workspace.rs"]
mod workspace;

use std::sync::Arc;

use common::{Home, Repo};
use desktop::{Desktop, desktop};
use serde_json::Value;
use wiremock::MockServer;
use workspace::{Kept, Server};

/// A desktop signed in to a workspace, and a repository.
struct Scene {
    desktop: Desktop,
    home: Home,
    repo: Repo,
    mock: MockServer,
    server: Arc<Server>,
}

impl Scene {
    async fn new() -> Option<Self> {
        let desktop = desktop().await?;
        let (server, mock) = Server::start().await;
        let (home, repo) = (Home::new(), Repo::new());
        let s = Self {
            desktop,
            home,
            repo,
            mock,
            server,
        };
        let sign_in = ["login", "--user", "--control-plane-url", &s.server.uri];
        let (code, out, err) = s.go(&sign_in).await;
        assert_eq!(code, 0, "{out}{err}");
        Some(s)
    }

    async fn go(&self, args: &[&str]) -> (i32, String, String) {
        self.desktop
            .smith_in(&self.home, &self.repo.0, args, "")
            .await
    }

    /// Writes `.env` and imports it.
    async fn import(&self, body: &str, args: &[&str]) -> (i32, String, String) {
        self.repo.write(".env", body);
        self.go(&[&["import", "dotenv", ".env"], args].concat())
            .await
    }

    fn env_is_there(&self) -> bool {
        self.repo.0.join(".env").exists()
    }

    /// The project a repository without a binding gets: its folder's name.
    fn folder(&self) -> String {
        self.repo
            .0
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }
}

const PLACE: &[&str] = &["-p", "shop", "-e", "staging"];

#[tokio::test(flavor = "multi_thread")]
async fn a_files_values_go_to_the_workspace_and_then_the_file_goes() {
    let Some(s) = Scene::new().await else { return };
    let body = "# comment\nPLAIN=CANARY1\nexport QUOTED=\"CANARY2 # kept\" # trailing\n\
                SINGLE='lit $x \\n'\nMULTI=\"line1\nline2 \\\"q\\\"\"\nEMPTY=\nlower.name=v # c\n";
    let (code, out, err) = s.import(body, &[PLACE, &["--dry-run"]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("lower.name  moves as LOWER_NAME") && out.contains("Nothing was changed"),
        "{out}"
    );
    assert!(s.server.state().projects.is_empty() && s.env_is_there());

    // Without a yes the file stays: nobody is there to give one.
    let (code, out, err) = s.import(body, PLACE).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("not deleting .env") && s.env_is_there(),
        "{err}"
    );
    assert!(
        out.contains("imported 6 of 6 secret(s) into shop/staging"),
        "{out}"
    );
    let all = [
        "shop/staging/EMPTY=",
        "shop/staging/LOWER_NAME=v",
        "shop/staging/MULTI=line1\nline2 \"q\"",
        "shop/staging/PLAIN=CANARY1",
        "shop/staging/QUOTED=CANARY2 # kept",
        "shop/staging/SINGLE=lit $x \\n",
    ];
    assert_eq!(s.server.holds(), all);
    for r in s.mock.received_requests().await.unwrap() {
        let said = format!("{} {}", r.url, String::from_utf8_lossy(&r.body));
        assert!(
            !said.contains("CANARY1") && !said.contains("CANARY2"),
            "{said}"
        );
    }
    assert!(!s.home.vault().exists(), "nothing is stored here");

    // The workspace has these names now, so the file is not deleted for values that never got there.
    let (code, out, err) = s
        .import("PLAIN=CANARY3\n", &[PLACE, &["--yes"]].concat())
        .await;
    assert!(code != 0 && err.contains(".env was not deleted"), "{err}");
    assert!(out.contains("--new-version") && s.env_is_there(), "{out}");
    let args = [PLACE, &["--yes", "--new-version", "--json"]].concat();
    let (code, out, err) = s.import("PLAIN=CANARY3\n", &args).await;
    assert_eq!(code, 0, "{err}");
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said["file_deleted"], true);
    assert_eq!(said["secrets"][0]["version"], 2);
    assert!(!s.env_is_there());
    assert!(
        s.server
            .holds()
            .contains(&"shop/staging/PLAIN=CANARY3".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_file_stays_when_a_value_did_not_arrive() {
    let Some(s) = Scene::new().await else { return };
    // One write is taken, then the server is gone.
    s.server.state().writes_left = Some(1);
    let args = [PLACE, &["--yes"]].concat();
    let (code, _, err) = s.import("A=CANARY1\nB=CANARY2\n", &args).await;
    assert!(
        code != 0 && err.contains("1 of 2 secret(s) were saved"),
        "{err}"
    );
    assert!(s.env_is_there());
    s.server.state().writes_left = None;

    // The server takes a value and later does not know it.
    s.server.state().forgets = true;
    let (code, _, err) = s.import("C=CANARY1\n", &args).await;
    assert!(code != 0 && err.contains("does not confirm"), "{err}");
    assert!(s.env_is_there());
    s.server.state().forgets = false;

    // Two keys that would share a name both stay.
    let (code, out, _) = s.import("a.b=CANARY1\nA_B=CANARY2\n", &args).await;
    assert!(code != 0 && out.contains("gets the same name"), "{out}");
    assert!(s.env_is_there());
    assert!(!s.server.holds().iter().any(|l| l.contains("A_B")));

    let (code, _, err) = s.import("# nothing\n", &args).await;
    assert!(code == 2 && err.contains("contains no entries"), "{err}");
    let (code, _, err) = s.import("BROKEN CANARY\n", &args).await;
    assert!(code == 2 && err.contains("line 1"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn init_moves_the_env_file_and_names_its_keys() {
    let Some(s) = Scene::new().await else { return };
    let project = s.folder();
    s.repo.write(".env", "API_TOKEN=CANARY1\nother=CANARY2\n");
    let (code, out, err) = s.go(&["init", "--dry-run"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(&format!(
            "import .env (2 entries) into {project}/development"
        )),
        "{out}"
    );
    assert!(
        out.contains("other  moves as OTHER") && s.env_is_there(),
        "{out}"
    );

    let (code, out, err) = s.go(&["init", "--yes"]).await;
    assert_eq!(code, 0, "{out}{err}");
    let all = [
        format!("{project}/development/API_TOKEN=CANARY1"),
        format!("{project}/development/OTHER=CANARY2"),
    ];
    assert_eq!(s.server.holds(), all);
    assert!(!s.env_is_there());
    let binding = std::fs::read_to_string(s.repo.0.join(".locksmith.toml")).unwrap();
    assert!(
        binding.contains(&format!("project = \"{project}\""))
            && binding.contains("keys = [\"API_TOKEN\", \"OTHER\"]"),
        "{binding}"
    );
    let (_, out, _) = s.go(&["init", "--yes"]).await;
    assert!(out.contains("already set up"), "{out}");

    // The binding says where the next one goes. A value the workspace already has another of stays in the file.
    s.repo.write(".env", "API_TOKEN=CANARY9\nNEW=CANARY3\n");
    let (code, _, err) = s.go(&["init", "--yes"]).await;
    assert!(code == 0 && err.contains(".env is kept"), "{err}");
    assert!(s.env_is_there());
    assert!(
        s.server
            .holds()
            .contains(&format!("{project}/development/NEW=CANARY3"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_sign_in_the_file_is_left_alone() {
    let Some(d) = desktop().await else { return };
    let (home, repo) = (Home::new(), Repo::new());
    repo.write(".env", "API_TOKEN=CANARY1\n");
    let import = ["import", "dotenv", ".env", "--yes"];
    let (code, _, err) = d.smith_in(&home, &repo.0, &import, "").await;
    assert!(code != 0 && err.contains("sign in first"), "{err}");
    let (code, out, err) = d.smith_in(&home, &repo.0, &["init", "--yes"], "").await;
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(".env left in place: sign in first"), "{out}");
    assert!(repo.0.join(".env").exists() && repo.0.join(".locksmith.toml").exists());
}

/// A binding that names a project the workspace has keeps being used from a folder below it.
#[tokio::test(flavor = "multi_thread")]
async fn the_binding_says_where_a_file_goes() {
    let Some(s) = Scene::new().await else { return };
    {
        let mut w = s.server.state();
        w.projects.push("store".into());
        w.environments.push((0, "live".into(), false));
        w.secrets.push(Kept {
            environment: "env_0".into(),
            name: "OLD".into(),
            versions: vec![],
        });
    }
    s.repo.write(
        ".locksmith.toml",
        "project = \"store\"\nenv = \"live\"\nkeys = []\n",
    );
    // A secret made without a value gets its first one.
    let (code, _, err) = s.import("OLD=CANARY1\n", &["--keep"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.server.holds(), ["store/live/OLD=CANARY1"]);
    assert!(s.env_is_there());
}
