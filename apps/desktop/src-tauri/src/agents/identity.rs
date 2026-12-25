//! Each agent's own identity, from the user's sign-in (`ls_connector::identity`). An agent's MCP server leaves a request
//! in a folder only the user can open; it is answered here, so no agent reads the sign-in.

use crate::session::Session;
use ls_agents::ALL;
use ls_connector::identity::{Identities, SignIn};

/// What the user's sign-in is for: the server and the workspace. None while nobody is signed in.
type Place = Option<(String, Option<String>)>;

pub struct Keeper {
    here: Identities,
    /// What the identities in the folder are for; none until they are known to be for the present place.
    place: Option<Place>,
}

impl Keeper {
    pub fn new(here: Identities) -> Self {
        Self { here, place: None }
    }

    /// Answers the agents that wait. Identities got for another user, server or workspace are dropped first; `forget`
    /// drops them in any case: the user signed out, even if someone is signed in again by now.
    pub fn round(&mut self, session: &Session, forget: bool) {
        if forget {
            self.place = None;
        }
        let Ok(view) = session.view() else {
            return;
        };
        let place: Place = view.server.map(|s| (s, view.workspace));
        let wanted = self.here.wanted();
        if self.place.as_ref() != Some(&place) {
            // What could not be removed is tried again next time.
            self.place = self.here.forget_all().ok().map(|()| place.clone());
        }
        // Until the user has chosen a workspace, there is none to be an agent of.
        if !matches!(place, Some((_, Some(_)))) {
            return;
        }
        for id in wanted {
            // Any program can leave a request: only agents we know become one in the workspace.
            if let Some(agent) = ALL.into_iter().find(|a| a.id() == id) {
                self.sign_in(session, agent.id(), agent.name());
            }
        }
    }

    /// The agent reads the answer, a refusal too, from the folder.
    fn sign_in(&self, session: &Session, agent: &str, name: &str) {
        for fresh in [false, true] {
            let Ok(pass) = session.pass(fresh) else {
                return;
            };
            let answer = self.here.sign_in(&SignIn {
                server: &pass.server,
                workspace: pass.workspace.as_deref(),
                agent,
                name,
                user_token: &pass.token,
            });
            // The server no longer takes this access token: once more with a new one.
            if !answer.is_err_and(|e| e.message.contains("sign-in has ended")) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::watch::tests::Folder;
    use crate::session::tests::{Mem, Server};
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    const PATH: &str = "/v1/me/agent-tokens";
    const TOKEN: &str = r#"{"access_token":"agent.TOKEN_CANARY.x","expires_in":900,"gateway_url":"https://gw.example.com"}"#;

    fn dir(at: &Folder) -> PathBuf {
        at.0.join("agents")
    }

    fn keeper(at: &Folder) -> Keeper {
        fs::create_dir_all(dir(at)).unwrap();
        Keeper::new(Identities::at(&at.0))
    }

    fn ask(at: &Folder, agent: &str) {
        fs::write(dir(at).join(format!("{agent}.want")), "").unwrap();
    }

    fn token(at: &Folder, agent: &str) -> bool {
        Identities::at(&at.0).load(agent, Duration::ZERO).is_ok()
    }

    /// Signed in, with a workspace chosen.
    fn ready(server: &Server) -> Session {
        server.answer(PATH, &[(200, TOKEN)]);
        let session = server.signed_in();
        session.choose_workspace("org_one").unwrap();
        session
    }

    #[test]
    fn an_agent_that_asks_gets_its_own_identity() {
        let (at, server) = (Folder::new(), Server::start());
        let session = ready(&server);
        let mut keeper = keeper(&at);
        ask(&at, "claude-code");
        keeper.round(&session, false);
        assert!(token(&at, "claude-code"));
        let asked = server.last(PATH);
        assert!(asked.contains("Bearer at-1"), "{asked}");
        assert!(asked.contains("org_one"));
        assert!(asked.contains(r#""name":"Claude Code""#));
        // The user's own token is nowhere in the folder.
        for f in fs::read_dir(dir(&at)).unwrap() {
            let text = fs::read_to_string(f.unwrap().path()).unwrap();
            assert!(!text.contains("at-1") && !text.contains("rt-"));
        }
    }

    #[test]
    fn a_name_that_is_no_agent_gets_nothing() {
        let (at, server) = (Folder::new(), Server::start());
        let session = ready(&server);
        let mut keeper = keeper(&at);
        ask(&at, "some-program");
        keeper.round(&session, false);
        assert_eq!(server.last(PATH), "");
    }

    #[test]
    fn nobody_signed_in_or_no_workspace_answers_no_one() {
        let (at, server) = (Folder::new(), Server::start());
        let mut keeper = keeper(&at);
        for session in [server.signed_in(), Session::new(Mem::default())] {
            ask(&at, "codex");
            keeper.round(&session, false);
            assert_eq!(server.last(PATH), "");
        }
    }

    #[test]
    fn another_workspace_or_a_sign_out_ends_every_identity() {
        let (at, server) = (Folder::new(), Server::start());
        let session = ready(&server);
        let mut keeper = keeper(&at);
        ask(&at, "codex");
        keeper.round(&session, false);
        keeper.round(&session, false);
        assert!(token(&at, "codex"));

        session.choose_workspace("org_two").unwrap();
        keeper.round(&session, false);
        assert!(!token(&at, "codex"));

        ask(&at, "codex");
        keeper.round(&session, false);
        assert!(token(&at, "codex"));
        // Signed out, and in again before anyone looked.
        keeper.round(&session, true);
        assert!(!token(&at, "codex"));

        ask(&at, "codex");
        keeper.round(&session, false);
        session.sign_out().unwrap();
        keeper.round(&session, false);
        assert!(!token(&at, "codex"));
    }

    #[test]
    fn a_refused_sign_in_is_renewed_once() {
        let (at, server) = (Folder::new(), Server::start());
        let session = ready(&server);
        let mut keeper = keeper(&at);
        server.answer(PATH, &[(401, "{}"), (200, TOKEN)]);
        ask(&at, "codex");
        keeper.round(&session, false);
        assert!(token(&at, "codex"));
        assert!(server.last(PATH).contains("Bearer at-2"));

        // Any other refusal is the agent's answer.
        server.answer(PATH, &[(403, r#"{"error":"forbidden"}"#), (200, TOKEN)]);
        ask(&at, "cline");
        keeper.round(&session, false);
        let said = fs::read_to_string(dir(&at).join("cline.refused")).unwrap();
        assert!(said.contains("refused"), "{said}");
    }
}
