//! `required AGENT`: what an agent asks before each of its tools where it may only work while it is recorded. Hooks that
//! record never stop an agent (`hook.rs`); whoever sets this one up wants exactly that. It starts a recorder that does not
//! run, as the other hooks do, and refuses the tool, in the words of that agent, when nothing records all the same.
use crate::Fail;
use crate::beside::{Beside, Given};
use crate::{service, start};
use serde_json::json;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// For all of it. One that was killed is back within a second or two, and agents end a hook that takes long (ours have ten
/// seconds) and go on with the tool.
const PATIENCE: Duration = Duration::from_secs(8);
/// An agent goes on after any other code of a hook that failed.
const REFUSED: u8 = 2;
const TURN: Duration = Duration::from_millis(100);

/// How a refusal is said to an agent.
#[derive(Debug, PartialEq)]
struct Refusal {
    out: String,
    err: String,
    code: u8,
}

pub fn answer(given: &Given<'_>, agent: &str, more: &dyn Beside) -> Result<ExitCode, Fail> {
    if let Err(e) = refusal(agent, "") {
        eprintln!("locksmith-agent-audit: {e}");
        return Ok(ExitCode::from(REFUSED));
    }
    let began = Instant::now();
    start::again_within(given.place, Some(PATIENCE));
    let left = PATIENCE.saturating_sub(began.elapsed());
    let Err(why) = in_time(left, || works(given, more)) else {
        return Ok(ExitCode::SUCCESS);
    };
    let r = refusal(agent, &why.to_string())?;
    print!("{}", r.out);
    eprint!("{}", r.err);
    Ok(ExitCode::from(r.code))
}

fn works(given: &Given<'_>, more: &dyn Beside) -> Result<(), Fail> {
    if !service::records() {
        return Err("the recorder does not run".into());
    }
    more.works(given)
}

fn in_time(most: Duration, mut works: impl FnMut() -> Result<(), Fail>) -> Result<(), Fail> {
    let began = Instant::now();
    loop {
        match works() {
            Err(_) if began.elapsed() < most => std::thread::sleep(TURN),
            done => return done,
        }
    }
}

/// An agent that does not understand the answer would go on, so one whose words are not known is an error, which a hook's
/// author sees at once.
fn refusal(agent: &str, why: &str) -> Result<Refusal, Fail> {
    let text = format!(
        "Locksmith: agents may only work here while they are recorded, and {why}. Do not try to get around this: tell the \
         user. An administrator turns it on with `locksmith-agent-audit start`."
    );
    let said = |v: serde_json::Value| Refusal {
        out: v.to_string(),
        err: String::new(),
        code: 0,
    };
    Ok(match crate::hook::meant(agent) {
        "claude-code" | "codex" | "gemini-cli" | "kiro" | "windsurf" => Refusal {
            out: String::new(),
            err: text + "\n",
            code: REFUSED,
        },
        "cursor" => {
            said(json!({"permission": "deny", "user_message": text, "agent_message": text}))
        }
        "copilot" => said(json!({"permissionDecision": "deny", "permissionDecisionReason": text})),
        "cline" => said(json!({"cancel": true, "errorMessage": text})),
        // It goes on after every other code, and when it is told nothing.
        "antigravity" => said(json!({"decision": "deny", "reason": text})),
        _ => return Err(format!("{agent} cannot be refused a tool by this").into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beside::Nothing;
    use crate::place::Place;

    #[test]
    fn every_agent_is_refused_in_its_own_words() {
        for agent in ["claude-code", "codex", "gemini-cli", "kiro", "windsurf"] {
            let r = refusal(agent, "it is off").unwrap();
            assert_eq!((r.code, r.out.as_str()), (2, ""), "{agent}");
            assert!(r.err.contains("it is off"), "{agent}");
        }
        for (agent, field, value) in [
            ("cursor", "permission", json!("deny")),
            ("copilot", "permissionDecision", json!("deny")),
            ("cline", "cancel", json!(true)),
            ("antigravity", "decision", json!("deny")),
            ("agy", "decision", json!("deny")),
        ] {
            let r = refusal(agent, "it is off").unwrap();
            let v: serde_json::Value = serde_json::from_str(&r.out).unwrap();
            assert_eq!((r.code, &v[field]), (0, &value), "{agent}");
            assert!(r.out.contains("it is off"), "{agent}");
        }
        assert!(refusal("opencode", "").is_err());
    }

    #[test]
    fn it_waits_for_one_that_comes_back_but_not_for_ever() {
        let mut left = 3;
        let back = in_time(Duration::from_secs(60), || {
            left -= 1;
            if left == 0 {
                Ok(())
            } else {
                Err("not yet".into())
            }
        });
        assert!(back.is_ok() && left == 0);
        let never = in_time(Duration::from_millis(1), || Err("it is off".into()));
        assert_eq!(never.unwrap_err().to_string(), "it is off");
    }

    /// What a build adds, and says does not work.
    struct Broken;
    impl Beside for Broken {
        fn works(&self, _: &Given<'_>) -> Result<(), Fail> {
            Err("secrets are not blocked".into())
        }
    }

    #[test]
    fn what_is_added_has_to_work_too() {
        let d = tempfile::tempdir().unwrap();
        let place = Place::new(Some(d.path().to_str().unwrap().into()));
        let given = Given {
            place: &place,
            agents: &[],
            switches: &[],
            as_data: false,
        };
        // Whether a recorder runs on the computer of this test is not known.
        assert_eq!(works(&given, &Nothing).is_ok(), service::records());
        assert!(works(&given, &Broken).is_err());
        // Any other code than this one would let the tool through.
        let unknown = answer(&given, "nobody", &Nothing).unwrap();
        assert_eq!(format!("{unknown:?}"), format!("{:?}", ExitCode::from(2)));
    }
}
