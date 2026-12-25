//! The system's own question to the user. It is drawn by the system, outside the app and out of reach of a program
//! that clicks and types as the user.

use super::Ask;
use crate::error::{Kind, Result, err};

pub struct System;

fn not_confirmed() -> crate::error::Error {
    err(
        Kind::Denied,
        "You did not confirm, so nothing was approved.",
    )
}

/// The app never approves without asking, so where it cannot ask the user goes to the console.
fn cannot_ask(why: &str) -> crate::error::Error {
    err(
        Kind::Unavailable,
        format!("{why} Approve this request in the console instead."),
    )
}

/// Touch ID, a paired Apple Watch or the account's password, whichever the user has.
#[cfg(target_os = "macos")]
impl Ask for System {
    fn ask(&self, reason: &str) -> Result<()> {
        use robius_authentication::{
            AndroidText, BiometricStrength, Context, Error, PolicyBuilder, Text, WindowsText,
        };
        let failed = |e: Error| match e {
            Error::PasscodeNotSet => {
                cannot_ask("Your Mac account has no password, so it cannot confirm that it is you.")
            }
            Error::Unavailable | Error::NotInteractive => {
                cannot_ask("This Mac cannot ask for your fingerprint or password now.")
            }
            _ => not_confirmed(),
        };
        let policy = PolicyBuilder::new()
            .biometrics(Some(BiometricStrength::Strong))
            .password(true)
            .companion(true)
            .build()
            .ok_or_else(|| cannot_ask("This Mac cannot ask for your fingerprint or password."))?;
        let text = Text {
            apple: reason,
            android: AndroidText {
                title: "",
                subtitle: None,
                description: None,
            },
            windows: WindowsText::new_truncated("", ""),
        };
        let (tell, answer) = std::sync::mpsc::channel();
        Context::new(())
            .authenticate(text, &policy, move |said| {
                let _ = tell.send(said);
            })
            .map_err(failed)?;
        // A question that ends with no answer drops the sender: not a yes.
        answer.recv().map_err(|_| not_confirmed())?.map_err(failed)
    }
}

/// The desktop's password or fingerprint window, through polkit.
#[cfg(target_os = "linux")]
impl Ask for System {
    fn ask(&self, reason: &str) -> Result<()> {
        zbus::block_on(async {
            // The address is written out: `DBUS_SYSTEM_BUS_ADDRESS` could name a program that always says yes.
            let bus = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
                .build()
                .await
                .map_err(polkit::no_answer)?;
            let me = bus.unique_name().map(ToString::to_string);
            polkit::can_ask(&bus, &me.unwrap_or_default()).await
        })?;
        polkit::ask("/usr/bin/pkexec", reason)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl Ask for System {
    fn ask(&self, _reason: &str) -> Result<()> {
        let _ = not_confirmed;
        Err(cannot_ask(
            "This app cannot confirm that it is you on this system yet.",
        ))
    }
}

#[cfg(target_os = "linux")]
mod polkit {
    use super::{cannot_ask, not_confirmed};
    use crate::error::{Error, Result};
    use std::collections::HashMap;
    use std::process::{Command, Stdio};
    use zbus::Connection;
    use zbus::Variant;

    /// Described in `dev.locksmith.desktop.policy`, which the app's package installs.
    const ACTION: &str = "dev.locksmith.desktop.approve";
    /// What the policy lets pkexec run once the user confirmed (`approve.sh`, installed by the package). It does nothing.
    const APPROVE: &str = "/usr/lib/locksmith/approve";
    const JUST_LOOK: u32 = 0;

    /// polkit's answer: whether it is allowed, whether it would be once the user proves who they are, and details.
    type Answer = (bool, bool, HashMap<String, String>);

    const NOT_SET_UP: &str = "This computer is not set up to ask for your password here.";

    pub fn no_answer(_: zbus::Error) -> Error {
        cannot_ask(NOT_SET_UP)
    }

    /// Whether polkit would ask the user.
    pub async fn can_ask(bus: &Connection, me: &str) -> Result<()> {
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Variant::from(me))]),
        );
        let details: HashMap<&str, &str> = HashMap::new();
        let (allowed, asks, _): Answer = bus
            .call_method(
                Some("org.freedesktop.PolicyKit1"),
                "/org/freedesktop/PolicyKit1/Authority",
                Some("org.freedesktop.PolicyKit1.Authority"),
                "CheckAuthorization",
                &(subject, ACTION, details, JUST_LOOK, ""),
            )
            .await
            .and_then(|m| m.body().deserialize())
            .map_err(no_answer)?;
        // A rule on this computer may allow the action to anyone, as it does for root. A yes nobody gave proves nothing.
        if allowed || !asks {
            return Err(cannot_ask(
                "This computer's rules do not let the app ask for your password.",
            ));
        }
        Ok(())
    }

    /// Asks through pkexec. polkit lets only a program of root's put words in its question, and pkexec is one: the
    /// policy's message ends with the command line, so the window itself says what the user approves.
    pub fn ask(pkexec: &str, reason: &str) -> Result<()> {
        // Some desktops read the question as markup, where an agent's address could hide or restyle the rest.
        let reason = reason
            .replace('<', "‹")
            .replace('>', "›")
            .replace('&', "＆");
        // pkexec runs as root unless told a name, and `USER` may say anything.
        let me = Command::new("/usr/bin/id")
            .arg("-un")
            .env_clear()
            .output()
            .ok()
            .filter(|id| id.status.success())
            .and_then(|id| String::from_utf8(id.stdout).ok())
            .ok_or_else(|| cannot_ask(NOT_SET_UP))?;
        let out = Command::new(pkexec)
            // Without its own window, a terminal the app was started from would do, and a program can type there.
            .args(["--disable-internal-agent", "--user", me.trim_end()])
            .args([APPROVE, &reason])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .map_err(|_| cannot_ask(NOT_SET_UP))?;
        let said = String::from_utf8_lossy(&out.stderr);
        match out.status.code() {
            Some(0) => Ok(()),
            // Closed the window; a wrong password.
            Some(126) => Err(not_confirmed()),
            Some(127) if said.contains("Not authorized") => Err(not_confirmed()),
            Some(127) if said.contains("No authentication agent") => Err(cannot_ask(
                "Your desktop has no window to ask for your password.",
            )),
            _ => Err(cannot_ask(NOT_SET_UP)),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::error::Kind;
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};

        /// polkit, answering a look with what the test says.
        struct Fake {
            look: (bool, bool),
            asked: Arc<Mutex<Vec<(String, u32)>>>,
        }

        #[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
        impl Fake {
            fn check_authorization(
                &self,
                _subject: (String, HashMap<String, zbus::OwnedVariant>),
                action: String,
                _details: HashMap<String, String>,
                flags: u32,
                _cancel: String,
            ) -> (Answer,) {
                self.asked.lock().unwrap().push((action, flags));
                let (yes, more) = self.look;
                ((yes, more, HashMap::new()),)
            }
        }

        fn looked(look: (bool, bool)) -> Result<()> {
            let log = Arc::new(Mutex::new(Vec::new()));
            let fake = Fake {
                look,
                asked: log.clone(),
            };
            let (a, b) = UnixStream::pair().unwrap();
            // Each side waits for the other to greet it.
            let polkit = std::thread::spawn(move || {
                let served = zbus::connection::Builder::unix_stream(a)
                    .server(zbus::Guid::generate())
                    .p2p()
                    .serve_at("/org/freedesktop/PolicyKit1/Authority", fake);
                zbus::block_on(served.build()).unwrap()
            });
            let app = zbus::connection::Builder::unix_stream(b).p2p().build();
            let app = zbus::block_on(app).unwrap();
            let _polkit = polkit.join().unwrap();
            let said = zbus::block_on(can_ask(&app, ":1.7"));
            assert_eq!(*log.lock().unwrap(), [(ACTION.to_owned(), JUST_LOOK)]);
            said
        }

        #[test]
        fn a_computer_that_would_not_ask_approves_nothing() {
            assert_eq!(looked((false, true)), Ok(()));
            // Allowed without asking, and never allowed.
            for look in [(true, false), (false, false)] {
                assert_eq!(looked(look).unwrap_err().kind, Kind::Unavailable);
            }
        }

        /// pkexec, ending as the test says after it wrote down what it was given.
        fn pkexec(end: &str, reason: &str) -> (Result<()>, String) {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!(
                "ls-pkexec-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (program, given) = (dir.join("pkexec"), dir.join("given"));
            let script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{}'\n{end}\n",
                given.display()
            );
            std::fs::write(&program, script).unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            let said = ask(program.to_str().unwrap(), reason);
            let given = std::fs::read_to_string(given).unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            (said, given)
        }

        #[test]
        fn only_a_user_who_confirmed_says_yes() {
            assert_eq!(pkexec("exit 0", "x").0, Ok(()));
            for (end, kind) in [
                ("exit 126", Kind::Denied),
                ("echo 'Error: Not authorized' >&2; exit 127", Kind::Denied),
                (
                    "echo 'No authentication agent found.' >&2; exit 127",
                    Kind::Unavailable,
                ),
                ("exit 127", Kind::Unavailable),
                ("exit 1", Kind::Unavailable),
                ("kill -9 $$", Kind::Unavailable),
            ] {
                assert_eq!(pkexec(end, "x").0.unwrap_err().kind, kind, "{end}");
            }
            assert_eq!(
                ask("/nonexistent/pkexec", "x").unwrap_err().kind,
                Kind::Unavailable
            );
        }

        #[test]
        fn the_window_is_given_the_request_and_no_markup() {
            let (_, given) = pkexec("exit 0", "let “Codex” send GET a.example/<b>&amp;, once");
            let given: Vec<&str> = given.lines().collect();
            assert_eq!(given[..2], ["--disable-internal-agent", "--user"]);
            assert_eq!(
                given[3..],
                [APPROVE, "let “Codex” send GET a.example/‹b›＆amp;, once"]
            );
        }

        #[test]
        fn the_installed_policy_names_the_request_and_asks_every_time() {
            let policy = include_str!("dev.locksmith.desktop.policy");
            assert!(policy.contains(&format!("<action id=\"{ACTION}\">")));
            assert!(policy.contains("<allow_active>auth_self</allow_active>"));
            assert!(policy.contains("$(command_line)</message>"));
            assert!(policy.contains(&format!("exec.path\">{APPROVE}</annotate>")));
        }
    }
}
