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
    fn ask(&self, _reason: &str) -> Result<()> {
        zbus::block_on(async {
            // The address is written out: `DBUS_SYSTEM_BUS_ADDRESS` could name a program that always says yes.
            let bus = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
                .build()
                .await
                .map_err(polkit::no_answer)?;
            let me = bus.unique_name().map(ToString::to_string);
            polkit::ask(&bus, &me.unwrap_or_default()).await
        })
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
    use zbus::Connection;
    use zbus::Variant;

    /// Described in `dev.locksmith.desktop.policy`, which the app's package installs.
    const ACTION: &str = "dev.locksmith.desktop.approve";
    const JUST_LOOK: u32 = 0;
    const ASK_THE_USER: u32 = 1;

    /// polkit's answer: whether it is allowed, whether it would be once the user proves who they are, and details.
    type Answer = (bool, bool, HashMap<String, String>);

    pub fn no_answer(_: zbus::Error) -> Error {
        cannot_ask("This computer is not set up to ask for your password here.")
    }

    async fn check(bus: &Connection, me: &str, flags: u32) -> Result<Answer> {
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Variant::from(me))]),
        );
        let details: HashMap<&str, &str> = HashMap::new();
        bus.call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(subject, ACTION, details, flags, ""),
        )
        .await
        .and_then(|m| m.body().deserialize())
        .map_err(no_answer)
    }

    pub async fn ask(bus: &Connection, me: &str) -> Result<()> {
        // A rule on this computer may allow the action to anyone, as it does for root. A yes nobody gave proves nothing.
        let (allowed, can_ask, _) = check(bus, me, JUST_LOOK).await?;
        if allowed || !can_ask {
            return Err(cannot_ask(
                "This computer's rules do not let the app ask for your password.",
            ));
        }
        match check(bus, me, ASK_THE_USER).await? {
            (true, _, _) => Ok(()),
            // Still to be asked: the desktop has no window for it.
            (false, true, _) => Err(cannot_ask(
                "Your desktop has no window to ask for your password.",
            )),
            (false, false, _) => Err(not_confirmed()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::error::Kind;
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};

        /// polkit, answering what the test says: to a look first, then to the question.
        struct Fake {
            look: (bool, bool),
            answer: (bool, bool),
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
                let (yes, more) = if flags == JUST_LOOK {
                    self.look
                } else {
                    self.answer
                };
                ((yes, more, HashMap::new()),)
            }
        }

        fn asked(look: (bool, bool), answer: (bool, bool)) -> (Result<()>, Vec<u32>) {
            let log = Arc::new(Mutex::new(Vec::new()));
            let fake = Fake {
                look,
                answer,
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
            let said = zbus::block_on(ask(&app, ":1.7"));
            let log = log.lock().unwrap();
            assert!(log.iter().all(|(action, _)| action == ACTION));
            (said, log.iter().map(|(_, flags)| *flags).collect())
        }

        #[test]
        fn only_a_user_who_was_asked_can_say_yes() {
            const ASKABLE: (bool, bool) = (false, true);
            assert_eq!(asked(ASKABLE, (true, false)), (Ok(()), vec![0, 1]));
            let kind = |(said, flags): (Result<()>, Vec<u32>)| (said.unwrap_err().kind, flags);
            // Closed the window, or a wrong password.
            assert_eq!(
                kind(asked(ASKABLE, (false, false))),
                (Kind::Denied, vec![0, 1])
            );
            // No window to ask in.
            assert_eq!(
                kind(asked(ASKABLE, ASKABLE)),
                (Kind::Unavailable, vec![0, 1])
            );
            // Allowed without asking, and never allowed: the user is not asked and nothing is approved.
            assert_eq!(
                kind(asked((true, false), (true, false))),
                (Kind::Unavailable, vec![0])
            );
            assert_eq!(
                kind(asked((false, false), (true, false))),
                (Kind::Unavailable, vec![0])
            );
        }

        #[test]
        fn the_installed_policy_names_the_action_and_asks_every_time() {
            let policy = include_str!("dev.locksmith.desktop.policy");
            assert!(policy.contains(&format!("<action id=\"{ACTION}\">")));
            assert!(policy.contains("<allow_active>auth_self</allow_active>"));
        }
    }
}
