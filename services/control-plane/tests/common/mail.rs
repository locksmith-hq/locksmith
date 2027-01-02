//! Email in the tests.

use std::sync::Mutex;

use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};

/// A mailer that keeps what it was given.
#[derive(Default)]
pub struct Outbox(pub Mutex<Vec<OutboundMail>>);

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}
