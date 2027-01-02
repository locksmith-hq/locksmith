//! `ls_hooks::Vault` answered by locksmithd (key names only). Never auto-starts the daemon:
//! a hook must stay fast, and without an unlocked daemon the engine falls back to name and
//! generic-pattern rules.

use ls_ipc::{Client, Request, Response};
use std::cell::RefCell;
use std::path::Path;

/// The daemon refuses a request over `ls_ipc::MAX_FRAME`, so a longer text is asked about in pieces of this size.
const PIECE: usize = ls_ipc::MAX_FRAME as usize / 2;
/// The end of a piece is also the start of the next one, so that a value cut by one is whole in the other.
const SHARED: usize = 64 << 10;

fn pieces(text: &str) -> Vec<&str> {
    let mut all = Vec::new();
    let mut start = 0;
    loop {
        let end = text.floor_char_boundary(start + PIECE);
        all.push(&text[start..end]);
        if end == text.len() {
            return all;
        }
        start = text.floor_char_boundary(end - SHARED);
    }
}

#[derive(Default)]
pub struct DaemonVault {
    client: RefCell<Option<Client>>,
}

impl DaemonVault {
    fn ask(&self, req: &Request) -> Option<Response> {
        let mut c = self.client.borrow_mut();
        if c.is_none() {
            *c = Client::connect_default().ok();
        }
        let r = c.as_mut()?.call(req).ok();
        if r.is_none() {
            *c = None;
        }
        r
    }

    fn keys(&self, req: &Request) -> Option<Vec<String>> {
        match self.ask(req)? {
            Response::Keys { keys } => Some(keys),
            _ => None,
        }
    }

    /// Best effort: record a deny/ask decision in the audit ledger.
    pub fn audit(&self, agent: &str, event: &str, decision: &ls_hooks::Decision, target: &str) {
        let (d, rule) = match decision {
            ls_hooks::Decision::Allow => return,
            ls_hooks::Decision::Deny { rule, .. } => ("deny", *rule),
            ls_hooks::Decision::Ask { rule, .. } => ("ask", *rule),
        };
        let _ = self.ask(&Request::HookAudit {
            agent: agent.into(),
            event: event.into(),
            decision: d.into(),
            rule: rule.into(),
            target: target.into(),
        });
    }
}

impl ls_hooks::Vault for DaemonVault {
    fn keys_in_text(&self, text: &str) -> Option<Vec<String>> {
        let mut found = Vec::new();
        for piece in pieces(text) {
            match self.keys(&Request::ScanText { text: piece.into() }) {
                Some(keys) => found.extend(keys),
                // What was found before still counts.
                None if found.is_empty() => return None,
                None => break,
            }
        }
        Some(found)
    }

    fn keys_in_file(&self, path: &Path) -> Option<Vec<String>> {
        let abs = std::path::absolute(path).ok()?;
        self.keys(&Request::ScanPath { path: abs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_text_is_asked_about_in_pieces_that_fit_a_request() {
        let value = "pelican-orbit-93-tangerine";
        // Two bytes a letter, and the value across the end of the first piece.
        let before = "é".repeat((PIECE - 10) / 2);
        let text = format!("{before}{value}{}", "é".repeat(PIECE));
        let all = pieces(&text);
        assert!(all.len() > 2);
        assert!(all.iter().any(|p| p.contains(value)));
        assert!(text.starts_with(all[0]) && text.ends_with(all[all.len() - 1]));
        for p in all {
            let text = p.to_owned();
            assert!(ls_ipc::write_frame(&mut Vec::new(), &Request::ScanText { text }).is_ok());
        }
    }

    #[test]
    fn a_short_text_is_one_piece() {
        assert_eq!(pieces("hello"), ["hello"]);
        assert_eq!(pieces(""), [""]);
    }
}
