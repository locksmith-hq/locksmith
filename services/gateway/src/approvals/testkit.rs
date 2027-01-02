use std::sync::Mutex;

use super::*;

/// The approval every answer of [`StubApprovals`] is about.
pub const APPROVAL: &str = "apv_abcdefghij1234";

/// Gives every held action the answer that is set, and remembers what it was asked.
#[derive(Default)]
pub struct StubApprovals {
    pub answer: Mutex<Option<Held>>,
    pub status: Mutex<Option<Status>>,
    pub asked: Mutex<Vec<HeldAction>>,
    pub released: Mutex<Vec<String>>,
}

impl StubApprovals {
    pub fn answers(&self, held: fn(Option<String>) -> Held) {
        *self.answer.lock().unwrap() = Some(held(Some(APPROVAL.into())));
    }

    /// The previews of what was asked, in order.
    pub fn previews(&self) -> Vec<serde_json::Value> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|a| a.preview.clone()).collect()
    }
}

impl ApprovalSource for StubApprovals {
    fn held<'a>(&'a self, _call: HeldCall<'a>) -> HeldFuture<'a> {
        Box::pin(async { None })
    }

    fn action(&self, action: HeldAction) -> HeldFuture<'_> {
        self.asked.lock().unwrap().push(action);
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(async move { answer })
    }

    fn release(
        &self,
        _agent_id: Uuid,
        approval_id: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.released.lock().unwrap().push(approval_id);
        Box::pin(async {})
    }

    fn status<'a>(
        &'a self,
        _agent_id: Uuid,
        _approval_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Option<Status>> + Send + 'a>> {
        let status = *self.status.lock().unwrap();
        Box::pin(async move { status })
    }
}

/// A console at `https://console.test`, for the links.
pub fn console() -> std::sync::Arc<crate::mcp_upstream::elicit::Elicitation> {
    use crate::mcp_upstream::elicit::{Elicitation, Sealer};
    std::sync::Arc::new(Elicitation::new(
        Sealer::ephemeral(),
        Some("https://console.test/".parse().unwrap()),
    ))
}

/// Limits that say this of each kind of access and allow every HTTP call.
pub fn limits(git: &str, databases: &str, cloud: &str) -> ls_agent_token::limits::Limits {
    serde_json::from_value(serde_json::json!({"v": 2, "rules": [], "git": git,
            "databases": databases, "cloud": cloud, "mcp": "rules"}))
    .unwrap()
}
