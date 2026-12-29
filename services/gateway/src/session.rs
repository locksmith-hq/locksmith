//! What ties a call to its session: the agent's token, and what the call says about the conversation it is of. The
//! control plane keeps the sessions and says how they are told apart (`agent_sessions.rs` there); the gateway passes on
//! what it was told, with every use and every event.
//!
//! An agent says its conversation in one of three ways:
//!
//! - in the `_meta` of an MCP call (Codex: `sessionId`);
//! - as the id of the MCP call (Claude Code: `claudecode/toolUseId`), which its hook named a moment before together with
//!   the conversation, by a call of [`HOOK_TOOL`];
//! - in the [`HEADER`] of a request, which `smith` sends when an agent runs it, or in Git's user name (`git.rs`).
//!
//! All of it is the agent's own claim. It tells apart the sessions of that one agent and never lets it do anything.

use arrayvec::ArrayString;
use axum::http::HeaderMap;
use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock, RequestMetaObject};
use serde::ser::SerializeMap as _;
use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::auth::AgentIdentity;
use crate::relay::Relay;

/// The conversation an agent's command line is run in, on a request of `smith`.
pub const HEADER: &str = "x-locksmith-conversation";

/// The tool the hook of an agent calls right before a call: `conversation` and `call`, both ids. It is not in the list of
/// tools, so the agent's model does not know of it, and its name is not one that a server behind the gateway would use.
pub const HOOK_TOOL: &str = "locksmith_conversation";

/// An id as agents give them: letters, digits and `-_.:`, at most 200.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OwnId(ArrayString<200>);

impl OwnId {
    pub fn new(s: &str) -> Option<Self> {
        let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
        if s.is_empty() || !s.bytes().all(good) {
            return None;
        }
        ArrayString::from(s).ok().map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for OwnId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// What a call says about its conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Said {
    Conversation(OwnId),
    /// Its own id only.
    Call(OwnId),
}

impl Said {
    /// What a request of `smith` says.
    pub fn by_header(headers: &HeaderMap) -> Option<Self> {
        let id = headers.get(HEADER)?.to_str().ok()?;
        OwnId::new(id).map(Self::Conversation)
    }

    /// What an MCP call says.
    fn by_meta(meta: &RequestMetaObject) -> Option<Self> {
        let id = |key: &str| meta.0.0.get(key)?.as_str().and_then(OwnId::new);
        id("sessionId")
            .map(Self::Conversation)
            .or_else(|| id("claudecode/toolUseId").map(Self::Call))
    }
}

/// The session of a call, as far as the gateway knows it. Its fields go into the body of what is sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Session {
    /// The token's id (T8), which a revoke refuses. `None` for a token signed before T8 and for a short-lived
    /// credential, which only a pause stops: then there is no session.
    pub jti: Option<Uuid>,
    pub said: Option<Said>,
}

impl Serialize for Session {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(jti) = &self.jti {
            map.serialize_entry("token_jti", jti)?;
            match &self.said {
                Some(Said::Conversation(id)) => map.serialize_entry("conversation", id)?,
                Some(Said::Call(id)) => map.serialize_entry("call_id", id)?,
                None => {}
            }
        }
        map.end()
    }
}

/// `agent` for one MCP call, with what the call says about its conversation.
pub(crate) fn of_call(mut agent: AgentIdentity, meta: &RequestMetaObject) -> AgentIdentity {
    agent.session.said = Said::by_meta(meta).or(agent.session.said);
    agent
}

/// Answers the hook's call: which conversation the agent's next call is of. The agent goes on whatever comes of it, so a
/// failure is only logged.
pub(crate) async fn hook_said(
    relay: &Relay,
    agent: &AgentIdentity,
    request: &CallToolRequestParams,
) -> CallToolResult {
    let id = |name: &str| {
        let value = request.arguments.as_ref()?.get(name)?;
        OwnId::new(value.as_str()?)
    };
    let (Some(conversation), Some(call)) = (id("conversation"), id("call")) else {
        return CallToolResult::error(vec![ContentBlock::text("invalid_arguments")]);
    };
    if relay
        .auth()
        .name_call(agent, conversation, call)
        .await
        .is_err()
    {
        tracing::warn!(agent_id = %agent.agent_id, "conversation of a call not noted");
        return CallToolResult::error(vec![ContentBlock::text("unavailable")]);
    }
    // Nothing for the agent to read.
    CallToolResult::success(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn meta(v: Value) -> RequestMetaObject {
        serde_json::from_value(v).unwrap()
    }

    fn id(s: &str) -> OwnId {
        OwnId::new(s).unwrap()
    }

    #[test]
    fn an_id_is_short_and_plain() {
        assert_eq!(id("ses_4fA.b:c-1").as_str(), "ses_4fA.b:c-1");
        for bad in ["", "a b", "a/b", "é", &"x".repeat(201)] {
            assert_eq!(OwnId::new(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_call_says_its_conversation_or_its_own_id_or_nothing() {
        let codex = meta(json!({ "sessionId": "c-1", "callId": "call_1" }));
        assert_eq!(Said::by_meta(&codex), Some(Said::Conversation(id("c-1"))));
        let claude = meta(json!({ "claudecode/toolUseId": "toolu_1", "progressToken": 2 }));
        assert_eq!(Said::by_meta(&claude), Some(Said::Call(id("toolu_1"))));
        for nothing in [
            json!({ "progressToken": 2 }),
            json!({ "sessionId": 7 }),
            json!({ "sessionId": "a b" }),
        ] {
            assert_eq!(Said::by_meta(&meta(nothing)), None);
        }
    }

    #[test]
    fn a_request_says_it_in_a_header() {
        let mut h = HeaderMap::new();
        assert_eq!(Said::by_header(&h), None);
        h.insert(HEADER, "c-1".parse().unwrap());
        assert_eq!(Said::by_header(&h), Some(Said::Conversation(id("c-1"))));
        h.insert(HEADER, "not an id".parse().unwrap());
        assert_eq!(Said::by_header(&h), None);
    }

    #[test]
    fn without_a_token_id_nothing_is_sent() {
        let jti = Uuid::from_u128(3);
        let sent = |jti, said| serde_json::to_value(Session { jti, said }).unwrap();
        assert_eq!(sent(None, Some(Said::Call(id("c")))), json!({}));
        assert_eq!(sent(Some(jti), None), json!({ "token_jti": jti }));
        assert_eq!(
            sent(Some(jti), Some(Said::Conversation(id("c")))),
            json!({ "token_jti": jti, "conversation": "c" })
        );
        assert_eq!(
            sent(Some(jti), Some(Said::Call(id("c")))),
            json!({ "token_jti": jti, "call_id": "c" })
        );
    }
}
