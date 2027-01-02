//! A conversation with a language model, as a person would read it. A request to a model holds everything said so far,
//! and an answer comes in hundreds of small pieces: here the first gives only what is new, and the second one text.
use crate::hooks::asks;
use crate::logs::{self, Found, Log, What, is_id, named};
use crate::row::{Act, Source};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt::Write as _;

/// A question or an answer unpacks to no more than this.
const UNPACKED: usize = 16 << 20;
/// One message of many must not leave no room for the others.
const OF_ONE: usize = 1200;

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// The head of a web message and what follows it.
fn parts(b: &[u8]) -> Option<(&str, &[u8])> {
    let at = b.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&b[..at]).ok()?;
    let first = head.split("\r\n").next()?;
    (first.starts_with("HTTP/") || first.contains(" HTTP/")).then_some((head, &b[at + 4..]))
}

/// Without the lengths a body that is sent in chunks has in it. Gives also whether the last one is there.
fn whole(mut b: &[u8]) -> (Vec<u8>, bool) {
    let mut out = vec![];
    loop {
        let line = b.iter().take(20).position(|c| *c == b'\n');
        let long = line.and_then(|at| {
            let line = std::str::from_utf8(&b[..at]).ok()?;
            let long = usize::from_str_radix(line.split(';').next()?.trim(), 16).ok()?;
            Some((at + 1, long))
        });
        let Some((at, long)) = long else {
            return (out, false);
        };
        if long == 0 {
            return (out, true);
        }
        b = &b[at..];
        out.extend(&b[..long.min(b.len())]);
        let Some(rest) = long.checked_add(2).and_then(|n| b.get(n..)) else {
            return (out, false);
        };
        b = rest;
    }
}

/// As much as is there of a body that was packed in one of the ways that `Content-Encoding` can name. That some servers
/// leave the head of a `deflate` out is after `http_decompressor.rs` of AgentSight (MIT, see `THIRD_PARTY.md`).
fn unpack(how: &str, b: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let read = |from: &mut dyn Read| {
        let mut out = vec![];
        // The end may be missing: what came before it is kept.
        let _ = from.take(UNPACKED as u64).read_to_end(&mut out);
        (!out.is_empty()).then_some(out)
    };
    match how {
        "gzip" | "x-gzip" => gunzip(b),
        "br" => read(&mut brotli_decompressor::Decompressor::new(b, 4096)),
        "zstd" => read(&mut ruzstd::decoding::StreamingDecoder::new(b).ok()?),
        "deflate" => {
            use miniz_oxide::inflate as z;
            let has_head = b.len() > 1
                && b[0] & 15 == 8
                && u16::from_be_bytes([b[0], b[1]]).is_multiple_of(31);
            let got = if has_head {
                z::decompress_to_vec_zlib_with_limit(b, UNPACKED)
            } else {
                z::decompress_to_vec_with_limit(b, UNPACKED)
            };
            Some(got.unwrap_or_else(|e| e.output))
        }
        _ => None,
    }
}

/// As much as can be unpacked of something packed with gzip.
fn gunzip(b: &[u8]) -> Option<Vec<u8>> {
    let flags = *b.strip_prefix(&[0x1f, 0x8b, 8])?.first()?;
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + usize::from(*b.get(at)?) + (usize::from(*b.get(at + 1)?) << 8);
    }
    for name in [8, 16] {
        if flags & name != 0 {
            at += b.get(at..)?.iter().position(|c| *c == 0)? + 1;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    let packed = b.get(at..)?;
    Some(
        miniz_oxide::inflate::decompress_to_vec_with_limit(packed, UNPACKED)
            .unwrap_or_else(|e| e.output),
    )
}

/// The same message with its body as it was before it was packed and cut for the way. `None`: it was not.
pub fn opened(b: &[u8]) -> Option<Vec<u8>> {
    let (head, body) = parts(b)?;
    let chunked = header(head, "transfer-encoding").is_some_and(|v| v.contains("chunked"));
    let packed = header(head, "content-encoding").map(str::to_ascii_lowercase);
    if !chunked && packed.is_none() {
        return None;
    }
    let mut body = if chunked {
        whole(body).0
    } else {
        body.to_vec()
    };
    // The last way that is named was the last one used.
    for how in packed.iter().flat_map(|p| p.rsplit(',')) {
        if let Some(b) = unpack(how.trim(), &body) {
            body = b;
        }
    }
    let mut out = head.as_bytes().to_vec();
    out.extend(b"\r\n\r\n");
    out.extend(body);
    Some(out)
}

/// An answer that is still being written: more of it may come after a long pause.
pub fn unfinished(b: &[u8]) -> bool {
    if !b.starts_with(b"HTTP/") {
        return false;
    }
    let chunked = |head| header(head, "transfer-encoding").is_some_and(|v| v.contains("chunked"));
    // Its last piece can only be read when it is unpacked.
    let open = parts(b)
        .filter(|(head, _)| header(head, "content-encoding").is_some() && !chunked(head))
        .and_then(|_| opened(b));
    parts(open.as_deref().unwrap_or(b)).is_some_and(|(head, body)| {
        // Its name, or its kind at the beginning of the last piece, which can be long.
        let last = body.trim_ascii_end();
        let last = &last[last.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1)..];
        let end = String::from_utf8_lossy(&last[..last.len().min(200)]);
        header(head, "content-type").is_some_and(|v| v.contains("event-stream"))
            && if chunked(head) {
                !whole(body).1
            } else {
                !["[DONE]", "message_stop", "response.completed"]
                    .iter()
                    .any(|e| end.contains(e))
            }
    })
}

fn cut(s: &str) -> &str {
    s.char_indices().nth(OF_ONE).map_or(s, |(i, _)| &s[..i])
}

/// The text of a message or of a part of one, whichever provider's form it has.
fn text(v: &Value, out: &mut String) {
    let mut say = |before: &str, s: &str| {
        if !s.is_empty() {
            let more = if cut(s).len() < s.len() { "…" } else { "" };
            let _ = writeln!(out, "{before}{}{more}", cut(s));
        }
    };
    match v {
        Value::String(s) => say("", s),
        Value::Array(a) => a.iter().for_each(|v| text(v, out)),
        Value::Object(o) => {
            // A tool is called: with an object, or with a text that holds one.
            let call = ["function", "functionCall"]
                .iter()
                .find_map(|k| o.get(*k))
                .unwrap_or(v);
            let given = ["input", "arguments", "args"]
                .iter()
                .find_map(|k| call.get(*k));
            if let (Some(name), Some(given)) = (call["name"].as_str(), given) {
                let given = given
                    .as_str()
                    .map_or_else(|| given.to_string(), str::to_owned);
                return say(&format!("calls {name}: "), &given);
            }
            for k in [
                "text",
                "thinking",
                "reasoning_content",
                "content",
                "parts",
                "output",
                "functionResponse",
                "response",
                "result",
                "tool_calls",
            ] {
                if let Some(v) = o.get(k) {
                    text(v, out);
                }
            }
        }
        _ => {}
    }
}

/// Who said a message.
fn who(m: &Value) -> &str {
    m["role"]
        .as_str()
        .or_else(|| m["type"].as_str())
        .unwrap_or("message")
}

fn asked(body: &Value) -> Option<String> {
    let said = ["messages", "input", "contents"]
        .iter()
        .find_map(|k| body.get(*k))?;
    let model = body["model"].as_str();
    let mut out = String::new();
    if let Some(said) = said.as_str() {
        let _ = writeln!(out, "To {}\nuser: {}", model?, cut(said));
        return Some(out);
    }
    let said = said.as_array()?;
    // Others use these names too.
    if model.is_none() && body.get("contents").is_none()
        // The rest of the conversation is kept by the model's side.
        || !said.iter().any(|m| m["role"].is_string()) && !body["previous_response_id"].is_string()
    {
        return None;
    }
    let of_model = |m: &Value| {
        matches!(
            who(m),
            "assistant" | "model" | "reasoning" | "function_call"
        ) || who(m).ends_with("_call")
    };
    let new = said.iter().rposition(of_model).map_or(0, |i| i + 1);
    let _ = writeln!(
        out,
        "To {}, message {} of the conversation",
        model.unwrap_or("a model"),
        said.len()
    );
    for m in &said[new..] {
        let mut t = String::new();
        text(m, &mut t);
        if !t.is_empty() {
            let _ = write!(out, "{}: {t}", who(m));
        }
    }
    Some(out)
}

/// One piece of an answer. `false`: it is of no form this knows.
fn piece(v: &Value, out: &mut String) -> bool {
    let tool = |out: &mut String, name: &Value| {
        if let Some(n) = name.as_str() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            let _ = write!(out, "calls {n}: ");
        }
    };
    let say = |out: &mut String, v: &Value| out.push_str(v.as_str().unwrap_or(""));
    if let Some(choices) = v["choices"].as_array() {
        for d in choices.iter().map(|c| &c["delta"]) {
            say(out, &d["reasoning_content"]);
            say(out, &d["content"]);
            for f in d["tool_calls"].as_array().into_iter().flatten() {
                tool(out, &f["function"]["name"]);
                say(out, &f["function"]["arguments"]);
            }
        }
        return true;
    }
    if let Some(c) = v["candidates"].as_array() {
        for p in c.iter().filter_map(|c| c["content"]["parts"].as_array()) {
            for p in p {
                if p["functionCall"].is_object() {
                    tool(out, &p["functionCall"]["name"]);
                    let _ = write!(out, "{}", p["functionCall"]["args"]);
                }
                say(out, &p["text"]);
            }
        }
        return true;
    }
    let kind = v["type"].as_str().unwrap_or("");
    match kind {
        "content_block_start" => {
            let b = &v["content_block"];
            if b["type"] == "text" || b["type"] == "thinking" {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                say(out, &b["text"]);
            } else {
                tool(out, &b["name"]);
            }
        }
        "content_block_delta" => {
            for k in ["text", "thinking", "partial_json"] {
                say(out, &v["delta"][k]);
            }
        }
        "response.output_item.added" => tool(out, &v["item"]["name"]),
        // What was said, reasoned and given to a tool. The whole comes again at the end, with other names.
        k if k.starts_with("response.") && k.ends_with(".delta") => say(out, &v["delta"]),
        "error" => {
            let _ = write!(out, "error: {}", v["error"]["message"]);
        }
        k => return k.starts_with("response.") || k.starts_with("message_") || k == "ping",
    }
    true
}

/// What a request asked of a model, or what the model answered. `None`: the message is of another kind.
pub fn told(b: &[u8]) -> Option<String> {
    let (head, body) = parts(b)?;
    let first = head.split("\r\n").next()?;
    if !first.starts_with("HTTP/") {
        let asked = asked(&serde_json::from_slice(body).ok()?)?;
        return Some(format!("{first}\n{asked}"));
    }
    let mut out = String::new();
    if header(head, "content-type").is_some_and(|v| v.contains("event-stream")) {
        let body = String::from_utf8_lossy(body);
        let pieces = body
            .lines()
            .filter_map(|l| serde_json::from_str(l.strip_prefix("data:")?).ok());
        let mut any = false;
        for v in pieces {
            any |= piece(&v, &mut out);
        }
        any.then_some(())?;
    } else {
        let v: Value = serde_json::from_slice(body).ok()?;
        let answer = |v: &Value| v["choices"][0].get("message").cloned();
        let said = answer(&v)
            .or_else(|| v["candidates"][0].get("content").cloned())
            .or_else(|| (v["role"] == "assistant").then(|| v["content"].clone()))
            .or_else(|| (v["object"] == "response").then(|| v["output"].clone()))?;
        text(&said, &mut out);
    }
    Some(format!("{first}\n{out}"))
}

/// The conversation that a question to a model is of, in the words of the agent that asks. One of a helper is of the
/// conversation it was begun from. That agents say it in the body too, and in which forms, is after `ext/session` of AgentSight
/// (MIT, see `THIRD_PARTY.md`).
fn session(head: &str, body: &Value) -> Option<String> {
    let json = |s: &str| serde_json::from_str::<Value>(s).ok();
    let id = |s: &str| Some(s.trim()).filter(|s| is_id(s)).map(str::to_owned);
    let named = |v: &Value| named(v).map(str::to_owned);
    let heads = [
        "x-claude-code-session-id",
        "x-opencode-parent-session-id",
        "x-parent-session-id",
        "x-opencode-session-id",
        "x-session-id",
    ];
    let codex = header(head, "x-codex-turn-metadata").and_then(json);
    // Codex has a model find the name of a conversation. That is a question by itself, and none of the user's.
    if codex
        .as_ref()
        .is_some_and(|v| v["thread_source"] == "thread_title")
    {
        return None;
    }
    let user = || {
        let user = body["metadata"]["user_id"].as_str()?;
        json(user).and_then(|v| named(&v)).or_else(|| {
            let (_, last) = user.rsplit_once("_session_")?;
            id(last)
        })
    };
    codex
        .and_then(|v| named(&v))
        .or_else(|| heads.iter().find_map(|h| id(header(head, h)?)))
        .or_else(|| named(&body["client_metadata"]))
        .or_else(|| named(&body["metadata"]))
        .or_else(user)
        .or_else(|| named(body))
}

/// The tool calls in what goes between an agent and its model. The model asks for each with an id, and the agent sends
/// what came of it under the same one.
pub struct Calls {
    log: Log,
    /// What tells the calls of this program from those of others while it does not say whose they are.
    name: String,
    /// The conversation of each question whose answer may still come, by its connection. The newest last.
    open: Vec<((u64, u32), Option<String>)>,
    /// When the last question of each conversation was sent.
    asked: HashMap<Option<String>, u64>,
    /// How many calls the conversation had then, for an API that gives them no id.
    before: usize,
}

impl Calls {
    /// Of one program, which can have several conversations at once.
    pub fn new(agent: &str, pid: u32, since: u64) -> Self {
        let name = format!("model-{pid}");
        Self {
            log: Log::new(agent, &name, since, Source::Model),
            name,
            open: vec![],
            asked: HashMap::new(),
            before: 0,
        }
    }

    fn is_of(&mut self, session: Option<&str>) {
        match session {
            Some(s) => self.log.is_of(s),
            None => self.log.is_of_nobody(self.name.clone()),
        }
    }

    /// What is new in one question or answer, which began at `t`. `of`: its connection, which an answer shares with its
    /// question.
    pub fn take(&mut self, t: u64, of: (u64, u32), b: &[u8]) -> Vec<(u64, Act)> {
        let unpacked = opened(b);
        let Some((head, body)) = parts(unpacked.as_deref().unwrap_or(b)) else {
            return vec![];
        };
        let mut found = vec![];
        if head.starts_with("HTTP/") {
            // An answer does not say whose it is. When its question was not seen, nobody knows.
            let its = self.open.iter().rfind(|o| o.0 == of);
            let its = its.and_then(|o| o.1.clone());
            self.is_of(its.as_deref());
            if header(head, "content-type").is_some_and(|v| v.contains("event-stream")) {
                self.stream(&String::from_utf8_lossy(body), &mut found);
            } else if let Ok(v) = serde_json::from_slice(body) {
                logs::find(&v, None, 0, &mut found);
                self.unnamed(&v, &mut found);
            }
            return self.log.tell(found, t);
        }
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return vec![];
        };
        if asked(&v).is_none() {
            return vec![];
        }
        let session = session(head, &v);
        self.is_of(session.as_deref());
        self.open.retain(|o| o.0 != of);
        if self.open.len() >= 1000 {
            self.open.remove(0);
        }
        self.open.push((of, session.clone()));
        let before = self.asked.insert(session, t).unwrap_or(0);
        for k in ["messages", "input", "contents"] {
            if let Some(v) = v.get(k) {
                logs::find(v, None, 0, &mut found);
            }
        }
        if v.get("contents").is_some() {
            self.before = 0;
            self.unnamed(&v["contents"], &mut found);
        }
        // A call whose answer was not seen is known from the next question. It ran after the last one was sent. In the
        // first question they are of before: what came of them then is not in this recording.
        for f in &mut found {
            if matches!(f.what, What::Call { .. }) {
                f.t = Some(before);
            }
        }
        let says = self.log.says().map(|a| (t, a));
        says.into_iter().chain(self.log.tell(found, t)).collect()
    }

    /// An answer that comes in pieces: the input of a call is the text of several.
    fn stream(&mut self, body: &str, found: &mut Vec<Found>) {
        // Its number in the answer, its id, the tool and the input so far.
        let mut open: Vec<(u64, String, String, String)> = vec![];
        let word = |v: &Value| v.as_str().unwrap_or("").to_owned();
        for l in body.lines() {
            let Some(v) = l
                .strip_prefix("data:")
                .and_then(|l| serde_json::from_str::<Value>(l).ok())
            else {
                continue;
            };
            let n = v["index"].as_u64().unwrap_or(0);
            match v["type"].as_str().unwrap_or("") {
                "content_block_start" if v["content_block"]["type"] == "tool_use" => {
                    let b = &v["content_block"];
                    let given = b["input"].as_object().filter(|o| !o.is_empty());
                    let given = given.map_or(String::new(), |_| b["input"].to_string());
                    open.push((n, word(&b["id"]), word(&b["name"]), given));
                }
                "content_block_delta" => {
                    if let (Some(more), Some(c)) = (
                        v["delta"]["partial_json"].as_str(),
                        open.iter_mut().rfind(|c| c.0 == n),
                    ) {
                        c.3.push_str(more);
                    }
                }
                "response.output_item.done" => logs::find(&v["item"], None, 0, found),
                _ => {}
            }
            for d in v["choices"].as_array().into_iter().flatten() {
                for f in d["delta"]["tool_calls"].as_array().into_iter().flatten() {
                    let n = f["index"].as_u64().unwrap_or(0);
                    if let Some(id) = f["id"].as_str().filter(|i| !i.is_empty())
                        && !open.iter().any(|c| c.1 == id)
                    {
                        open.push((n, id.into(), word(&f["function"]["name"]), String::new()));
                    }
                    if let (Some(more), Some(c)) = (
                        f["function"]["arguments"].as_str(),
                        open.iter_mut().rfind(|c| c.0 == n),
                    ) {
                        c.3.push_str(more);
                    }
                }
            }
            if v["candidates"].is_array() {
                self.unnamed(&v, found);
            }
        }
        for (_, id, tool, given) in open {
            let given = Value::String(given);
            let asks = logs::input(Some(&given));
            let starts = crate::sub::starts(&tool, Some(&given));
            if !id.is_empty() {
                found.push(Found {
                    t: None,
                    id,
                    what: What::Call { tool, asks, starts },
                });
            }
        }
    }

    /// Gemini's API: a call has no id, so its place in the conversation is its name.
    fn unnamed(&mut self, v: &Value, found: &mut Vec<Found>) {
        let mut answers = 0;
        let all = match v.as_array() {
            Some(a) => a.iter().collect(),
            None => vec![&v["candidates"][0]["content"]],
        };
        let parts = all.iter().filter_map(|m| m["parts"].as_array()).flatten();
        for p in parts {
            if let Some(f) = p.get("functionCall") {
                self.before += 1;
                found.push(Found {
                    t: None,
                    id: format!("call {}", self.before),
                    what: What::Call {
                        tool: f["name"].as_str().unwrap_or("unknown").into(),
                        asks: asks(&f["args"]),
                        starts: crate::sub::starts(
                            f["name"].as_str().unwrap_or(""),
                            Some(&f["args"]),
                        ),
                    },
                });
            } else if let Some(f) = p.get("functionResponse") {
                answers += 1;
                let said = f["response"].to_string();
                let ended = said.split("Exit Code: ").nth(1);
                found.push(Found {
                    t: None,
                    id: format!("call {answers}"),
                    what: What::Answer {
                        ok: Some(
                            f["response"].get("error").is_none()
                                && ended.is_none_or(|n| n.starts_with('0')),
                        ),
                        bytes: said.len() as u64,
                    },
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(pieces: &[&str]) -> Vec<u8> {
        let mut b =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        for p in pieces {
            let p = format!("event: x\ndata: {p}\n\n");
            b.extend(format!("{:x}\r\n{p}\r\n", p.len()).bytes());
        }
        b
    }

    fn answer(pieces: &[&str]) -> String {
        told(&opened(&stream(pieces)).unwrap()).unwrap()
    }

    #[test]
    fn an_answer_in_pieces_is_one_text() {
        let claude = answer(&[
            r#"{"type":"message_start","message":{"role":"assistant"}}"#,
            r#"{"type":"content_block_start","content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"I will "}}"#,
            r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"run it."}}"#,
            r#"{"type":"content_block_start","content_block":{"type":"tool_use","name":"Bash"}}"#,
            r#"{"type":"content_block_delta","delta":{"partial_json":"{\"command\":"}}"#,
            r#"{"type":"content_block_delta","delta":{"partial_json":"\"ls\"}"}}"#,
        ]);
        let chat = answer(&[
            r#"{"choices":[{"delta":{"content":"I will "}}]}"#,
            r#"{"choices":[{"delta":{"content":"run it."}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"function":{"name":"Bash","arguments":"{\"command\":"}}]}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"\"ls\"}"}}]}}]}"#,
            "[DONE]",
        ]);
        let responses = answer(&[
            r#"{"type":"response.created"}"#,
            r#"{"type":"response.output_text.delta","delta":"I will run it."}"#,
            r#"{"type":"response.output_item.added","item":{"type":"function_call","name":"Bash"}}"#,
            r#"{"type":"response.function_call_arguments.delta","delta":"{\"command\":\"ls\"}"}"#,
        ]);
        let gemini = answer(&[
            r#"{"candidates":[{"content":{"parts":[{"text":"I will run it."}]}}]}"#,
            r#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"Bash","args":{"command":"ls"}}}]}}]}"#,
        ]);
        for a in [claude, chat, responses, gemini] {
            assert_eq!(
                a,
                "HTTP/1.1 200 OK\nI will run it.\ncalls Bash: {\"command\":\"ls\"}"
            );
        }
    }

    #[test]
    fn a_request_gives_what_is_new_in_it() {
        let ask =
            |body: &str| told(format!("POST /v1/x HTTP/1.1\r\nHost: a\r\n\r\n{body}").as_bytes());
        assert_eq!(
            ask(r#"{"model":"m","messages":[{"role":"user","content":"old"},
                {"role":"assistant","content":[{"type":"tool_use","name":"Bash","input":{}}]},
                {"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":"2187"}]}]}]}"#)
            .unwrap(),
            "POST /v1/x HTTP/1.1\nTo m, message 3 of the conversation\nuser: 2187\n"
        );
        assert_eq!(
            ask(r#"{"model":"m","input":[{"role":"user","content":"old"},
                {"type":"function_call","name":"sh","arguments":"{}"},
                {"type":"function_call_output","output":"2187"}]}"#)
            .unwrap(),
            "POST /v1/x HTTP/1.1\nTo m, message 3 of the conversation\nfunction_call_output: 2187\n"
        );
        assert_eq!(
            ask(r#"{"model":"m","input":"hi"}"#).unwrap(),
            "POST /v1/x HTTP/1.1\nTo m\nuser: hi\n"
        );
        assert_eq!(ask(r#"{"messages":["a"]}"#), None);
        assert_eq!(ask(r#"{"messages":[{"role":"user"}]}"#), None);
        assert_eq!(ask("name=value"), None);
        let long = "a".repeat(OF_ONE + 1);
        let long = ask(&format!(
            r#"{{"model":"m","messages":[{{"role":"user","content":"{long}"}}]}}"#
        ));
        assert!(long.unwrap().ends_with("a…\n"));
    }

    #[test]
    fn an_answer_in_one_piece_is_read_too() {
        let get = |body: &str| {
            told(format!("HTTP/2 200\r\ncontent-type: application/json\r\n\r\n{body}").as_bytes())
        };
        for body in [
            r#"{"role":"assistant","content":[{"type":"text","text":"hi"}]}"#,
            r#"{"choices":[{"message":{"role":"assistant","content":"hi"}}]}"#,
            r#"{"object":"response","output":[{"type":"message","content":[{"text":"hi"}]}]}"#,
            r#"{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}"#,
        ] {
            assert_eq!(get(body).unwrap(), "HTTP/2 200\nhi\n");
        }
        let call = r#"{"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"sh","arguments":"{}"}}]}}]}"#;
        assert_eq!(get(call).unwrap(), "HTTP/2 200\ncalls sh: {}\n");
        assert_eq!(get(r#"{"ok":true}"#), None);
    }

    #[test]
    fn a_packed_body_is_unpacked_as_far_as_it_is_there() {
        let packed =
            miniz_oxide::deflate::compress_to_vec(b"{\"some\":\"text that is long enough\"}", 6);
        let mut b =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08\x0c\0\0\0\0\0\x03"
                .to_vec();
        b.extend(b"\x02\0xxname\0");
        b.extend(&packed);
        assert!(
            opened(&b)
                .unwrap()
                .ends_with(b"\"text that is long enough\"}")
        );
        for end in 0..b.len() {
            opened(&b[..end]);
        }
        assert_eq!(opened(b"HTTP/1.1 200 OK\r\n\r\nhi"), None);
        // What says it is packed and is not stays as it is.
        let not = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nhi";
        assert!(opened(not).unwrap().ends_with(b"\r\n\r\nhi"));
    }

    #[test]
    fn every_way_to_pack_a_body_is_unpacked() {
        let hex = |s: &str| -> Vec<u8> {
            let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
            (0..s.len()).step_by(2).map(byte).collect()
        };
        let zlib = hex(
            "789c4b492c49b452a8562acecf4d55b2522a49ad285128c9482c51c82c56c8c9cf4b5748cdcb2f4dcfd041a3956ab9b80065ad1423",
        );
        let all = [
            (
                "br",
                hex(
                    "1b3a00c08cc3b8f1daf868b1738c50e9ad0092b6a7457458fa82430ed8bf28c0f086b505b47a29470898539adc415b374ce78d0e",
                ),
            ),
            (
                "zstd",
                hex(
                    "28b52ffd203b9d0100c402646174613a207b22736f6d65223a22746578742074686174206973206c6f6e6720656e6f7567682c227d0a0a01005857ca",
                ),
            ),
            ("deflate", zlib.clone()),
            // As some servers send it.
            ("Deflate", zlib[2..].to_vec()),
        ];
        let said = "data: {\"some\":\"text that is long enough, enough, enough\"}\n\n";
        for (how, packed) in all {
            let mut b = format!(
                "HTTP/2 200\r\ncontent-type: text/event-stream\r\ncontent-encoding: {how}\r\n\r\n"
            )
            .into_bytes();
            let head = b.len();
            b.extend(&packed);
            let open = opened(&b).unwrap();
            assert_eq!(String::from_utf8_lossy(&open[head..]), said, "{how}");
            assert!(unfinished(&b));
            for end in 0..b.len() {
                opened(&b[..end]);
            }
        }
    }

    #[test]
    fn an_answer_is_finished_with_its_last_piece() {
        let mut b = stream(&["{}"]);
        assert!(unfinished(&b));
        b.extend(b"0\r\n\r\n");
        assert!(!unfinished(&b));
        assert!(!unfinished(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi"
        ));
        assert!(!unfinished(b"anything"));
        let two = b"HTTP/2 200\r\ncontent-type: text/event-stream\r\n\r\ndata: ";
        assert!(unfinished(two));
        assert!(!unfinished(&[two, &b"[DONE]\n\n"[..]].concat()));
    }

    fn calls(c: &mut Calls, t: u64, b: &[u8]) -> Vec<String> {
        let say = |(t, a)| match a {
            Act::Call {
                id,
                tool,
                asks,
                source: Source::Model,
                ..
            } => format!("{t} {id} {tool} {asks:?}"),
            Act::Answer { id, tool, ok, .. } => format!("{t} {id} {tool} {ok:?}"),
            Act::Session { session, .. } => format!("{t} works on {session}"),
            a => panic!("{a:?}"),
        };
        c.take(t, (1, 0), b).into_iter().map(say).collect()
    }

    fn question(body: &str) -> Vec<u8> {
        format!("POST /v1/x HTTP/1.1\r\nHost: a\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn a_call_has_the_id_that_the_model_gave_it_whatever_the_api() {
        let claude = [
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"a","name":"Bash","input":{}}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"partial_json":"{\"command\":"}}"#,
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"b","name":"Bash","input":{"command":"ls"}}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"partial_json":"\"pwd\"}"}}"#,
        ];
        let chat = [
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"Bash","arguments":"{\"command\":"}}]}}]}"#,
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"pwd\"}"}},{"index":1,"id":"b","function":{"name":"Bash","arguments":"{\"command\":\"ls\"}"}}]}}]}"#,
            "[DONE]",
        ];
        let responses = [
            r#"{"type":"response.output_item.done","item":{"type":"function_call","call_id":"a","name":"Bash","arguments":"{\"command\":\"pwd\"}"}}"#,
            r#"{"type":"response.output_item.done","item":{"type":"function_call","call_id":"b","name":"Bash","arguments":"{\"command\":\"ls\"}"}}"#,
        ];
        for (answer, question_) in [
            (
                &claude[..],
                r#"{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"b","is_error":true}]}]}"#,
            ),
            (
                &chat,
                r#"{"model":"m","messages":[{"role":"tool","tool_call_id":"b","content":"Exit code: 1"}]}"#,
            ),
            (
                &responses,
                r#"{"model":"m","input":[{"role":"user"},{"type":"function_call_output","call_id":"b","output":"Exit code: 1"}]}"#,
            ),
        ] {
            let mut c = Calls::new("x", 7, 0);
            assert_eq!(
                calls(&mut c, 5, &stream(answer)),
                [r#"5 a Bash ["pwd"]"#, r#"5 b Bash ["ls"]"#]
            );
            assert_eq!(
                calls(&mut c, 9, &question(question_)),
                ["9 b Bash Some(false)"]
            );
            assert!(calls(&mut c, 10, &question(question_)).is_empty());
        }
    }

    #[test]
    fn a_call_without_an_id_has_its_place_in_the_conversation() {
        let mut c = Calls::new("x", 7, 0);
        let ask = |more: &str| {
            question(&format!(
                r#"{{"contents":[{{"role":"user","parts":[{{"text":"x"}}]}}{more}]}}"#
            ))
        };
        assert!(calls(&mut c, 1, &ask("")).is_empty());
        let call =
            r#"{"role":"model","parts":[{"functionCall":{"name":"sh","args":{"command":"ls"}}}]}"#;
        let answer = format!(r#"{{"candidates":[{{"content":{call}}}]}}"#);
        assert_eq!(
            calls(&mut c, 2, &stream(&[&answer])),
            [r#"2 call 1 sh ["ls"]"#]
        );
        let went = r#"{"parts":[{"functionResponse":{"name":"sh","response":{"output":"Exit Code: 2"}}}]}"#;
        let more = format!(",{call},{went}");
        assert_eq!(calls(&mut c, 3, &ask(&more)), ["3 call 1 sh Some(false)"]);
        assert_eq!(
            calls(&mut c, 4, &stream(&[&answer])),
            [r#"4 call 2 sh ["ls"]"#]
        );
        // The answer with the third was not seen: it came after the last question.
        assert_eq!(
            calls(&mut c, 9, &ask(&format!("{more}{more}{more}"))),
            [
                "9 call 2 sh Some(false)",
                r#"3 call 3 sh ["ls"]"#,
                "9 call 3 sh Some(false)"
            ]
        );
    }

    #[test]
    fn what_was_asked_before_the_recording_and_what_is_no_talk_with_a_model_is_left_out() {
        let mut c = Calls::new("x", 7, 3);
        let old = r#"[{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"B","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"a"}]}]"#;
        assert!(
            calls(
                &mut c,
                5,
                &question(&format!(r#"{{"model":"m","messages":{old}}}"#))
            )
            .is_empty()
        );
        let mut c = Calls::new("x", 7, 3);
        assert!(calls(&mut c, 5, &question(&format!(r#"{{"saved":{old}}}"#))).is_empty());
        assert!(calls(&mut c, 5, b"hello").is_empty());
        assert!(calls(&mut c, 5, &question("{")).is_empty());
        let whole = r#"{"role":"assistant","content":[{"type":"tool_use","id":"a","name":"B","input":{"command":"ls"}}]}"#;
        let whole = format!("HTTP/1.1 200 OK\r\n\r\n{whole}");
        assert_eq!(calls(&mut c, 6, whole.as_bytes()), [r#"6 a B ["ls"]"#]);
    }

    /// What real agents sent, with other ids: Claude Code 2.1, Codex 0.180, `OpenCode` 1.19.
    #[test]
    fn a_question_says_which_conversation_it_is_of() {
        let of = |head: &str, body: &str| session(head, &serde_json::from_str(body).unwrap());
        let post = |h: &str| format!("POST /v1/x HTTP/1.1\r\nHost: a\r\n{h}");
        for (head, body, id) in [
            ("X-Claude-Code-Session-Id: a", "{}", Some("a")),
            (
                "",
                r#"{"metadata":{"user_id":"{\"device_id\":\"d\",\"session_id\":\"a\"}"}}"#,
                Some("a"),
            ),
            (
                "",
                r#"{"metadata":{"user_id":"user_1_account__session_a-1"}}"#,
                Some("a-1"),
            ),
            ("", r#"{"metadata":{"user_id":"user_1"}}"#, None),
            (
                r#"x-codex-turn-metadata: {"session_id":"a","thread_id":"helper"}"#,
                "{}",
                Some("a"),
            ),
            // Codex asks for a name of the conversation in one that nobody sees.
            (
                "session-id: b\r\nx-codex-turn-metadata: {\"session_id\":\"b\",\"thread_source\":\"thread_title\"}",
                "{}",
                None,
            ),
            (
                "",
                r#"{"prompt_cache_key":"no","client_metadata":{"session_id":"a","thread_id":"t"}}"#,
                Some("a"),
            ),
            (
                "x-opencode-session-id: a\r\nx-session-id: a",
                "{}",
                Some("a"),
            ),
            (
                "x-opencode-session-id: helper\r\nx-opencode-parent-session-id: a",
                "{}",
                Some("a"),
            ),
            ("x-session-id: two words", "{}", None),
            ("", "{}", None),
        ] {
            assert_eq!(of(&post(head), body).as_deref(), id, "{head} {body}");
        }
    }

    #[test]
    fn an_answer_is_of_the_conversation_of_its_question() {
        let mut c = Calls::new("x", 7, 0);
        let ask = |of: &str| {
            let body = r#"{"model":"m","messages":[{"role":"user","content":"x"}]}"#;
            format!("POST /v1/x HTTP/1.1\r\nx-session-id: {of}\r\n\r\n{body}").into_bytes()
        };
        let answer = |id: &str| {
            let call = format!(r#"{{"type":"tool_use","id":"{id}","name":"B","input":{{}}}}"#);
            format!("HTTP/1.1 200 OK\r\n\r\n{{\"role\":\"assistant\",\"content\":[{call}]}}")
                .into_bytes()
        };
        let mut take = |t, of, b: Vec<u8>| {
            let say = |(_, a)| match a {
                Act::Call { session, id, .. } => format!("{id} of {session}"),
                Act::Session { session, .. } => session,
                a => panic!("{a:?}"),
            };
            c.take(t, of, &b).into_iter().map(say).collect::<Vec<_>>()
        };
        assert_eq!(take(1, (1, 1), ask("a")), ["a"]);
        assert_eq!(take(2, (1, 3), ask("b")), ["b"]);
        assert_eq!(take(3, (1, 1), answer("1")), ["1 of a"]);
        assert_eq!(take(4, (1, 3), answer("2")), ["2 of b"]);
        // The question was not seen, so it is not said to be of any.
        assert_eq!(take(5, (2, 1), answer("3")), ["3 of model-7"]);
    }

    #[test]
    fn the_calls_of_an_old_conversation_that_is_opened_again_are_of_before() {
        let mut c = Calls::new("x", 7, 3);
        let ask = |of: &str, said: &str| {
            let body =
                format!(r#"{{"model":"m","messages":[{{"role":"user","content":"x"}}{said}]}}"#);
            format!("POST /v1/x HTTP/1.1\r\nx-session-id: {of}\r\n\r\n{body}").into_bytes()
        };
        assert_eq!(calls(&mut c, 5, &ask("a", "")), ["5 works on a"]);
        let old = r#",{"role":"assistant","content":[{"type":"tool_use","id":"o","name":"B","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"o"}]}"#;
        assert_eq!(calls(&mut c, 6, &ask("b", old)), ["6 works on b"]);
    }
}
