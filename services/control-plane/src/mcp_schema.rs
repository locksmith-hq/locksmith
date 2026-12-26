//! Whether a tool's new input schema can refuse a call the old one took.
//!
//! The gateway sends each tool's `inputSchema` without its texts (titles, descriptions, examples), so what is compared
//! here is only what a call must look like. The check is careful rather than clever: what loosens the schema (a new
//! parameter nobody must send, one that is no longer required, another allowed value or type, a wider limit) is no
//! break, and everything it does not know to be looser is one.

use std::collections::BTreeSet;

use ls_mcp_server::upstream::visible;
use serde::Serialize;
use serde_json::{Map, Value};
use utoipa::ToSchema;

/// Most differences listed; the rest are only counted as a break.
pub const MAX_LISTED: usize = 20;
/// Longest name of a parameter in a listed difference, in characters.
const MAX_PATH: usize = 120;
/// How the gateway sends a schema too large to keep: its digest alone.
const DIGEST: &str = "$sha256";

/// How `new` can break a call that `old` took, in plain words, one line per place (`path: now required`), at most
/// [`MAX_LISTED`]. Empty when nothing can.
pub fn breaks(old: &Value, new: &Value) -> Vec<String> {
    let mut found = Found(Vec::new());
    if old != new {
        if old.get(DIGEST).is_some() || new.get(DIGEST).is_some() {
            found.add("", "the parameters changed");
        } else {
            schema(old, new, "", &mut found);
        }
    }
    found.0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParameterChangeKind {
    Added,
    Removed,
    Changed,
}

/// One parameter of a tool that differs from what a review last saw.
#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct McpParameterChange {
    /// The parameter's name, the server's own: untrusted, shown as plain text. `null` when the change is to the
    /// parameters as a whole.
    #[schema(required = true)]
    pub name: Option<String>,
    pub change: ParameterChangeKind,
    /// Whether a call must send it now; `null` for a removed one and for the parameters as a whole.
    #[schema(required = true)]
    pub required: Option<bool>,
    /// Whether a call had to send it before; `null` for an added one and for the parameters as a whole.
    #[schema(required = true)]
    pub was_required: Option<bool>,
    /// What else can refuse a call that worked, in plain words (`now integer`). Empty for a change that is only about
    /// being required, or that only accepts more.
    pub details: Vec<String>,
}

/// Every parameter that differs between `old` and `new`, also one that breaks no call, so a review sees the whole
/// change. At most [`MAX_LISTED`], those that can refuse a call first.
pub fn parameter_changes(old: &Value, new: &Value) -> Vec<McpParameterChange> {
    if old == new {
        return Vec::new();
    }
    let whole = |details| McpParameterChange {
        name: None,
        change: ParameterChangeKind::Changed,
        required: None,
        was_required: None,
        details,
    };
    let (Some(old_map), Some(new_map)) = (object(old), object(new)) else {
        return vec![whole(breaks(old, new))];
    };
    if old_map.contains_key(DIGEST) || new_map.contains_key(DIGEST) {
        return vec![whole(breaks(old, new))];
    }
    let none = Map::new();
    let of = |m: &Map<String, Value>| {
        m.get("properties")
            .and_then(Value::as_object)
            .unwrap_or(&none)
            .clone()
    };
    let (was, is) = (of(&old_map), of(&new_map));
    let (was_required, required) = (
        strings(old_map.get("required")),
        strings(new_map.get("required")),
    );
    let names: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    let mut changes: Vec<McpParameterChange> = Vec::new();
    for name in &names {
        let (before, now) = (was.get(*name), is.get(*name));
        let (must_before, must_now) = (was_required.contains(*name), required.contains(*name));
        if before == now && must_before == must_now {
            continue;
        }
        let mut details = Found(Vec::new());
        if let (Some(before), Some(now)) = (before, now) {
            schema(before, now, "", &mut details);
        }
        changes.push(McpParameterChange {
            name: Some(plain(name).chars().take(MAX_PATH).collect()),
            change: match (before, now) {
                (None, _) => ParameterChangeKind::Added,
                (_, None) => ParameterChangeKind::Removed,
                _ => ParameterChangeKind::Changed,
            },
            required: now.map(|_| must_now),
            was_required: before.map(|_| must_before),
            details: details.0,
        });
    }
    // What is left: rules for the parameters together, and required names that no property describes.
    let rest = |m: &Map<String, Value>, required: &BTreeSet<String>| {
        let mut m = m.clone();
        m.remove("properties");
        let undescribed: Vec<Value> = required
            .iter()
            .filter(|n| !names.contains(n))
            .map(|n| n.as_str().into())
            .collect();
        m.insert("required".to_owned(), undescribed.into());
        m
    };
    let (rest_old, rest_new) = (rest(&old_map, &was_required), rest(&new_map, &required));
    if rest_old != rest_new {
        let mut others = Found(Vec::new());
        schema(
            &Value::Object(rest_old),
            &Value::Object(rest_new),
            "",
            &mut others,
        );
        // Without details it only accepts more, which is still a change: an empty list means there is none.
        changes.push(whole(others.0));
    }
    let harmless = |c: &McpParameterChange| {
        c.change != ParameterChangeKind::Removed
            && c.details.is_empty()
            && (c.required != Some(true) || c.was_required == Some(true))
    };
    changes.sort_by_key(harmless);
    changes.truncate(MAX_LISTED);
    changes
}

/// Names, and types in a difference, come from the server: one line of plain text that hides nothing, whatever they
/// hold.
fn plain(text: &str) -> String {
    let line: String = text.chars().filter(|c| !c.is_control()).collect();
    visible(&line)
}

struct Found(Vec<String>);

impl Found {
    fn add(&mut self, path: &str, what: &str) {
        if self.0.len() >= MAX_LISTED {
            return;
        }
        let path: String = plain(path).chars().take(MAX_PATH).collect();
        let what = plain(what);
        self.0.push(if path.is_empty() {
            what
        } else {
            format!("{path}: {what}")
        });
    }
}

fn under(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// `true` and an absent schema take anything, as `{}` does.
fn object(v: &Value) -> Option<Map<String, Value>> {
    match v {
        Value::Bool(true) => Some(Map::new()),
        Value::Object(o) => Some(o.clone()),
        _ => None,
    }
}

fn schema(old: &Value, new: &Value, path: &str, out: &mut Found) {
    if old == new {
        return;
    }
    let (Some(old), Some(new)) = (object(old), object(new)) else {
        // `false` takes nothing, so anything is looser than it.
        if *old != Value::Bool(false) {
            out.add(path, "no longer accepted");
        }
        return;
    };
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for key in keys {
        let (was, is) = (old.get(key), new.get(key));
        if was == is {
            continue;
        }
        match key.as_str() {
            "properties" => properties(was, is, path, out),
            "required" => {
                let was = strings(was);
                for name in strings(is).difference(&was) {
                    out.add(&under(path, name), "now required");
                }
            }
            "type" => types(was, is, path, out),
            "enum" => values(was, is, path, out),
            "minimum" | "exclusiveMinimum" | "minLength" | "minItems" | "minProperties" => {
                limit(key, was, is, |was, is| is <= was, path, out);
            }
            "maximum" | "exclusiveMaximum" | "maxLength" | "maxItems" | "maxProperties" => {
                limit(key, was, is, |was, is| is >= was, path, out);
            }
            "items" => {
                let any = Value::Bool(true);
                schema(
                    was.unwrap_or(&any),
                    is.unwrap_or(&any),
                    &format!("{path}[]"),
                    out,
                );
            }
            "additionalProperties" => {
                let any = Value::Bool(true);
                schema(
                    was.unwrap_or(&any),
                    is.unwrap_or(&any),
                    &under(path, "*"),
                    out,
                );
            }
            "$defs" | "definitions" => definitions(was, is, path, out),
            // One more way to be valid is looser; one less, or another, is not.
            "anyOf" => {
                let is_all = |is: &Vec<Value>, was: &Vec<Value>| was.iter().all(|w| is.contains(w));
                match (was.and_then(Value::as_array), is.and_then(Value::as_array)) {
                    (Some(_), None) if is.is_none() => {}
                    (Some(was), Some(is)) if is_all(is, was) => {}
                    _ => out.add(path, "the accepted forms changed"),
                }
            }
            // Taking one of these away only accepts more.
            "pattern" | "format" | "const" | "uniqueItems" | "multipleOf" if is.is_none() => {}
            "default" => out.add(path, "another default"),
            _ => out.add(
                path,
                &format!("`{}` changed", key.chars().take(40).collect::<String>()),
            ),
        }
    }
}

fn strings(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn properties(was: Option<&Value>, is: Option<&Value>, path: &str, out: &mut Found) {
    let none = Map::new();
    let was = was.and_then(Value::as_object).unwrap_or(&none);
    let is = is.and_then(Value::as_object).unwrap_or(&none);
    for (name, old) in was {
        let path = under(path, name);
        match is.get(name) {
            None => out.add(&path, "removed"),
            Some(new) => schema(old, new, &path, out),
        }
    }
}

fn definitions(was: Option<&Value>, is: Option<&Value>, path: &str, out: &mut Found) {
    let none = Map::new();
    let was = was.and_then(Value::as_object).unwrap_or(&none);
    let is = is.and_then(Value::as_object).unwrap_or(&none);
    for (name, old) in was {
        // What a definition that went away was used for shows where it was used.
        if let Some(new) = is.get(name) {
            schema(old, new, &under(path, name), out);
        }
    }
}

fn types(was: Option<&Value>, is: Option<&Value>, path: &str, out: &mut Found) {
    let set = |v: &Value| match v {
        Value::String(s) => BTreeSet::from([s.clone()]),
        v => strings(Some(v)),
    };
    let Some(is) = is.map(set) else {
        return;
    };
    let fits = |t: &String| is.contains(t) || (t == "integer" && is.contains("number"));
    if !was.map(set).is_some_and(|was| was.iter().all(fits)) {
        let now: Vec<String> = is.into_iter().collect();
        let now: String = now.join(" or ").chars().take(60).collect();
        out.add(path, &format!("now {now}"));
    }
}

fn values(was: Option<&Value>, is: Option<&Value>, path: &str, out: &mut Found) {
    let Some(is) = is else {
        return;
    };
    let looser = match (was.and_then(Value::as_array), is.as_array()) {
        (Some(was), Some(is)) => was.iter().all(|v| is.contains(v)),
        _ => false,
    };
    if !looser {
        out.add(path, "fewer allowed values");
    }
}

fn limit(
    key: &str,
    was: Option<&Value>,
    is: Option<&Value>,
    looser: impl Fn(f64, f64) -> bool,
    path: &str,
    out: &mut Found,
) {
    let Some(is) = is else {
        return;
    };
    let ok = match (was.and_then(Value::as_f64), is.as_f64()) {
        (Some(was), Some(is)) => looser(was, is),
        _ => false,
    };
    if !ok {
        out.add(path, &format!("stricter `{key}`"));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn of(properties: Value, required: Value) -> Value {
        json!({ "type": "object", "properties": properties, "required": required })
    }

    #[test]
    fn a_review_sees_each_parameter_that_changed_and_whether_it_is_required() {
        let text = json!({ "type": "string" });
        let old = of(
            json!({ "kept": text, "gone": text, "strict": text, "eased": text, "typed": text }),
            json!(["kept", "gone", "eased"]),
        );
        let new = of(
            json!({ "kept": text, "strict": text, "eased": text, "typed": { "type": "integer" },
                    "extra": text, "must\n": text }),
            json!(["kept", "strict", "must\n"]),
        );
        let seen: Vec<_> = parameter_changes(&old, &new)
            .into_iter()
            .map(|c| {
                (
                    c.name.unwrap(),
                    c.change,
                    c.was_required,
                    c.required,
                    c.details,
                )
            })
            .collect();
        use ParameterChangeKind::{Added, Changed, Removed};
        let row = |name: &str, change, was, is, details: &[&str]| {
            let details: Vec<String> = details.iter().map(|d| (*d).to_owned()).collect();
            (name.to_owned(), change, was, is, details)
        };
        // Those that can refuse a call come first.
        assert_eq!(
            seen,
            [
                row("gone", Removed, Some(true), None, &[]),
                row("must", Added, None, Some(true), &[]),
                row("strict", Changed, Some(false), Some(true), &[]),
                row("typed", Changed, Some(false), Some(false), &["now integer"]),
                row("eased", Changed, Some(true), Some(false), &[]),
                row("extra", Added, None, Some(false), &[]),
            ]
        );
        assert_eq!(parameter_changes(&old, &old), []);
    }

    #[test]
    fn a_change_to_the_parameters_as_a_whole_names_none() {
        let old = of(json!({ "a": {} }), json!([]));
        let mut new = old.clone();
        new["additionalProperties"] = json!(false);
        let found = parameter_changes(&old, &new);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, None);
        assert_eq!(found[0].details, ["*: no longer accepted"]);
        let looser = parameter_changes(&new, &old);
        assert_eq!(looser.len(), 1);
        assert_eq!(looser[0].name, None);
        assert!(looser[0].details.is_empty());
        let large = parameter_changes(&old, &json!({ "$sha256": "x" }));
        assert_eq!(large[0].name, None);
        assert_eq!(large[0].details, ["the parameters changed"]);
    }

    #[test]
    fn what_can_refuse_a_call_is_a_break_and_named() {
        let repo = json!({ "type": "string" });
        let old = of(
            json!({ "repo": repo, "state": { "type": "string", "enum": ["open", "closed"] },
                    "page": { "type": "number", "maximum": 100 }, "labels": { "type": "array", "items": { "type": "string" } } }),
            json!(["repo"]),
        );
        let new = of(
            json!({ "state": { "type": "string", "enum": ["open"] }, "path": { "type": "string" },
                    "page": { "type": "integer", "maximum": 50 },
                    "labels": { "type": "array", "items": { "type": "object" } } }),
            json!(["repo", "path"]),
        );
        assert_eq!(
            breaks(&old, &new),
            [
                "labels[]: now object",
                "page: stricter `maximum`",
                "page: now integer",
                "repo: removed",
                "state: fewer allowed values",
                "path: now required",
            ]
        );
        for (old, new, says) in [
            (
                json!({}),
                json!({ "additionalProperties": false }),
                "*: no longer accepted",
            ),
            (json!({}), json!({ "type": "object" }), "now object"),
            (json!({}), json!({ "enum": [1] }), "fewer allowed values"),
            (json!({}), json!({ "minLength": 3 }), "stricter `minLength`"),
            (
                json!({ "minimum": 1 }),
                json!({ "minimum": 2 }),
                "stricter `minimum`",
            ),
            (
                json!({ "pattern": "a" }),
                json!({ "pattern": "b" }),
                "`pattern` changed",
            ),
            (
                json!({ "$ref": "#/$defs/a" }),
                json!({ "$ref": "#/$defs/b" }),
                "`$ref` changed",
            ),
            (
                json!({ "default": false }),
                json!({ "default": true }),
                "another default",
            ),
            (
                json!({ "anyOf": [{ "type": "string" }, { "type": "null" }] }),
                json!({ "anyOf": [{ "type": "string" }] }),
                "the accepted forms changed",
            ),
            (
                json!({ "$defs": { "a": { "type": "string" } } }),
                json!({ "$defs": { "a": { "type": "null" } } }),
                "a: now null",
            ),
            (
                json!({}),
                json!({ "$sha256": "aa" }),
                "the parameters changed",
            ),
            (
                json!({ "$sha256": "bb" }),
                json!({ "$sha256": "aa" }),
                "the parameters changed",
            ),
        ] {
            assert_eq!(breaks(&old, &new), [says], "{old} -> {new}");
        }
    }

    #[test]
    fn what_only_accepts_more_is_no_break() {
        let old = of(
            json!({ "repo": { "type": "string", "pattern": "^a" }, "n": { "type": "integer", "minimum": 5, "maxLength": 3 } }),
            json!(["repo", "n"]),
        );
        let new = of(
            json!({ "repo": { "type": ["string", "null"] }, "n": { "type": "number", "minimum": 1, "maxLength": 9 },
                    "draft": { "type": "boolean" } }),
            json!(["repo"]),
        );
        assert_eq!(breaks(&old, &new), Vec::<String>::new());
        for (old, new) in [
            (json!({ "enum": [1] }), json!({ "enum": [1, 2] })),
            (json!({ "enum": [1] }), json!({})),
            (json!({ "type": "string" }), json!({})),
            (json!({ "additionalProperties": false }), json!({})),
            (json!({ "maximum": 1 }), json!({})),
            (
                json!({ "anyOf": [{ "type": "null" }] }),
                json!({ "anyOf": [{}, { "type": "null" }] }),
            ),
            (json!({ "anyOf": [{ "type": "null" }] }), json!({})),
            (json!({ "$defs": { "a": {} } }), json!({})),
        ] {
            assert_eq!(breaks(&old, &new), Vec::<String>::new(), "{old} -> {new}");
        }
    }

    #[test]
    fn a_character_that_hides_or_reorders_others_is_written_out() {
        let found = breaks(
            &of(
                json!({ "a\u{202e}b": {}, "c\u{200b}": {}, "d": {} }),
                json!([]),
            ),
            &json!({ "type": "object", "properties": { "d": { "type": "x\u{2066}\ny" } }, "z\u{feff}": 1 }),
        );
        assert_eq!(
            found,
            [
                r"a\u{202e}b: removed",
                r"c\u{200b}: removed",
                r"d: now x\u{2066}y",
                r"`z\u{feff}` changed",
            ]
        );
    }

    #[test]
    fn a_long_list_and_a_hostile_name_are_kept_short() {
        let many: Map<String, Value> = (0..50)
            .map(|i| (format!("p{i}\n{}", "x".repeat(500)), json!({})))
            .collect();
        let found = breaks(&of(json!(many), json!([])), &of(json!({}), json!([])));
        assert_eq!(found.len(), MAX_LISTED);
        assert!(
            found
                .iter()
                .all(|l| l.chars().count() < 140 && !l.contains('\n'))
        );
    }
}
