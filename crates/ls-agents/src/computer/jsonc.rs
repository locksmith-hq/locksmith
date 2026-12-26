//! JSON with comments, changed in place.

use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use serde_json::Value;

pub(super) fn parse(text: &str) -> Result<(CstRootNode, CstObject), String> {
    // The parser's own message can quote the file, so it is not passed on.
    let root =
        CstRootNode::parse(text, &ParseOptions::default()).map_err(|_| "is not valid JSON")?;
    let top = root
        .object_value_or_create()
        .ok_or("is not a JSON object")?;
    Ok((root, top))
}

pub(super) fn object_in(o: &CstObject, key: &str) -> Result<CstObject, String> {
    o.object_value_or_create(key)
        .ok_or_else(|| format!("`{key}` is not an object"))
}

pub(super) fn input(v: &Value) -> CstInputValue {
    match v {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(a) => CstInputValue::Array(a.iter().map(input).collect()),
        Value::Object(o) => {
            CstInputValue::Object(o.iter().map(|(k, v)| (k.clone(), input(v))).collect())
        }
    }
}
