use super::*;

fn reg(l: Layer) -> Registry {
    let t = if l == Layer::Hub {
        hub_tools()
    } else {
        agent_tools()
    };
    Registry::new(l, t).unwrap()
}

fn with_out(name: &'static str, input: Value, output: Value) -> ToolDef {
    schemas(tool(name, "x", true), input, output)
}

#[test]
fn shipped_registries_carry_no_value_field() {
    reg(Layer::Hub);
    reg(Layer::Agent);
}

#[test]
fn every_shipped_tool_has_real_input_and_output_schemas() {
    for t in hub_tools().into_iter().chain(agent_tools()) {
        let out = t.output_schema.as_ref().expect(t.name);
        assert_eq!(out["type"], "object", "{}", t.name);
        assert!(
            out["properties"].as_object().is_some_and(|p| !p.is_empty()),
            "{} output has no properties",
            t.name
        );
        assert_eq!(t.input_schema["type"], "object", "{}", t.name);
    }
    let r = reg(Layer::Agent);
    let relay = r.authorize("relay_http_request", &HashMap::new()).unwrap();
    for f in ["secret_id", "method", "url", "headers", "body"] {
        assert!(relay.input_schema["properties"][f].is_object(), "{f}");
    }
    assert!(relay.output_schema.as_ref().unwrap()["properties"]["status"].is_object());
}

/// Some agent frameworks turn a string with a `format` into an object of their language (a URL, a date) and then
/// cannot send it: the call never leaves the agent. The description says what to write instead.
#[test]
fn no_shipped_tool_asks_for_a_formatted_string() {
    fn has_format(v: &Value) -> bool {
        match v {
            Value::Object(o) => {
                o.get("format").is_some_and(Value::is_string) || o.values().any(has_format)
            }
            Value::Array(a) => a.iter().any(has_format),
            _ => false,
        }
    }
    for t in hub_tools().into_iter().chain(agent_tools()) {
        assert!(!has_format(&t.input_schema), "{}", t.name);
    }
}

#[test]
fn missing_output_schema_is_rejected() {
    let e = Registry::new(Layer::Hub, vec![tool("a", "x", true)]).unwrap_err();
    assert!(e.contains("no output schema"), "{e}");
}

#[test]
fn no_value_check_fails_on_nested_input_and_output_fields() {
    let ok = obj(&[], json!({"id": id()}));
    let nested = obj(
        &[],
        json!({"a": {"type": "array",
                         "items": obj(&[], json!({"Password": {"type": "string"}}))}}),
    );
    let e = Registry::new(Layer::Hub, vec![with_out("bad", nested, ok.clone())]).unwrap_err();
    assert!(e.contains("input") && e.contains("Password"), "{e}");
    let out = obj(&[], json!({"value": {"type": "string"}}));
    let e = Registry::new(Layer::Agent, vec![with_out("bad2", ok, out)]).unwrap_err();
    assert!(e.contains("output") && e.contains("value"), "{e}");
}

#[test]
fn value_like_names_are_caught_in_any_spelling() {
    for k in [
        "value",
        "secret",
        "password",
        "api_key",
        "apiKey",
        "APIKey",
        "API_KEY",
        "api-key",
        "api.key",
        "secretValue",
        "secret_value",
        "clientSecret",
        "client-secret",
        "accessToken",
        "access_token",
        "refreshToken",
        "token",
        "credential",
        "awsCredentials",
        "privateKey",
        "private_key",
        "PRIVATE-KEY",
        "dbPassword",
        "passphrase",
        "id_jwt",
        "certPem",
        "values",
        "secrets",
    ] {
        assert!(is_value_like_name(k), "{k} should be value-like");
    }
}

#[test]
fn metadata_names_are_allowed() {
    for k in [
        "secret_id",
        "secretId",
        "secret_name",
        "key_name",
        "keyId",
        "token_expires_at",
        "tokenExpiresAt",
        "latest_version",
        "grant_id",
        "name",
        "hosts",
        "body",
        "url",
        "next_cursor",
    ] {
        assert!(!is_value_like_name(k), "{k} should be allowed");
    }
}

#[test]
fn schema_keywords_are_not_property_names_but_open_maps_are_refused() {
    // `items` and `prefixItems` are keywords, not fields.
    let s = json!({"type":"object","additionalProperties":false,
                       "properties":{"x":{"type":"array","items":{"type":"string"}}}});
    assert_eq!(find_value_like_field(&s), None);
    for open in [
        json!({"type":"object","additionalProperties":{"type":"string"}}),
        json!({"type":"object","additionalProperties":true}),
        json!({"type":"object","patternProperties":{"^x$":{}}}),
        json!({"properties":{"a":{"type":"object","additionalProperties":{}}}}),
    ] {
        let f = find_value_like_field(&open).unwrap_or_default();
        assert!(f.contains("open map"), "{open}");
    }
}

#[test]
fn short_lived_exception_is_only_its_credential_output_field() {
    let r = reg(Layer::Agent);
    assert!(
        r.authorize(
            SHORT_LIVED_TOOL,
            &HashMap::from([(SHORT_LIVED_TOOL.to_string(), true)])
        )
        .is_ok()
    );
    // The same output on any other tool is refused.
    let out = obj(&["credential"], json!({"credential": {"type": "string"}}));
    let other = with_out("other", obj(&[], json!({})), out.clone());
    assert!(Registry::new(Layer::Agent, vec![other]).is_err());
    // The exception never covers its input, nor a nested or second value-like output field.
    let bad_in = with_out(SHORT_LIVED_TOOL, obj(&[], json!({"credential": {}})), out);
    assert!(Registry::new(Layer::Agent, vec![bad_in]).is_err());
    let nested = obj(
        &[],
        json!({"credential": {"type": "object",
                                       "properties": {"credential": {}}}}),
    );
    let bad_nested = with_out(SHORT_LIVED_TOOL, obj(&[], json!({})), nested);
    assert!(Registry::new(Layer::Agent, vec![bad_nested]).is_err());
    let extra = obj(&[], json!({"credential": {}, "refresh_token": {}}));
    let bad_extra = with_out(SHORT_LIVED_TOOL, obj(&[], json!({})), extra);
    assert!(Registry::new(Layer::Agent, vec![bad_extra]).is_err());
}

#[test]
fn hardening_open_objects_layer_and_exact_credential() {
    let ok_in = obj(&[], json!({}));
    let out = |p: Value| obj(&[], p);
    // A nested object with no `additionalProperties: false`, `{}` and `true` are open.
    for open in [
        json!({"meta": {"type": "object"}}),
        json!({"meta": {}}),
        json!({"meta": true}),
        json!({"meta": {"type": "object", "additionalProperties": false,
                            "unevaluatedProperties": true}}),
    ] {
        let t = with_out("t", ok_in.clone(), out(open.clone()));
        assert!(Registry::new(Layer::Agent, vec![t]).is_err(), "{open}");
    }
    // The exception is Agent-only.
    let cred = out(json!({"credential": {"type": "string"}}));
    let t = with_out(SHORT_LIVED_TOOL, ok_in.clone(), cred.clone());
    assert!(Registry::new(Layer::Hub, vec![t]).is_err());
    let t = with_out(SHORT_LIVED_TOOL, ok_in.clone(), cred);
    assert!(Registry::new(Layer::Agent, vec![t]).is_ok());
    // ...and the field must be exactly a string.
    for inner in [
        json!({"type": "object", "additionalProperties": false,
                   "properties": {"stored": {"type": "string"}}}),
        json!({}),
        json!({"type": ["string", "object"]}),
    ] {
        let t = with_out(
            SHORT_LIVED_TOOL,
            ok_in.clone(),
            out(json!({"credential": inner})),
        );
        assert!(Registry::new(Layer::Agent, vec![t]).is_err());
    }
}

#[test]
fn duplicate_names_rejected() {
    let t = || with_out("a", obj(&[], json!({})), obj(&[], json!({"id": id()})));
    assert!(Registry::new(Layer::Hub, vec![t(), t()]).is_err());
}

fn on_off(l: Layer) -> (Vec<&'static str>, Vec<&'static str>) {
    let d = reg(l).defaults();
    let mut on: Vec<_> = d.iter().filter(|(_, v)| **v).map(|(n, _)| *n).collect();
    let mut off: Vec<_> = d.iter().filter(|(_, v)| !**v).map(|(n, _)| *n).collect();
    on.sort_unstable();
    off.sort_unstable();
    (on, off)
}

#[test]
fn defaults_hub_every_tool_on() {
    // The person's authorization of each app decides what it may do; the workspace switch
    // only turns a tool off for everyone.
    let (on, off) = on_off(Layer::Hub);
    assert_eq!(
        on,
        [
            "create_agent",
            "create_binding",
            "create_environment",
            "create_grant",
            "create_invite",
            "create_mcp_server",
            "create_project",
            "create_secret",
            "explain_block",
            "list_agents",
            "list_bindings",
            "list_grants",
            "list_mcp_servers",
            "list_projects",
            "list_secrets",
            "list_users",
            "read_activity",
            "revoke_grant",
            "update_environment",
            "update_project"
        ]
    );
    assert!(off.is_empty());
}

#[test]
fn defaults_agent_match_design_section_6_for_tools_built_here() {
    let (on, off) = on_off(Layer::Agent);
    assert_eq!(
        on,
        [
            "check_approval",
            "explain_block",
            "list_my_keys",
            "query_database",
            "relay_http_request",
            "request_access"
        ]
    );
    assert_eq!(off, [SHORT_LIVED_TOOL]);
}

#[test]
fn off_tool_is_hidden_and_refused_and_switch_turns_it_on() {
    let r = reg(Layer::Agent);
    let none = HashMap::new();
    assert!(!r.list(&none).iter().any(|t| t.name == SHORT_LIVED_TOOL));
    assert_eq!(
        r.authorize(SHORT_LIVED_TOOL, &none).unwrap_err(),
        Refusal::Disabled
    );
    assert_eq!(r.authorize("nope", &none).unwrap_err(), Refusal::Unknown);
    let on = HashMap::from([(SHORT_LIVED_TOOL.to_string(), true)]);
    assert!(r.list(&on).iter().any(|t| t.name == SHORT_LIVED_TOOL));
    assert!(r.authorize(SHORT_LIVED_TOOL, &on).is_ok());
    let r = reg(Layer::Hub);
    let off = HashMap::from([("list_projects".to_string(), false)]);
    assert_eq!(
        r.authorize("list_projects", &off).unwrap_err(),
        Refusal::Disabled
    );
    assert!(!r.list(&off).iter().any(|t| t.name == "list_projects"));
}

fn def(output: Option<Value>) -> ToolDef {
    ToolDef {
        name: "t",
        description: "d",
        input_schema: json!({"type": "object"}),
        output_schema: output,
        default_enabled: true,
    }
}

#[test]
fn tool_from_def_carries_schemas() {
    let t = tool_from_def(&def(Some(json!({"type": "object", "x": 1}))));
    assert_eq!(t.name, "t");
    assert_eq!(t.input_schema.get("type"), Some(&json!("object")));
    assert_eq!(t.output_schema.unwrap().get("x"), Some(&json!(1)));
    assert!(tool_from_def(&def(None)).output_schema.is_none());
    assert!(tool_from_def(&def(None)).annotations.is_none());
}

fn failed(status: Option<u64>, is_error: bool) -> CallToolResult {
    let body = status.map_or(json!({"error": {}}), |s| json!({"error": {"status": s}}));
    if is_error {
        error_result(body)
    } else {
        CallToolResult::success(vec![ContentBlock::text(body.to_string())])
    }
}

#[test]
fn error_status_reads_only_error_results() {
    assert_eq!(error_status(&failed(Some(401), true)), Some(401));
    assert_eq!(error_status(&failed(Some(501), true)), Some(501));
    assert_eq!(error_status(&failed(None, true)), None);
    assert_eq!(error_status(&failed(Some(401), false)), None);
}

#[test]
fn an_error_result_has_no_structured_content() {
    // A client checks structuredContent against the tool's output schema even when isError is
    // set; the error lives in the text only.
    let r = error_result(json!({"error": {"code": "denied", "status": 403}}));
    assert_eq!(r.is_error, Some(true));
    assert!(r.structured_content.is_none());
    // Not JSON as a whole, so no client turns it back into structuredContent.
    let text = &r.content[0].as_text().unwrap().text;
    assert!(serde_json::from_str::<Value>(text).is_err(), "{text}");
    assert_eq!(error_body(&r).unwrap()["error"]["code"], "denied");
    assert_eq!(error_status(&r), Some(403));
    assert_eq!(error_code(&r).as_deref(), Some("denied"));
}
