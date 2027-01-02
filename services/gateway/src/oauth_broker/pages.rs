//! The steps a browser goes through: start, the provider, and back.

use super::*;

#[derive(Deserialize)]
pub(super) struct EndedQuery {
    #[serde(default)]
    reason: String,
}

/// Why an MCP sign-in can end before the vendor's page.
const EARLY_ENDS: &[&str] = &[
    "no_oauth",
    "no_pkce",
    "needs_client",
    "registration_refused",
    "unreachable",
    "store",
];

/// `GET /oauth/ended?reason=...`: the end page of a sign-in that never reached the provider. Only known reasons are
/// repeated.
pub(super) async fn ended(
    State(state): State<BrokerState>,
    Query(q): Query<EndedQuery>,
) -> Response {
    let reason = EARLY_ENDS
        .iter()
        .find(|r| **r == q.reason)
        .copied()
        .unwrap_or("provider_error");
    page(&state, Err(reason))
}

#[derive(Deserialize)]
pub(super) struct StartQuery {
    #[serde(default)]
    state: String,
}

#[derive(Deserialize)]
pub(super) struct CallbackQuery {
    #[serde(default)]
    state: String,
    #[serde(default)]
    pub(super) code: Option<String>,
    #[serde(default)]
    pub(super) error: Option<String>,
    /// The authorization server that answers (RFC 9207).
    #[serde(default)]
    pub(super) iss: Option<String>,
    /// GitHub App installs: the installation GitHub says was made, and `install`, `update` or `request`.
    #[serde(default)]
    pub(super) installation_id: Option<String>,
    #[serde(default)]
    pub(super) setup_action: Option<String>,
}

#[derive(Serialize)]
struct StateBody<'a> {
    state: &'a str,
}

#[derive(Deserialize)]
struct FlowStart {
    flow_id: Uuid,
    provider: String,
    code_challenge: String,
    #[serde(default)]
    mcp: Option<McpFlow>,
}

/// The MCP server a flow signs in to, as the control plane tells it.
#[derive(Deserialize)]
pub(super) struct McpFlow {
    url: String,
    /// The client to use; none yet: find the authorization server and register.
    pub(super) client: Option<mcp_oauth::Client>,
    /// The client an admin typed in, to use with what is found.
    manual_client_id: Option<String>,
    #[serde(default)]
    manual_client_confidential: bool,
}

#[derive(Deserialize)]
pub(super) struct FlowExchange {
    flow_id: Uuid,
    pub(super) provider: String,
    pub(super) environment_id: Uuid,
    pub(super) code_verifier: String,
    #[serde(default)]
    pub(super) mcp: Option<McpFlow>,
}

/// The org a state names (its first 16 bytes), if it reads as a state.
pub(super) fn org_of(state: &str) -> Option<Uuid> {
    if state.is_empty() || state.len() > 128 {
        return None;
    }
    let bytes = B64URL.decode(state.as_bytes()).ok()?;
    if bytes.len() != 48 {
        return None;
    }
    Uuid::from_slice(&bytes[..16]).ok().filter(|o| !o.is_nil())
}

/// The org to act for: the state's, which a fixed-org gateway must share.
fn admit(state: &BrokerState, flow_state: &str) -> Option<Uuid> {
    let org = org_of(flow_state)?;
    match state.fixed_org {
        Some(fixed) if fixed != org => None,
        _ => Some(org),
    }
}

/// `GET /oauth/start?state=...`: the popup's first page. It goes on only with the binding the console hands it from
/// the console's own origin (`postMessage`), so a start link opened anywhere else (sent to someone, say) does nothing:
/// a sign-in lands only in the workspace of the browser that started it.
pub(super) async fn start_page(
    State(state): State<BrokerState>,
    Query(q): Query<StartQuery>,
) -> Response {
    let (Some(_), Some(console), Some(_)) = (
        state.public_url.as_ref(),
        state.console_url.as_ref(),
        admit(&state, &q.state),
    ) else {
        return page(&state, Err("expired"));
    };
    // The state is base64url (`admit` read it), so it sits in a JSON string safely.
    let script = format!(
        "(function(){{var s={s},o={o},p=document.getElementById('m');\
         if(!window.opener){{p.textContent='Start the sign-in from Locksmith.';return;}}\
         window.addEventListener('message',function(e){{\
         if(e.origin!==o||e.source!==window.opener||!e.data||e.data.type!=='locksmith-oauth-binding'\
         ||typeof e.data.binding!=='string')return;\
         fetch(location.pathname,{{method:'POST',credentials:'same-origin',headers:{{'content-type':'application/json'}},\
         body:JSON.stringify({{state:s,binding:e.data.binding}})}})\
         .then(function(r){{return r.ok?r.json():Promise.reject(r.status);}})\
         .then(function(j){{location.replace(j.location);}})\
         .catch(function(){{p.textContent='This sign-in expired or was already used. Start again from Locksmith.';}});\
         }});window.opener.postMessage({{type:'locksmith-oauth-ready'}},o);}})();",
        s = serde_json::Value::String(q.state.clone()),
        o = serde_json::Value::String(console.origin().ascii_serialization()),
    );
    let hash = B64.encode(Sha256::digest(script.as_bytes()));
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signing in</title>\
         <meta name=\"viewport\" content=\"width=device-width\"></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:3rem;\"><h1 style=\"font-size:1.25rem\">Signing in</h1>\
         <p id=\"m\">Taking you to the sign-in page.</p><script>{script}</script></body></html>"
    );
    let mut resp = (StatusCode::OK, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'sha256-{hash}'; connect-src 'self'; style-src 'unsafe-inline'; \
         frame-ancestors 'none'"
    )) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    crate::answer::private_page(h);
    resp
}

#[derive(Deserialize, Serialize)]
struct OpenBody {
    state: String,
    binding: String,
}

#[derive(Serialize)]
struct Location {
    location: String,
}

/// `POST /oauth/start` `{state, binding}` from the popup's own page: claims the flow with both and answers where to
/// send the browser at the provider (step 2 of the module docs). Only the gateway's own pages may call it.
pub(super) async fn start(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(public) = state.public_url.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let same_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == public.origin().ascii_serialization());
    if !same_origin {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(open) = serde_json::from_slice::<OpenBody>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(org) = admit(&state, &open.state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cp = state.control_plane.for_org(org);
    let flow = match claim::<FlowStart, _>(&cp, "internal/v1/oauth-flows/start", &open).await {
        Ok(f) => f,
        Err("expired") => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    if flow.provider == mcp_oauth::PROVIDER {
        let sent = match &flow.mcp {
            Some(mcp) => {
                let go = start_mcp(&state, &cp, org, public, &flow, mcp, &open.state);
                tokio::time::timeout(DISCOVERY_LIMIT, go)
                    .await
                    .unwrap_or(Err("unreachable"))
            }
            None => Err("store"),
        };
        tracing::info!(
            org_id = %org,
            flow_id = %flow.flow_id,
            outcome = sent.as_ref().err().copied().unwrap_or("ok"),
            "mcp sign-in started"
        );
        let location = match sent {
            Ok(location) => location,
            Err(reason) => {
                finish(&cp, flow.flow_id, Err(reason)).await;
                format!("{}?reason={reason}", at(public, ENDED_PATH))
            }
        };
        return send_on(public, &open.state, location);
    }
    if let (github_app::PROVIDER, Some(app)) = (flow.provider.as_str(), state.apps.github()) {
        let Ok(location) = app.install_url(&open.state) else {
            return StatusCode::CONFLICT.into_response();
        };
        tracing::info!(org_id = %org, flow_id = %flow.flow_id, provider = %flow.provider, "github app install sent to github");
        return send_on(public, &open.state, location);
    }
    let (Some(app), Some(m)) = (
        state.apps.get(&flow.provider),
        (state.manifests)(&flow.provider),
    ) else {
        tracing::warn!(org_id = %org, provider = %flow.provider, "oauth sign-in for a provider with no app");
        return StatusCode::CONFLICT.into_response();
    };
    let Some(ep) = endpoints(&m) else {
        return StatusCode::CONFLICT.into_response();
    };
    let Ok(mut url) = Url::parse(&ep.authorization_url) else {
        return StatusCode::CONFLICT.into_response();
    };
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &app.client_id)
        .append_pair("redirect_uri", &redirect_uri(public))
        .append_pair("scope", &ep.scope)
        .append_pair("state", &open.state)
        .append_pair("code_challenge", &flow.code_challenge)
        .append_pair("code_challenge_method", "S256");
    let location = url.to_string();
    tracing::info!(org_id = %org, flow_id = %flow.flow_id, provider = %flow.provider, "oauth sign-in sent to the provider");
    send_on(public, &open.state, location)
}

/// The cookie of the sign-in with `flow_state`: one name per sign-in, so several can wait side by side. `__Host-` on
/// HTTPS: only this origin can set it.
pub(super) fn flow_cookie(public: &Url, flow_state: &str) -> String {
    let prefix = if public.scheme() == "https" {
        "__Host-"
    } else {
        ""
    };
    let id = B64URL.encode(Sha256::digest(flow_state.as_bytes()));
    format!("{prefix}ls_oauth_{id}")
}

/// `Set-Cookie` for the sign-in with `flow_state`: kept for `max_age` seconds, removed with `0`. `Lax`, because the
/// provider's page sends the browser back from another site.
fn set_flow_cookie(h: &mut HeaderMap, public: &Url, flow_state: &str, max_age: u32) {
    let name = flow_cookie(public, flow_state);
    let held = if max_age == 0 { "" } else { "1" };
    let secure = if public.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{name}={held}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"
    )) {
        h.append(header::SET_COOKIE, v);
    }
}

/// Tells the start page where to send the browser, and marks that browser as the one this sign-in is for.
fn send_on(public: &Url, flow_state: &str, location: String) -> Response {
    let mut resp = Json(Location { location }).into_response();
    let h = resp.headers_mut();
    set_flow_cookie(h, public, flow_state, FLOW_COOKIE_SECS);
    crate::answer::private_page(h);
    resp
}

pub(super) fn at(public: &Url, path: &str) -> String {
    format!("{}{path}", public.as_str().trim_end_matches('/'))
}

pub(super) fn redirect_uri(public: &Url) -> String {
    at(public, CALLBACK_PATH)
}

/// The longest finding a server's sign-in and registering there may take: the popup waits for it.
const DISCOVERY_LIMIT: Duration = Duration::from_secs(25);

/// The client the control plane keeps for an MCP server (`NewMcpOAuthClient` there).
#[derive(Serialize)]
struct NewClient<'a> {
    source: mcp_oauth::Source,
    issuer: &'a str,
    authorization_endpoint: &'a str,
    token_endpoint: &'a str,
    client_id: &'a str,
    token_auth: mcp_oauth::TokenAuth,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<SealedSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_expires_at: Option<i64>,
    /// Where the user chooses what the app may reach.
    #[serde(skip_serializing_if = "Option::is_none")]
    install_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
    resource: &'a str,
    iss_required: bool,
    redirect_uri: &'a str,
}

/// Where to send the browser for an MCP server: with the client Locksmith already has there, else with one it gets
/// now and the control plane keeps.
async fn start_mcp(
    state: &BrokerState,
    cp: &ControlPlane,
    org: Uuid,
    public: &Url,
    flow: &FlowStart,
    mcp: &McpFlow,
    flow_state: &str,
) -> Result<String, &'static str> {
    let redirect = redirect_uri(public);
    // A client registered for another address of this gateway would be refused.
    if let Some(client) = &mcp.client
        && (client.manual || client.redirect_uri == redirect)
        // The install's app may have been replaced since.
        && (!client.install_app || state.apps.mcp.secret(client).is_some())
    {
        return mcp_oauth::authorize_url(client, flow_state, &flow.code_challenge, &redirect)
            .ok_or("store");
    }
    let reach = mcp_oauth::Reach {
        http: &state.http,
        local: state.local_test_provider,
    };
    let found = reach.discover(&mcp.url).await?;
    let mut install_url = None;
    let got = match &mcp.manual_client_id {
        Some(id) => mcp_oauth::manual(&found, id.clone(), mcp.manual_client_confidential),
        None => match state.apps.mcp.registered(&mcp.url, &found) {
            Some((app, url)) => {
                install_url = url;
                app
            }
            None => {
                reach
                    .register(&found, &redirect, &at(public, mcp_oauth::CLIENT_PATH))
                    .await?
            }
        },
    };
    let secret = match &got.secret {
        Some(s) => {
            let value = SecretBytes::new(s.expose_secret().as_bytes().to_vec());
            Some(seal_value(cp, state.unwrapper.as_ref(), org, org, value).await?)
        }
        None => None,
    };
    let body = serde_json::to_vec(&NewClient {
        source: got.source,
        issuer: &found.issuer,
        authorization_endpoint: &found.authorization_endpoint,
        token_endpoint: &found.token_endpoint,
        client_id: &got.client_id,
        token_auth: got.token_auth,
        secret,
        secret_expires_at: got.secret_expires_at,
        install_url,
        scope: found.scope.as_deref(),
        resource: &found.resource,
        iss_required: found.iss_required,
        redirect_uri: &redirect,
    })
    .map_err(|_| "store")?;
    let path = format!("internal/v1/oauth-flows/{}/mcp-client", flow.flow_id);
    match cp.internal_put_json(&path, body, MAX_RESPONSE).await {
        Ok((204, _)) => {}
        _ => return Err("store"),
    }
    let client = mcp_oauth::Client {
        issuer: found.issuer,
        authorization_endpoint: found.authorization_endpoint,
        token_endpoint: found.token_endpoint,
        client_id: got.client_id,
        token_auth: got.token_auth,
        secret_credential_id: None,
        scope: found.scope,
        resource: found.resource,
        iss_required: found.iss_required,
        redirect_uri: redirect.clone(),
        manual: got.source == mcp_oauth::Source::Manual,
        install_app: got.source == mcp_oauth::Source::InstallApp,
    };
    mcp_oauth::authorize_url(&client, flow_state, &flow.code_challenge, &redirect).ok_or("store")
}

/// `GET /oauth/callback?code=...&state=...`: exchange the code and keep the sealed token set (step 3). Only the browser
/// that started the sign-in may end it; any other changes nothing.
pub(super) async fn callback(
    State(state): State<BrokerState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let (Some(public), Some(org)) = (state.public_url.clone(), admit(&state, &q.state)) else {
        return page(&state, Err("expired"));
    };
    // The cookie's name is the sign-in's; its value says nothing.
    if cookie_of(&headers, &flow_cookie(&public, &q.state)).is_none() {
        tracing::info!(org_id = %org, reason = "other_browser", "oauth sign-in refused");
        return page(&state, Err("other_browser"));
    }
    let cp = state.control_plane.for_org(org);
    let flow = match claim::<FlowExchange, _>(
        &cp,
        "internal/v1/oauth-flows/exchange",
        &StateBody { state: &q.state },
    )
    .await
    {
        Ok(f) => f,
        Err(code) => return page(&state, Err(code)),
    };
    let outcome = exchange(&state, &cp, org, &public, &flow, &q).await;
    let stored = finish(&cp, flow.flow_id, outcome.as_ref().map_err(|r| *r)).await;
    let result = match (outcome, stored) {
        (Ok(_), Some(204)) => Ok(()),
        (Ok(_), _) => Err("store"),
        (Err(r), _) => Err(r),
    };
    tracing::info!(
        org_id = %org,
        flow_id = %flow.flow_id,
        provider = %flow.provider,
        outcome = result.err().unwrap_or("ok"),
        "oauth sign-in finished"
    );
    let mut resp = page(&state, result);
    set_flow_cookie(resp.headers_mut(), &public, &q.state, 0);
    resp
}

/// Tells the control plane how a flow ended; its answer's status.
pub(super) async fn finish(
    cp: &ControlPlane,
    flow_id: Uuid,
    outcome: Result<&SealedSet, &'static str>,
) -> Option<u16> {
    let body = serde_json::to_vec(&FinishWire {
        token_set: outcome.ok(),
        reason: outcome.err(),
    })
    .ok()?;
    cp.internal_put_json(
        &format!("internal/v1/oauth-flows/{flow_id}"),
        body,
        MAX_RESPONSE,
    )
    .await
    .ok()
    .map(|(s, _)| s)
}
