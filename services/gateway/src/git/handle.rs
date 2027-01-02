//! One git request, from the grant to the upstream and back.

use super::*;

/// An admitted Git call: records its final outcome as `git.fetch` or `git.push`.
pub(super) struct Call<'a> {
    relay: &'a Relay,
    agent: AgentIdentity,
    binding: &'a GitBinding,
    service: GitService,
    post: bool,
    /// The Git server is one of the install's internal hosts.
    internal: bool,
    /// The approval that let a held push through.
    approval_id: Option<String>,
}

impl Call<'_> {
    /// Record the call's final outcome, retried like a relay outcome. `false` when the ledger
    /// did not take it.
    async fn record(&self, outcome: Outcome, status: Option<u16>) -> bool {
        let kind = match self.service {
            GitService::Fetch => EventKind::GitFetch(outcome),
            GitService::Push => EventKind::GitPush(outcome),
        };
        let mut ev = git_event(kind, &self.agent, self.binding, self.post, status);
        ev.internal = self.internal;
        ev.approval_id = self.approval_id.clone();
        let ok = crate::relay::append_outcome(self.relay, ev).await;
        if !ok {
            tracing::error!(git.service = self.service.event(), "git event not appended");
        }
        ok
    }

    /// Record a push that was not let through by a person.
    async fn held(&self, refused: &Refused) {
        let kind = EventKind::GitDenied(Outcome::Denied);
        let mut ev = git_event(kind, &self.agent, self.binding, self.post, None);
        ev.internal = self.internal;
        // As for a relayed call: with nobody to ask, the ledger says what it needed.
        ev.refused_by = Some(match refused.slug {
            "approval_unavailable" => "approval_required",
            slug => slug,
        });
        if let Err(e) = self.relay.audit().append(ev).await {
            tracing::error!(agent_id = %self.agent.agent_id, error.message = %e, "git denied event not appended");
        }
    }

    async fn deny(&self, why: Outcome) {
        deny(self.relay, &self.agent, self.binding, self.post, why).await;
    }

    /// Record a failure and answer with its fixed error.
    async fn failed(
        &self,
        outcome: Outcome,
        status: StatusCode,
        slug: &'static str,
        request_id: &str,
    ) -> Response {
        self.record(outcome, None).await;
        fail(status, slug, request_id)
    }
}

/// Git sends the agent token as the Basic password (the credential helper's answer); accept
/// that and a plain Bearer header. The helper's user name says the conversation (`conversation=<id>`).
pub(super) fn agent_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = headers.clone();
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, b64)| {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()
        })
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|up| {
            // A token has no colon.
            up.rsplit_once(':')
                .map(|(user, pw)| (user.to_owned(), pw.to_owned()))
        });
    if let Some((user, token)) = basic
        && let Ok(v) = HeaderValue::from_str(&format!("Bearer {token}"))
    {
        out.insert(header::AUTHORIZATION, v);
        if let Some(id) = user.strip_prefix("conversation=")
            && let Ok(id) = HeaderValue::from_str(id)
        {
            out.insert(crate::session::HEADER, id);
        }
    }
    out
}

/// What a push held for a person's approval is asked with: `says` is the limit that holds it.
fn held_push(
    agent: &AgentIdentity,
    binding: &GitBinding,
    target: &GitTarget,
    says: GitAccess,
    push: &Push,
) -> HeldAction {
    let repo = format!("{}/{}", target.owner, target.repo);
    HeldAction {
        agent_id: agent.agent_id,
        session: agent.session,
        secret_id: binding.secret_id,
        rule_sha256: crate::approvals::limit_sha256("git", says),
        payload_sha256: push.sha256(&binding.origin(), &repo),
        // One push at a time: the next one brings other commits.
        target_sha256: None,
        preview: serde_json::json!({
            "method": "PUSH",
            "host": binding.host,
            "path": format!("/{repo}"),
            "action": push.preview(),
        }),
    }
}

/// The answer to a push that was not let through: Git's own, so that the person at the agent reads why, else a `403`.
fn refuse_push(push: &Push, refused: &Refused, request_id: &str) -> Response {
    let line = refused.line("This push", "Once approved, run the same git push again.");
    let answer = push.refusal(&line).and_then(|report| {
        Response::builder()
            .header(
                header::CONTENT_TYPE,
                "application/x-git-receive-pack-result",
            )
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-request-id", request_id)
            .body(Body::from(report))
            .ok()
    });
    answer.unwrap_or_else(|| error_held(refused, request_id))
}

pub(super) fn fail(status: StatusCode, slug: &'static str, request_id: &str) -> Response {
    error(status, slug, request_id)
}

/// Order: agent token, grants, binding and path, egress (DNS and address guard), then decrypt,
/// then the streamed call. Nothing before the decrypt touches the material or the KMS.
pub(super) async fn handle(
    relay: Arc<Relay>,
    host: &str,
    rest: &str,
    method: Method,
    headers: HeaderMap,
    query: Option<String>,
    body: Body,
) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let post = match method {
        Method::GET => false,
        Method::POST => true,
        _ => return fail(StatusCode::METHOD_NOT_ALLOWED, "denied", &request_id),
    };
    let agent = match relay.auth().authenticate(&agent_headers(&headers)).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "git: agent token refused");
            // Git forgets a saved token after a `401`: only a refused one gets that.
            return match e {
                AuthError::AccessUnavailable => try_later(&request_id),
                _ => challenge(&request_id),
            };
        }
    };
    // The bindings of this repository decide; the others are looked at only to name a secret in a denial.
    let bindings = &relay.bindings().git_bindings;
    let (here, others): (Vec<&GitBinding>, Vec<&GitBinding>) = bindings.iter().partition(|b| {
        !matches!(
            b.authorize(host, rest, query.as_deref(), post),
            Err(GitDenied::NotBound)
        )
    });
    let now = time::OffsetDateTime::now_utc();
    let mut selected = Err((GitDenied::NotBound, None));
    for some in [here, others] {
        let keys = key_names(some.iter().map(|b| b.secret_id));
        let grants = match relay.grants().grants_on(agent.agent_id, keys).await {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(reason = e.as_str(), "git: agent grants could not be read");
                return fail(StatusCode::BAD_GATEWAY, "grants_unavailable", &request_id);
            }
        };
        let access = |id| git_access(&grants, id, now).unwrap_or(GitAccess::Deny);
        selected = select(
            some,
            |id| access(id) != GitAccess::Deny,
            host,
            rest,
            query.as_deref(),
            post,
        )
        .map(|(b, t)| (b, t, access(b.secret_id)));
        if !matches!(selected, Err((_, None))) {
            break;
        }
    }
    let (binding, target, access) = match selected {
        Ok(x) => x,
        Err((why, secret)) => {
            tracing::info!(agent_id = %agent.agent_id, reason = ?why, "git: request denied");
            // The ledger names a secret; an agent with no Git grant has none to name.
            if let Some(b) = secret.and_then(|id| relay.bindings().git_for_secret(id)) {
                deny(&relay, &agent, b, post, Outcome::Denied).await;
            }
            let slug = match why {
                GitDenied::ServiceNotAllowed => "service_denied",
                _ => "denied",
            };
            return fail(StatusCode::FORBIDDEN, slug, &request_id);
        }
    };
    relay
        .auth()
        .touch(&agent, "git", binding.secret_id.to_string());
    let mut call = Call {
        relay: &relay,
        agent,
        binding,
        service: target.service,
        post,
        internal: false,
        approval_id: None,
    };

    // Egress: origin and address guard; the client is pinned to the checked addresses.
    let egress_binding = Binding {
        secret_id: binding.secret_id,
        origin: binding.origin(),
        header: "Authorization".to_owned(),
        template: "{secret}".to_owned(),
        allow_private_hosts: binding.allow_private_hosts,
        ..Binding::default()
    };
    let Ok(base) = Url::parse(&format!("{}/", binding.origin())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal", &request_id);
    };
    let checked = match egress::check_with(
        &egress_binding,
        &base,
        relay.resolver(),
        relay.internal_hosts(),
    )
    .await
    {
        Ok(t) => {
            if t.internal() {
                call.internal = true;
                tracing::info!(upstream.internal = true, "git call to an internal host");
            }
            t
        }
        Err(EgressError::HostNotAllowed) => {
            call.deny(Outcome::Denied).await;
            return fail(StatusCode::FORBIDDEN, "denied", &request_id);
        }
        Err(EgressError::AddressNotAllowed) => {
            call.deny(Outcome::DeniedAddress).await;
            return fail(StatusCode::FORBIDDEN, "denied_address", &request_id);
        }
        Err(EgressError::Unresolvable) => {
            return call
                .failed(
                    Outcome::UpstreamUnreachable,
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    &request_id,
                )
                .await;
        }
    };
    let opts = relay.git().options;
    let Ok(client) =
        checked.streaming_client(opts.connect_timeout, opts.total_timeout, opts.idle_timeout)
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal", &request_id);
    };

    // A push the limits hold for a person: what it changes is read from its start, which goes on unchanged later.
    let mut pass = PassGuard::none();
    let mut body = Some(body);
    let mut read = None;
    if post && target.service == GitService::Push && access != GitAccess::Allow {
        let encoded = headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        let started = match body.take() {
            Some(b) if !encoded => git_push::read(b).await,
            _ => Err(git_push::Unreadable::Malformed),
        };
        let (push, start) = match started {
            Ok(x) => x,
            Err(why) => {
                tracing::info!(agent_id = %agent.agent_id, reason = why.as_str(), "git: held push could not be read");
                call.deny(Outcome::Denied).await;
                return fail(StatusCode::FORBIDDEN, "push_unreadable", &request_id);
            }
        };
        let held = !push.is_probe() && (access != GitAccess::ApproveDelete || push.deletes());
        if held {
            let action = held_push(&agent, binding, &target, access, &push);
            match crate::approvals::ask(&relay, action).await {
                Ok((id, guard)) => {
                    call.approval_id = id;
                    pass = guard;
                }
                Err(refused) => {
                    call.held(&refused).await;
                    start.drain().await;
                    return refuse_push(&push, &refused, &request_id);
                }
            }
        }
        read = Some(start);
    }

    // Decrypt, build the header and the redactor, drop the value.
    let value = match relay
        .decryptor()
        .decrypt(binding.secret_id, binding.version)
        .await
    {
        Ok(v) => v,
        Err(DecryptError::Material(MaterialError::NotFound)) => {
            return call
                .failed(
                    Outcome::MaterialError,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    &request_id,
                )
                .await;
        }
        Err(_) => {
            return call
                .failed(
                    Outcome::DecryptFailed,
                    StatusCode::BAD_GATEWAY,
                    "secret_unavailable",
                    &request_id,
                )
                .await;
        }
    };
    let Ok(cred) = parse_credential(value.expose()) else {
        return call
            .failed(
                Outcome::InjectFailed,
                StatusCode::BAD_GATEWAY,
                "secret_unusable",
                &request_id,
            )
            .await;
    };
    drop(value);
    if matches!(cred, Credential::App(_))
        && !(binding.host == "github.com" || relay.git().apps_any_host)
    {
        return call
            .failed(
                Outcome::InjectFailed,
                StatusCode::BAD_GATEWAY,
                "secret_unusable",
                &request_id,
            )
            .await;
    }
    let repo_full = format!("{}/{}", target.owner, target.repo);
    let minted = {
        let relay = relay.clone();
        let now = now.unix_timestamp();
        tokio::task::spawn_blocking(move || {
            upstream_token(&cred, &relay.git().tokens, &repo_full, now)
        })
        .await
    };
    let token = match minted {
        Ok(Ok(t)) => t,
        Ok(Err(_)) => {
            return call
                .failed(
                    Outcome::MaterialError,
                    StatusCode::BAD_GATEWAY,
                    "token_unavailable",
                    &request_id,
                )
                .await;
        }
        Err(_) => {
            return call
                .failed(
                    Outcome::InjectFailed,
                    StatusCode::BAD_GATEWAY,
                    "secret_unusable",
                    &request_id,
                )
                .await;
        }
    };
    // The redactor first: a token too short to scan for in its encoded forms is not relayed.
    let Some(redactor) = redactor_for(&token) else {
        return call
            .failed(
                Outcome::InjectFailed,
                StatusCode::BAD_GATEWAY,
                "secret_too_short",
                &request_id,
            )
            .await;
    };
    let auth_value = HeaderValue::from_str(&pat_header(&token))
        .ok()
        .map(|mut v| {
            v.set_sensitive(true);
            v
        });
    drop(token);
    let Some(auth_value) = auth_value else {
        return call
            .failed(
                Outcome::InjectFailed,
                StatusCode::BAD_GATEWAY,
                "secret_unusable",
                &request_id,
            )
            .await;
    };

    let mut url = checked.url().clone();
    let tail = if target.advertisement {
        "info/refs"
    } else {
        target.service.path()
    };
    url.set_path(&format!("{}/{}.git/{tail}", target.owner, target.repo));
    url.set_query(target.advertisement.then(|| target.service.query()));

    let mut up_headers = reqwest::header::HeaderMap::new();
    for name in FORWARD_REQUEST_HEADERS {
        for v in headers.get_all(*name) {
            if let Ok(n) = HeaderName::from_bytes(name.as_bytes()) {
                up_headers.append(n, v.clone());
            }
        }
    }
    up_headers.insert(header::AUTHORIZATION, auth_value);
    let mut req = client.request(
        if post {
            reqwest::Method::POST
        } else {
            reqwest::Method::GET
        },
        url,
    );
    req = req.headers(up_headers);
    if let Some(start) = read {
        req = req.body(reqwest::Body::wrap_stream(start.into_stream()));
    } else if let Some(body) = body.filter(|_| post) {
        req = req.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    // From here on the push may have arrived, so its approval is used.
    pass.used();
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) if e.is_timeout() => {
            return call
                .failed(
                    Outcome::UpstreamTimeout,
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    &request_id,
                )
                .await;
        }
        Err(e) if e.is_connect() => {
            return call
                .failed(
                    Outcome::UpstreamUnreachable,
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                    &request_id,
                )
                .await;
        }
        Err(_) => {
            return call
                .failed(
                    Outcome::UpstreamError,
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    &request_id,
                )
                .await;
        }
    };
    let status = resp.status();
    tracing::info!(
        agent_id = %agent.agent_id,
        secret_id = %binding.secret_id,
        git.service = target.service.event(),
        upstream.status = status.as_u16(),
        "git request relayed"
    );
    let code = Some(status.as_u16());
    // Never follow, and never hand the agent a Location or a credential challenge.
    if status.is_redirection() || status == StatusCode::UNAUTHORIZED {
        let slug = if status.is_redirection() {
            "upstream_redirect"
        } else {
            "upstream_unauthorized"
        };
        if !call.record(Outcome::UpstreamError, code).await {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit_failed",
                &request_id,
            );
        }
        return fail(StatusCode::BAD_GATEWAY, slug, &request_id);
    }

    // Redact the credential in the headers passed back; fail closed when a value still matches.
    let Some(out_headers) = scan_headers(&redactor, resp.headers()) else {
        return call
            .failed(
                Outcome::RedactionFailed,
                StatusCode::BAD_GATEWAY,
                "redaction_failed",
                &request_id,
            )
            .await;
    };
    // A Git stream goes through raw; anything else (an error page above all) is read, redacted
    // and re-checked, or withheld.
    let payload = if is_git_stream(status, resp.headers()) {
        Payload::Stream(resp)
    } else {
        match scan_body(resp, &redactor).await {
            Some(b) => Payload::Text(b),
            None => {
                return call
                    .failed(
                        Outcome::RedactionFailed,
                        StatusCode::BAD_GATEWAY,
                        "redaction_failed",
                        &request_id,
                    )
                    .await;
            }
        }
    };
    // The ledger takes the event before the agent sees the answer.
    if !call.record(Outcome::Ok, code).await {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            &request_id,
        );
    }
    let mut out = Response::builder().status(status);
    for (name, v) in out_headers {
        out = out.header(name, v);
    }
    let body = match payload {
        Payload::Text(b) => Body::from(b),
        Payload::Stream(r) => Body::from_stream(r.bytes_stream()),
    };
    out.body(body)
        .unwrap_or_else(|_| fail(StatusCode::BAD_GATEWAY, "upstream_error", &request_id))
}
