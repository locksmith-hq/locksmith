//! One call from the decision to the upstream and back.

use super::*;

pub(super) async fn run(
    relay: &Relay,
    call: &CallAudit,
    attempt: &mut Option<Uuid>,
    req: Parsed,
    only: Option<Only>,
    version_unread: bool,
) -> Result<RelayResponse, Failure> {
    let agent_id = call.agent_id;
    // A short-lived credential relays its one secret and nothing else (before any lookup).
    if only.is_some_and(|o| o.secret_id != req.secret_id) {
        return Err(denied());
    }
    if version_unread {
        return Err(grants_unavailable());
    }
    // 3. Grant and its expiry: refused before the binding lookup, DNS, fetch or unwrap. The
    // expiry is re-checked here because the set may come from the cache. Read for the secret and those its binding
    // combines it with (4b).
    let bound = relay.binding_for(req.secret_id);
    let combined = bound.iter().flat_map(Binding::secret_ids);
    let keys = key_names(combined.chain([req.secret_id]));
    let grants = relay.grants.grants_on(agent_id, keys).await.map_err(|e| {
        tracing::warn!(reason = e.as_str(), "agent grants could not be read");
        grants_unavailable()
    })?;
    let now = time::OffsetDateTime::now_utc();
    if !allows_relay(&grants, req.secret_id, now) {
        return Err(no_grant());
    }
    // 4. Binding and origin: refused before any fetch or unwrap. In the shared gateway a secret
    // with no binding of any kind gets a candidate from the request's `https` origin, pinned
    // after the attempt event (GW-2).
    let cloud = relay.cloud_binding_for(req.secret_id);
    let mut signed_for = None;
    let (binding, first_use) = match bound {
        Some(b) => (b, false),
        // Calls the gateway signs in: the host must be one of the cloud's own service addresses.
        None if let Some(cloud) = cloud => {
            signed_for = Some(match cloud {
                CloudBinding::Aws(aws) => {
                    let scope = crate::aws_calls::scope(aws, &req.url)
                        .ok_or_else(|| denied().with_message(NOT_AN_AWS_ADDRESS))?;
                    SignedFor::Aws(aws, scope)
                }
                CloudBinding::Gcp(gcp) => {
                    if let Some(why) =
                        crate::gcp_calls::refused(&req.method, &req.url, &req.headers)
                    {
                        return Err(denied().with_message(gcp_refusal(why)));
                    }
                    SignedFor::Gcp(gcp)
                }
            });
            let to_cloud = Binding {
                secret_id: req.secret_id,
                origin: req.url.origin().ascii_serialization(),
                ..Binding::default()
            };
            (to_cloud, false)
        }
        None if relay.pinner.is_some() && !relay.bindings.binds(req.secret_id) => (
            crate::pin::candidate(req.secret_id, &req.url).ok_or_else(denied)?,
            true,
        ),
        None => return Err(denied()),
    };
    // 4b. SB-2: every secret the binding combines needs the agent's relay grant too. The other
    // secrets are used at the version the grant reports as newest.
    let mut versions = Vec::new();
    for id in binding.secret_ids() {
        if id == req.secret_id {
            versions.push((id, req.version));
            continue;
        }
        if !allows_relay(&grants, id, now) {
            return Err(no_grant());
        }
        let newest = grants
            .iter()
            .find(|g| g.secret_id == id && g.current_version.is_some())
            .and_then(|g| g.current_version)
            .ok_or_else(|| {
                Failure::new(
                    Outcome::MaterialError,
                    StatusCode::BAD_GATEWAY,
                    "secret_unavailable",
                )
            })?;
        versions.push((id, newest));
    }
    // 4c. The limits on the grants of every secret the call uses, and on their agent (agent data model v2, V5):
    // method, host and path, before any DNS, fetch or unwrap. Checked after the binding, so a call the binding
    // refuses doesn't use up a rate.
    // A one-call pass is given back if the call fails before it is sent.
    let mut pass = crate::approvals::PassGuard::none();
    let mut used = binding.secret_ids();
    if !used.contains(&req.secret_id) {
        used.push(req.secret_id);
    }
    // Some services run the method such a header names, which the limits below would never see.
    if let Some(header) = crate::approvals::method_override(&req.headers)
        && used
            .iter()
            .any(|id| crate::grants::limited(&grants, *id, crate::grants::MODE_RELAY, now))
    {
        tracing::info!(
            reason = "method_override",
            "relay refused: a header names another method than the call's"
        );
        return Err(
            Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "limit_denied").with_message(
                format!(
                    "This agent has limits, so a call can't name another method in the {header} header. Send the \
                     call with the method itself, without that header."
                ),
            ),
        );
    }
    if matches!(signed_for, Some(SignedFor::Aws(..)))
        && crate::aws_calls::hides_an_action(&req.method, &req.url, &req.headers, &req.body)
        && crate::grants::limited(&grants, req.secret_id, crate::grants::MODE_RELAY, now)
    {
        tracing::info!(
            reason = "hidden_aws_action",
            "relay refused: a read names an AWS action its method does not show"
        );
        return Err(
            Failure::new(Outcome::Denied, StatusCode::FORBIDDEN, "limit_denied").with_message(
                "This agent has limits, so an AWS action can't be named in a GET call. Send the same action as a POST.",
            ),
        );
    }
    if let Some(refused) = crate::grants::limit_refusal(
        crate::grants::limit_counter(),
        agent_id,
        &grants,
        &used,
        now,
        ls_agent_token::limits::Call {
            method: req.method.as_str(),
            host: req.url.host_str().unwrap_or(""),
            path: req.url.path(),
        },
    ) {
        let held = match &refused {
            crate::grants::LimitRefusal::ApprovalRequired { rule_sha256 } => match &relay.approvals
            {
                Some(source) => {
                    source
                        .held(crate::approvals::HeldCall {
                            agent_id,
                            session: call.session,
                            secret_id: req.secret_id,
                            rule_sha256,
                            method: req.method.as_str(),
                            url: &req.url,
                            headers: &req.headers,
                            body: &req.body,
                        })
                        .await
                }
                None => None,
            },
            _ => None,
        };
        match held {
            // A person approved this call or the rule that holds it.
            Some(crate::approvals::Held::Pass(id)) => {
                tracing::info!(
                    "relay held by the grant's limits, let through by a person's approval"
                );
                if let Some(id) = &id {
                    let _ = call.approval.set(id.clone());
                }
                if let Some(source) = &relay.approvals {
                    pass = crate::approvals::PassGuard::new(source.clone(), agent_id, id);
                }
            }
            Some(crate::approvals::Held::Waiting(id)) => {
                tracing::info!(
                    reason = "approval_required",
                    "relay held for a person's approval"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::FORBIDDEN,
                    "approval_required",
                )
                .with_approval(id));
            }
            Some(crate::approvals::Held::Denied(id)) => {
                tracing::info!(
                    reason = "approval_denied",
                    "relay refused: a person denied this call"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::FORBIDDEN,
                    "approval_denied",
                )
                .with_approval(id));
            }
            Some(crate::approvals::Held::Busy) => {
                tracing::info!(
                    reason = "approvals_busy",
                    "relay refused: too many approvals open"
                );
                return Err(Failure::new(
                    Outcome::Denied,
                    StatusCode::TOO_MANY_REQUESTS,
                    "approvals_busy",
                ));
            }
            None => {
                tracing::info!(
                    reason = refused.as_str(),
                    "relay refused by the grant's limits"
                );
                let status = match refused {
                    crate::grants::LimitRefusal::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::FORBIDDEN,
                };
                let failure = Failure::new(Outcome::Denied, status, refused.as_str());
                // Held, and nobody was asked: do not say that someone was.
                return Err(match refused {
                    crate::grants::LimitRefusal::ApprovalRequired { .. } => failure.with_message(
                        ls_mcp_server::explain::sentence("approval_unavailable")
                            .unwrap_or_default(),
                    ),
                    _ => failure,
                });
            }
        }
    }

    drop(grants);
    // 5. Address guard (resolves once; the client is pinned to the result). The install's
    // internal hosts are reachable through a binding someone saved, never through a first-use pin:
    // not while pinning, and not later, when the pinned host may resolve somewhere else.
    let no_internal = InternalHosts::default();
    let internal = if first_use || binding.first_use {
        &no_internal
    } else {
        relay.internal_hosts()
    };
    #[cfg(test)]
    let (binding, req) = to_test_endpoint(relay, signed_for.as_ref(), binding, req);
    let target = egress::check_with(&binding, &req.url, relay.resolver.as_ref(), internal)
        .await
        .map_err(|e| match e {
            EgressError::HostNotAllowed => denied().with_message(not_bound_here(&binding.origin)),
            EgressError::AddressNotAllowed => Failure::new(
                Outcome::DeniedAddress,
                StatusCode::FORBIDDEN,
                "denied_address",
            ),
            EgressError::Unresolvable => Failure::new(
                Outcome::UpstreamUnreachable,
                StatusCode::BAD_GATEWAY,
                "upstream_unreachable",
            ),
        })?;
    if target.internal() {
        call.internal
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(upstream.internal = true, "relay to an internal host");
    }
    let client = target
        .client(relay.options.connect_timeout, relay.options.timeout)
        .map_err(|_| {
            Failure::new(
                Outcome::UpstreamError,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            )
        })?;

    // 6. Attempt event before anything touches the material or the KMS (fail closed).
    let id = relay
        .audit
        .append(call.event(EventKind::Attempt, None, None))
        .await
        .map_err(|_| {
            Failure::new(
                Outcome::AuditUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
            )
        })?;
    *attempt = Some(id);

    // 6b. First-use pin: the secret is sent only through the binding the control plane stored.
    if first_use {
        pin_first_use(relay, agent_id, &binding).await?;
    }

    // 7. Sign the call in to its cloud, or decrypt every secret the binding names.
    let built = match &signed_for {
        Some(SignedFor::Aws(aws, scope)) => {
            let creds = crate::aws_calls::session(relay, agent_id, aws)
                .await
                .map_err(|f| Failure::new(f.outcome, f.status, f.slug))?;
            aws_credential(&creds, scope, &req, target.url())
        }
        Some(SignedFor::Gcp(gcp)) => gcp_credential(relay, gcp, target.url()).await,
        None => {
            let mut values = std::collections::HashMap::new();
            for (id, version) in &versions {
                let v = relay
                    .decryptor
                    .decrypt(*id, *version)
                    .await
                    .map_err(decrypt_failure)?;
                values.insert(*id, v);
            }
            // 8. Build the credential, then drop the values; the redactor knows every secret part and
            // every composed form.
            credential(relay, &binding, &versions, &values, target.url()).await
        }
    };
    let Credential {
        inject,
        url,
        redactor,
    } = built?;
    let mut headers = req.headers;
    for (header_name, header_value) in inject {
        headers.remove(&header_name);
        headers.insert(header_name, header_value);
    }
    headers.insert(
        reqwest::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    pass.used();
    let sent = client
        .request(req.method, url)
        .headers(headers)
        .body(req.body)
        .send()
        .await;
    let mut resp = sent.map_err(|e| upstream_failure(&e))?;
    let status = resp.status().as_u16();

    // 9. Read (bounded), refuse encodings that cannot be scanned, redact, re-check.
    // `Transfer-Encoding` is checked too: hyper removes only `chunked`, so `gzip, chunked`
    // with no `Content-Encoding` would hand over a compressed body the redactor cannot read.
    let encoded = names_coding_other_than(
        resp.headers(),
        reqwest::header::CONTENT_ENCODING,
        "identity",
    ) || names_coding_other_than(
        resp.headers(),
        reqwest::header::TRANSFER_ENCODING,
        "chunked",
    );
    if encoded {
        return Err(Failure::redaction(status));
    }
    let mut raw = Zeroizing::new(Vec::new());
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let limit = relay.options.max_response_body;
                if raw.len() + chunk.len() > limit {
                    return Err(Failure::redaction(status).with_message(too_large(limit)));
                }
                raw.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                let mut f = upstream_failure(&e);
                f.upstream_status = Some(status);
                return Err(f);
            }
        }
    }
    let body = redactor.redact_all(&raw);
    drop(raw);

    let mut out_headers = Vec::new();
    for (name, value) in resp.headers() {
        if DROPPED_RESPONSE_HEADERS.contains(&name.as_str()) {
            continue;
        }
        let n = redactor.redact_all(name.as_str().as_bytes());
        let v = redactor.redact_all(value.as_bytes());
        out_headers.push((
            String::from_utf8_lossy(&n).into_owned(),
            String::from_utf8_lossy(&v).into_owned(),
        ));
    }

    // Belt and braces: nothing the redactor knows may remain.
    let leaked = !redactor.find(&body).is_empty()
        || out_headers.iter().any(|(n, v)| {
            !redactor.find(n.as_bytes()).is_empty() || !redactor.find(v.as_bytes()).is_empty()
        });
    if leaked {
        return Err(Failure::redaction(status));
    }

    let (body, body_base64) = match String::from_utf8(body) {
        Ok(text) => (Some(text), None),
        Err(e) => (None, Some(B64.encode(e.as_bytes()))),
    };
    Ok(RelayResponse {
        status,
        headers: out_headers,
        body,
        body_base64,
    })
}

pub(super) fn no_grant() -> Failure {
    Failure::new(Outcome::NoGrant, StatusCode::FORBIDDEN, "no_grant")
}
