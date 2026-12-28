//! Workload identity login (D4 task 5.1): fetch an external OIDC token from the runner (GitHub
//! Actions request variables, or a projected Kubernetes token file), exchange it at the control
//! plane's `POST /v1/workload-tokens` and keep only the resulting agent token in `agent.json`.
//!
//! The external token lives in a `SecretString` for one call: it is never an argv element, never
//! written to disk and never part of an error or output. Errors are fixed slugs like the rest of
//! this crate.

use super::*;

/// Environment variable naming the trust policy handle (`lsw_...`, not a secret).
pub const WORKLOAD_POLICY_ENV: &str = "LOCKSMITH_WORKLOAD_POLICY";
/// Environment variable with the audience to request (default: the control plane URL).
pub const WORKLOAD_AUDIENCE_ENV: &str = "LOCKSMITH_WORKLOAD_AUDIENCE";
/// Environment variable with the projected token file (Kubernetes).
pub const WORKLOAD_TOKEN_FILE_ENV: &str = "LOCKSMITH_WORKLOAD_TOKEN_FILE";
/// GitHub Actions runner variable: URL to request an OIDC token from.
pub const GITHUB_REQUEST_URL_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// GitHub Actions runner variable: bearer token for that request.
pub const GITHUB_REQUEST_TOKEN_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
/// Kubernetes default service account token path, used when no file is given.
pub const KUBERNETES_DEFAULT_TOKEN_FILE: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/token";
/// Largest token file or runner response read (an OIDC JWT is a few KiB).
const MAX_TOKEN_BYTES: u64 = 64 * 1024;

/// `lsw_` followed by base64url characters: shape check only, the server decides validity.
pub fn valid_policy_handle(h: &str) -> bool {
    h.len() <= 256
        && h.strip_prefix("lsw_").is_some_and(|r| {
            !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
        })
}

/// The runner request URL: `https`, or `http` on loopback (tests); no credentials. A query is
/// expected (GitHub adds one) and kept.
fn parse_runner_url(raw: &str) -> Result<Url> {
    let bad = || usage("the runner token request URL is not an https URL");
    let url = Url::parse(raw).map_err(|_| bad())?;
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => return Err(bad()),
    };
    let ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !ok || !url.username().is_empty() || url.password().is_some() {
        return Err(bad());
    }
    Ok(url)
}

/// Ask the GitHub Actions runner for an OIDC token with `audience`.
pub fn fetch_github_token(
    request_url: &str,
    request_token: &SecretString,
    audience: &str,
) -> Result<SecretString> {
    let mut url = parse_runner_url(request_url)?;
    url.query_pairs_mut().append_pair("audience", audience);
    let resp = send(
        "runner_identity",
        client()?
            .get(url)
            .bearer_auth(request_token.expose_secret())
            .header("accept", "application/json"),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    if !status.is_success() {
        return Err(fail(&format!(
            "the runner refused the identity token request ({})",
            status.as_u16()
        )));
    }
    #[derive(Deserialize)]
    struct Value {
        value: String,
    }
    let v: Value = serde_json::from_slice(&body)
        .map_err(|_| fail("the runner identity token response is unexpected"))?;
    let v = Zeroizing::new(v.value);
    if v.trim().is_empty() {
        return Err(fail("the runner returned no identity token"));
    }
    Ok(SecretString::from(v.trim().to_owned()))
}

/// Read a projected service account token file (refuses an oversized or empty file).
pub fn read_token_file(path: &std::path::Path) -> Result<SecretString> {
    let mut buf = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_TOKEN_BYTES + 1).read_to_end(&mut buf))
        .map_err(|_| fail("cannot read the projected token file"))?;
    if buf.len() as u64 > MAX_TOKEN_BYTES {
        return Err(fail("the projected token file is too large"));
    }
    let s = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *buf))
            .map_err(|_| fail("the projected token file is not text"))?,
    );
    let t = s.trim();
    if t.is_empty() {
        return Err(fail("the projected token file is empty"));
    }
    Ok(SecretString::from(t.to_owned()))
}

/// Exchange an external token at `POST /v1/workload-tokens` and save the agent token.
pub fn login_workload(
    control_plane: &str,
    gateway: &str,
    policy: &str,
    external: &SecretString,
) -> Result<(State, u64)> {
    let control_plane = parse_endpoint(control_plane)?;
    let gateway = parse_endpoint(gateway)?;
    if !valid_policy_handle(policy) {
        return Err(usage(
            "the workload policy handle is not valid (expected lsw_...)",
        ));
    }
    let mut req = Zeroizing::new(
        serde_json::to_vec(&json!({ "policy": policy, "token": external.expose_secret() }))
            .map_err(|_| fail("cannot encode the request"))?,
    );
    let resp = send(
        "workload_token",
        client()?
            .post(format!("{control_plane}/v1/workload-tokens"))
            .header("content-type", "application/json")
            .header("x-amz-content-sha256", crate::body_sha256(&req))
            .body(std::mem::take(&mut *req)),
    )?;
    let status = resp.status();
    let body = read_body(resp)?;
    if !status.is_success() {
        return Err(Error {
            kind: ErrorKind::Failure,
            message: format!(
                "workload login failed: {} (token not accepted by the policy)",
                status.as_u16()
            ),
        });
    }
    let t: TokenResponse = serde_json::from_slice(&body)
        .map_err(|_| fail("workload login failed: unexpected response from the control plane"))?;
    let state = State {
        token: SecretString::from(t.access_token),
        expires_at: now_unix() + t.expires_in,
        control_plane_url: control_plane,
        gateway_url: gateway,
        conversation: crate::started_in(),
    };
    state.save()?;
    Ok((state, t.expires_in))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Server;

    fn message<T>(r: Result<T>) -> String {
        r.err().unwrap().message
    }

    #[test]
    fn the_runner_is_asked_for_our_audience_and_its_answer_is_checked() {
        let s = Server::json(vec![
            (200, json!({"value": " external.jwt "})),
            (200, json!({"value": " "})),
            (200, json!({"token": "CANARY"})),
            (403, json!({"message": "CANARY"})),
        ]);
        let url = format!("{}/token?api-version=2", s.url);
        let fetch =
            || fetch_github_token(&url, &SecretString::from("runner"), "https://ls.example");
        assert!(fetch().unwrap().expose_secret() == "external.jwt");
        assert_eq!(message(fetch()), "the runner returned no identity token");
        assert!(message(fetch()).ends_with("response is unexpected"));
        assert!(message(fetch()).ends_with("(403)"));
        let asked = &s.requests()[0];
        assert!(
            asked.starts_with("GET /token?api-version=2&audience=https%3A%2F%2Fls.example "),
            "{asked}"
        );
        assert!(asked.contains("authorization: Bearer runner"));
    }

    /// The runner's bearer token goes with the request, so only to an https address.
    #[test]
    fn the_runner_token_is_never_sent_in_plain_text_across_a_network() {
        for url in [
            "http://runner.example/token",
            "https://u:p@runner.example/token",
            "data:text/plain,x",
            "nope",
        ] {
            let e = fetch_github_token(url, &SecretString::from("runner"), "a").err();
            assert_eq!(e.unwrap().kind, ErrorKind::Usage, "{url}");
        }
    }

    #[test]
    fn a_projected_token_file_must_hold_one_token() {
        let path = std::env::temp_dir().join(format!("ls-workload-{}", std::process::id()));
        let read = |body: &[u8]| {
            std::fs::write(&path, body).unwrap();
            read_token_file(&path)
        };
        assert!(read(b"external.jwt\n").unwrap().expose_secret() == "external.jwt");
        assert!(message(read(b" \n")).ends_with("is empty"));
        assert!(message(read(b"\xff\xfe")).ends_with("is not text"));
        assert!(message(read(&vec![b'a'; MAX_TOKEN_BYTES as usize + 1])).ends_with("too large"));
        std::fs::remove_file(&path).unwrap();
        assert!(message(read_token_file(&path)).starts_with("cannot read"));
    }

    #[test]
    fn a_refused_exchange_says_only_that_the_policy_did_not_accept_it() {
        let s = Server::json(vec![
            (401, json!({"detail": "CANARY"})),
            (200, json!({"detail": "CANARY"})),
        ]);
        let login = |policy: &str| {
            login_workload(&s.url, &s.url, policy, &SecretString::from("external.jwt"))
        };
        assert_eq!(login("not-a-handle").err().unwrap().kind, ErrorKind::Usage);
        assert!(message(login("lsw_abc")).contains("401 (token not accepted by the policy)"));
        assert!(message(login("lsw_abc")).ends_with("unexpected response from the control plane"));
        assert_eq!(s.requests().len(), 2);
    }
}
