//! First use pins the host, and internal hosts.

use super::*;

/// What [`StubPinner`] answers.
#[derive(Clone, Copy)]
enum PinAnswer {
    /// The candidate it was sent: the pin was written (or was already this one).
    Echo,
    /// Another origin: someone else's pin won.
    Other,
    Refused,
    /// A production secret: only an owner or admin binds it.
    Production,
    Unavailable,
}

struct StubPinner {
    answer: PinAnswer,
    calls: std::sync::Mutex<Vec<(Uuid, Binding)>>,
}

impl StubPinner {
    fn new(answer: PinAnswer) -> Arc<Self> {
        Arc::new(Self {
            answer,
            calls: Default::default(),
        })
    }

    fn calls(&self) -> Vec<(Uuid, Binding)> {
        self.calls.lock().unwrap().clone()
    }
}

impl crate::pin::BindingPinner for StubPinner {
    fn pin(
        &self,
        agent_id: Uuid,
        candidate: &Binding,
    ) -> crate::decrypt::BoxFuture<'_, Result<Binding, crate::pin::PinError>> {
        self.calls
            .lock()
            .unwrap()
            .push((agent_id, candidate.clone()));
        let out = match self.answer {
            PinAnswer::Echo => Ok(candidate.clone()),
            PinAnswer::Other => Ok(Binding {
                origin: "https://elsewhere.test".to_owned(),
                ..candidate.clone()
            }),
            PinAnswer::Refused => Err(crate::pin::PinError::Refused),
            PinAnswer::Production => Err(crate::pin::PinError::Production),
            PinAnswer::Unavailable => Err(crate::pin::PinError::Unavailable),
        };
        Box::pin(async move { out })
    }
}

/// The admin listed the host's address as internal: a binding to it relays without
/// `allow_private_hosts`, and both ledger events say so.
#[tokio::test]
async fn a_binding_reaches_a_listed_internal_host_and_the_ledger_marks_it() {
    // SECRET's binding, without `allow_private_hosts`: its host resolves to loopback.
    let h = harness(Setup {
        internal_hosts: "127.0.0.1",
        secret_binding: Some(|origin, _| binding(SECRET, origin, false)),
        ..Setup::default()
    })
    .await;
    Mock::given(method("GET"))
        .and(path("/v1/repos"))
        .and(has_header("authorization", injected().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
        .expect(1)
        .mount(&h.upstream)
        .await;
    let (status, raw) = h
        .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    let ev = h.audit.stored();
    assert_eq!(ev.len(), 2);
    assert!(matches!(ev[0].1.kind, EventKind::Attempt));
    assert!(matches!(ev[1].1.kind, EventKind::Outcome(Outcome::Ok)));
    assert!(ev.iter().all(|(_, e)| e.internal), "both events marked");
    h.assert_audit_clean();
    // Without the setting the same binding is refused (the default).
    let h = harness(Setup {
        secret_binding: Some(|origin, _| binding(SECRET, origin, false)),
        ..Setup::default()
    })
    .await;
    let (status, raw) = h
        .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
}

/// A listed name never reaches loopback, and an unlisted internal address stays refused.
#[tokio::test]
async fn internal_hosts_do_not_open_what_they_do_not_list() {
    for listed in ["internal.test", "10.0.0.0/8"] {
        let h = harness(Setup {
            internal_hosts: listed,
            ..Setup::default()
        })
        .await;
        let port = h.upstream.address().port();
        let (status, raw) = h
            .relay_get(INTERNAL, &format!("http://internal.test:{port}/x"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{listed}");
        assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
        assert_eq!(Harness::hits(&h.upstream).await, 0);
        assert_eq!(h.kms_calls().await, 0);
    }
}

fn pin_setup(pinner: Arc<StubPinner>) -> Setup {
    Setup {
        pinner: Some(pinner),
        options: RelayOptions {
            connect_timeout: Duration::from_millis(200),
            timeout: Duration::from_millis(300),
            ..Setup::default().options
        },
        ..Setup::default()
    }
}

#[tokio::test]
async fn first_use_pins_the_https_origin_after_the_attempt_and_before_the_decrypt() {
    let pinner = StubPinner::new(PinAnswer::Echo);
    let h = harness(pin_setup(pinner.clone())).await;
    // Pinned, decrypted and sent (the TEST-NET address may not answer; the outcome is not
    // what this test is about).
    let _ = h.relay_get(UNBOUND, "https://pin.test/v1/x?q=1").await;
    let calls = pinner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, AGENT);
    assert_eq!(calls[0].1.origin, "https://pin.test");
    assert_eq!(calls[0].1.header, "Authorization");
    assert_eq!(calls[0].1.template, "Bearer {secret}");
    assert!(!calls[0].1.allow_private_hosts);
    assert_eq!(h.kms_calls().await, 1, "decrypted after the pin");
    h.assert_attempts_closed();
    h.assert_audit_clean();

    // The pin is used until the app is rebuilt with it: no second pin, and another origin is
    // refused before anything is decrypted.
    let _ = h.relay_get(UNBOUND, "https://pin.test/v1/y").await;
    assert_eq!(pinner.calls().len(), 1, "pinned once");
    let (status, raw) = h.relay_get(UNBOUND, "https://other.test/v1/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("\"denied\""));
    assert_eq!(pinner.calls().len(), 1);
}

/// Internal hosts are reached through a binding someone saved, never through a first-use pin.
#[tokio::test]
async fn first_use_never_pins_an_internal_host() {
    let pinner = StubPinner::new(PinAnswer::Echo);
    let h = harness(Setup {
        internal_hosts: "127.0.0.1",
        ..pin_setup(pinner.clone())
    })
    .await;
    let (status, raw) = h.relay_get(UNBOUND, "https://internal.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
    assert!(pinner.calls().is_empty());
    assert_eq!(h.kms_calls().await, 0);
}

/// A pinned host that later resolves into a listed network stays refused: a pin is not a
/// binding someone saved, on its first call or any later one.
#[tokio::test]
async fn a_pinned_host_rebound_into_an_internal_network_is_refused() {
    let pinner = StubPinner::new(PinAnswer::Echo);
    let h = harness(Setup {
        internal_hosts: "10.0.0.0/8",
        ..pin_setup(pinner.clone())
    })
    .await;
    // Pinned on a public address (TEST-NET-3 never answers; the outcome does not matter).
    let _ = h.relay_get(UNBOUND, "https://pin.test/x").await;
    assert_eq!(pinner.calls().len(), 1);
    let kms = h.kms_calls().await;
    // The record now points into the listed network.
    h.resolver
        .change("pin.test", &["10.0.0.5".parse().unwrap()]);
    let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
    assert_eq!(h.kms_calls().await, kms, "nothing decrypted");
}

/// A first-use binding as the control plane serves it after the app reloads: same rule.
#[tokio::test]
async fn a_served_first_use_binding_never_reaches_internal_hosts() {
    let h = harness(Setup {
        internal_hosts: "127.0.0.1",
        secret_binding: Some(|origin, _| Binding {
            first_use: true,
            ..binding(SECRET, origin, false)
        }),
        ..Setup::default()
    })
    .await;
    let (status, raw) = h
        .relay_get(SECRET, &format!("{}/v1/repos", h.origin()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("denied_address"));
    assert_eq!(Harness::hits(&h.upstream).await, 0);
}

#[tokio::test]
async fn first_use_never_pins_a_refused_or_unsafe_request() {
    let pinner = StubPinner::new(PinAnswer::Echo);
    let h = harness(pin_setup(pinner.clone())).await;
    // No grant: refused before the binding lookup (set before the first call is cached).
    h.grants.set(AGENT, vec![grant(SECRET, "TEST", None)]);
    let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("no_grant"));
    assert!(pinner.calls().is_empty());

    let h = harness(pin_setup(pinner.clone())).await;
    let port = h.upstream.address().port();
    // Plain http, credentials in the URL, a host that resolves to loopback, an IP literal on
    // a private address: refused before any pin.
    for url in [
        format!("http://upstream.test:{port}/x"),
        "https://u:p@pin.test/x".to_owned(),
        format!("https://internal.test:{port}/x"),
        "https://10.0.0.1/x".to_owned(),
    ] {
        let (status, _) = h.relay_get(UNBOUND, &url).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{url}");
    }
    // A bound secret is never re-pinned: another origin is refused.
    let (status, _) = h.relay_get(SECRET, "https://pin.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    assert!(pinner.calls().is_empty(), "nothing pinned");
    assert_eq!(h.kms_calls().await, 0);
    h.assert_attempts_closed();
}

#[tokio::test]
async fn first_use_relays_only_through_the_stored_pin() {
    for (answer, want, slug) in [
        (PinAnswer::Other, StatusCode::FORBIDDEN, "\"denied\""),
        (PinAnswer::Refused, StatusCode::FORBIDDEN, "\"denied\""),
        (
            PinAnswer::Production,
            StatusCode::FORBIDDEN,
            "binding_required",
        ),
        (
            PinAnswer::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "binding_unavailable",
        ),
    ] {
        let pinner = StubPinner::new(answer);
        let h = harness(pin_setup(pinner.clone())).await;
        let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
        assert_eq!(status, want, "{slug}");
        assert!(String::from_utf8_lossy(&raw).contains(slug));
        assert_eq!(pinner.calls().len(), 1);
        assert_eq!(h.kms_calls().await, 0, "nothing decrypted");
        assert_eq!(
            h.outcomes(),
            vec!["denied"],
            "the attempt is closed as denied"
        );
        h.assert_attempts_closed();
    }
}

/// Self-host trial 5, Medium 7: a production tag revokes the grant, but the gateway's cached grant set still has
/// it. The control plane refuses the pin as production; the fresh read says why: no grant.
#[tokio::test]
async fn a_grant_revoked_since_the_cached_read_answers_no_grant_not_binding_required() {
    let pinner = StubPinner::new(PinAnswer::Production);
    let h = harness(pin_setup(pinner.clone())).await;
    let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&raw).contains("binding_required"));
    // Revoked: the cache (TTL in front of the stub) still serves the old set to step 3.
    h.grants.set(AGENT, Vec::new());
    let (status, raw) = h.relay_get(UNBOUND, "https://pin.test/x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        String::from_utf8_lossy(&raw).contains("\"no_grant\""),
        "{}",
        String::from_utf8_lossy(&raw)
    );
    assert_eq!(h.kms_calls().await, 0, "nothing decrypted");
    h.assert_attempts_closed();
}

#[test]
fn a_secret_bound_for_another_kind_is_never_pinned() {
    let mut b = Bindings::none();
    b.git_bindings = vec![
            toml::from_str(&format!(
                "secret_id = \"{UNBOUND}\"\nhost = \"github.com\"\nrepo_prefix = \"acme\"\nservices = [\"fetch\"]\n"
            ))
            .unwrap(),
        ];
    assert!(b.binds(UNBOUND));
    assert!(!b.binds(SECRET));
}
