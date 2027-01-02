//! Signing in, second factors, accounts and password resets.

use super::*;

fn auth(
    kind: Code,
    user: Uuid,
    target: Option<Target>,
    outcome: Code,
    issuer: &str,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(h) = issuer_host(issuer) {
        attrs = attrs.host(attr::ISSUER, h);
    }
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind,
        actor: Actor::User(user),
        target,
        outcome,
        attrs,
    }
}

// The account events below (`auth.*`) go to the user's own account log ([`append_account`], decision WA-2): the
// chain is the user's, so they name no workspace.

/// `auth.sign_in`: a verified human started a session.
pub fn auth_sign_in(user: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_IN, user, None, outcome::OK, issuer, None)
}

/// `auth.sign_out`: the human ended the session (the client discards its tokens).
pub fn auth_sign_out(user: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_OUT, user, None, outcome::OK, issuer, None)
}

/// `auth.email_code.sent|passed|failed`: the second step of a sign-in. Never records the code.
pub fn auth_email_code(kind: Code, user: Uuid, issuer: &str) -> Event {
    let outcome = if kind == kind::AUTH_EMAIL_CODE_FAILED {
        outcome::DENIED
    } else {
        outcome::OK
    };
    auth(kind, user, None, outcome, issuer, None)
}

pub(super) fn on_off(on: bool) -> Code {
    if on {
        Code::new("on")
    } else {
        Code::new("off")
    }
}

/// `auth.email_code.switched`: the user turned asking for a code at every sign-in on or off.
pub fn auth_email_code_switched(user: Uuid, on: bool) -> Event {
    Event {
        kind: kind::AUTH_EMAIL_CODE_SWITCHED,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().code(attr::ENABLED, on_off(on)),
    }
}

/// `auth.authenticator.added|removed|passed|failed`, `auth.recovery_code.used`: never the secret or a code.
pub fn auth_authenticator(kind: Code, user: Uuid) -> Event {
    let outcome = if kind == kind::AUTH_AUTHENTICATOR_FAILED {
        outcome::DENIED
    } else {
        outcome::OK
    };
    Event {
        kind,
        actor: Actor::User(user),
        target: None,
        outcome,
        attrs: Attrs::new(),
    }
}

/// `auth.device.added`: a first sign-in from a browser. Never what the browser is, or where.
pub fn auth_device_added(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_DEVICE_ADDED,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `org.restored`: the org's deletion was undone.
pub fn org_restored(by: Actor, org_id: Uuid) -> Event {
    admin(kind::ORG_RESTORED, by, Target::Org(org_id), Attrs::new())
}

/// `org.erased`: the org's data is gone for good. The last event of its ledger.
pub fn org_erased(org_id: Uuid) -> Event {
    admin(
        kind::ORG_ERASED,
        Actor::Service(Code::new("erasure")),
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `account.suspended` or `account.reinstated`, in the user's own account log.
pub fn account_suspension(by: Actor, suspended: bool) -> Event {
    Event {
        kind: if suspended {
            kind::ACCOUNT_SUSPENDED
        } else {
            kind::ACCOUNT_REINSTATED
        },
        actor: by,
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `account.deletion_requested` or `account.deletion_cancelled`, in the user's own account log.
pub fn account_deletion(by: Actor, requested: bool) -> Event {
    Event {
        kind: if requested {
            kind::ACCOUNT_DELETION_REQUESTED
        } else {
            kind::ACCOUNT_DELETION_CANCELLED
        },
        actor: by,
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new(),
    }
}

/// `auth.device.signed_out`: the user ended `sessions` console sessions on other devices.
pub fn auth_device_signed_out(user: Uuid, sessions: usize) -> Event {
    Event {
        kind: kind::AUTH_DEVICE_SIGNED_OUT,
        actor: Actor::User(user),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().int(attr::COUNT, i64::try_from(sessions).unwrap_or(i64::MAX)),
    }
}

/// `auth.sign_in_pass.given`: an owner or admin let `member` into the org without a code for 24 hours.
pub fn sign_in_pass_given(user: Uuid, org_id: Uuid, member: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, member);
    membership(kind::AUTH_SIGN_IN_PASS_GIVEN, user, org_id, attrs)
}

/// `auth.password_reset.link_made`: an owner or admin made a password reset link for `member`.
pub fn password_reset_link_made(user: Uuid, org_id: Uuid, member: Uuid) -> Event {
    let attrs = Attrs::new().id(attr::MEMBER_ID, member);
    membership(kind::AUTH_PASSWORD_RESET_LINK_MADE, user, org_id, attrs)
}

/// `auth.password_reset.link_made` by `locksmith password-reset-link` on the server, for `member`.
pub fn password_reset_link_made_on_server(org_id: Uuid, member: Uuid) -> Event {
    admin(
        kind::AUTH_PASSWORD_RESET_LINK_MADE,
        Actor::Service(ls_audit::service::SERVER_COMMAND),
        Target::Org(org_id),
        Attrs::new().id(attr::MEMBER_ID, member),
    )
}

/// `auth.password_reset.emailed`: a reset link went to the user's own address.
pub fn password_reset_emailed(user: Uuid, org_id: Uuid) -> Event {
    membership(
        kind::AUTH_PASSWORD_RESET_EMAILED,
        user,
        org_id,
        Attrs::new(),
    )
}

/// `auth.password_reset.done`: the user chose a new password with a reset link.
pub fn password_reset_done(user: Uuid, org_id: Uuid) -> Event {
    membership(kind::AUTH_PASSWORD_RESET_DONE, user, org_id, Attrs::new())
}

/// `org.sign_in_rules_reset`: `locksmith sign-in-rules reset` turned every method back on and stopped requiring a
/// code.
pub fn org_sign_in_rules_reset(org_id: Uuid) -> Event {
    admin(
        kind::ORG_SIGN_IN_RULES_RESET,
        Actor::Service(ls_audit::service::SERVER_COMMAND),
        Target::Org(org_id),
        Attrs::new(),
    )
}

/// `auth.email_code.switched` (off) by `locksmith sign-in-rules reset`, in the user's account log.
pub fn email_code_switched_by_server(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_EMAIL_CODE_SWITCHED,
        actor: Actor::Service(ls_audit::service::SERVER_COMMAND),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new()
            .id(attr::MEMBER_ID, user)
            .code(attr::ENABLED, on_off(false)),
    }
}

/// `auth.authenticator.removed` by `locksmith sign-in-rules reset`, in the user's account log.
pub fn authenticator_removed_by_server(user: Uuid) -> Event {
    Event {
        kind: kind::AUTH_AUTHENTICATOR_REMOVED,
        actor: Actor::Service(ls_audit::service::SERVER_COMMAND),
        target: None,
        outcome: outcome::OK,
        attrs: Attrs::new().id(attr::MEMBER_ID, user),
    }
}

/// What a change of the sign-in rules did, as `org.sign_in_rules_changed` says it: the loosest part of it, because the
/// owners are told of one.
pub const RULE_CHANGES: [&str; 4] = ["code_off", "method_on", "code_on", "method_off"];

fn rule_change(before: &crate::users::SignInRules, after: &crate::users::SignInRules) -> Code {
    let on = |was: bool, is: bool| is && !was;
    if on(after.require_email_code, before.require_email_code) {
        Code::new("code_off")
    } else if on(before.allow_password, after.allow_password)
        || on(before.allow_google, after.allow_google)
        || on(before.allow_github, after.allow_github)
    {
        Code::new("method_on")
    } else if on(before.require_email_code, after.require_email_code) {
        Code::new("code_on")
    } else {
        Code::new("method_off")
    }
}

/// `org.sign_in_rules_changed`: the methods the org now accepts, whether it requires a code, and what changed.
pub fn org_sign_in_rules_changed(
    user: Uuid,
    org_id: Uuid,
    before: &crate::users::SignInRules,
    rules: &crate::users::SignInRules,
) -> Event {
    let allow = match (rules.allow_github, rules.allow_google, rules.allow_password) {
        (true, true, true) => Code::new("github.google.password"),
        (true, true, false) => Code::new("github.google"),
        (true, false, true) => Code::new("github.password"),
        (false, true, true) => Code::new("google.password"),
        (true, false, false) => Code::new("github"),
        (false, true, false) => Code::new("google"),
        (false, false, true) => Code::new("password"),
        (false, false, false) => Code::new("none"),
    };
    admin(
        kind::ORG_SIGN_IN_RULES_CHANGED,
        Actor::User(user),
        Target::Org(org_id),
        Attrs::new()
            .code(attr::ALLOW, allow)
            .code(attr::ENABLED, on_off(rules.require_email_code))
            .code(attr::CHANGE, rule_change(before, rules)),
    )
}

/// `auth.verify_failed`: a known user's identity was refused; `reason` is a static code.
pub fn auth_verify_failed(user: Uuid, issuer: &str, reason: Code) -> Event {
    auth(
        kind::AUTH_VERIFY_FAILED,
        user,
        None,
        outcome::DENIED,
        issuer,
        Some(reason),
    )
}

/// `auth.identity_linked`: a new identity was added to the user by its verified email.
pub fn auth_identity_linked(user: Uuid, issuer: &str, method: crate::auth::SignInMethod) -> Event {
    use crate::auth::SignInMethod;
    let mut event = auth(
        kind::AUTH_IDENTITY_LINKED,
        user,
        None,
        outcome::OK,
        issuer,
        None,
    );
    let method = match method {
        SignInMethod::Password => Code::new("password"),
        SignInMethod::Google => Code::new("google"),
        SignInMethod::Github => Code::new("github"),
        SignInMethod::Other => Code::new("other"),
    };
    event.attrs = event.attrs.code(attr::METHOD, method);
    event
}
