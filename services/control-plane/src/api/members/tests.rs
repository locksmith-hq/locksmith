use super::*;
use OrgRole::{Admin, Member as Plain, Owner};

#[test]
fn the_invite_email_names_who_invited_and_the_workspace() {
    let from = InviteFrom {
        workspace: Some("Acme".to_owned()),
        inviter: Some("Olivia Owner".to_owned()),
    };
    let mail = invite_mail("https://ls.acme.test/", "tok", &from).rendered();
    assert_eq!(mail.subject, "Join Acme on Locksmith");
    assert!(
        mail.text
            .contains("Olivia Owner invited you to the Acme workspace on Locksmith.")
    );
    assert!(mail.text.contains("https://ls.acme.test/#/invite/tok"));
    let plain = invite_mail("https://ls.acme.test", "tok", &InviteFrom::default()).rendered();
    assert_eq!(plain.subject, "You are invited to Locksmith");
    assert!(plain.text.contains("\n\nOpen this link"));
}

#[test]
fn an_owner_manages_everyone_an_admin_never_an_owner_a_member_nobody() {
    for target in [Owner, Admin, Plain] {
        for next in [None, Some(Owner), Some(Admin), Some(Plain)] {
            assert!(may_manage(Some(Owner), target, next));
            assert!(!may_manage(Some(Plain), target, next));
            assert!(!may_manage(None, target, next));
        }
    }
    assert!(may_manage(Some(Admin), Admin, Some(Plain)));
    assert!(may_manage(Some(Admin), Plain, None));
    assert!(!may_manage(Some(Admin), Owner, None));
    assert!(!may_manage(Some(Admin), Owner, Some(Plain)));
    assert!(!may_manage(Some(Admin), Plain, Some(Owner)));
}

#[test]
fn email_follows_the_rule_invites_were_always_held_to() {
    for ok in [
        "a@b.co",
        "dave@acme.test",
        "first.last+tag@sub.example.com",
        "o'neil_1@x-y.io",
    ] {
        assert!(is_email(ok), "{ok}");
    }
    for bad in [
        "",
        "plain",
        "@acme.test",
        "a@",
        "a@acme",
        "a@acme.t",
        "a@.acme.test",
        "a@-acme.test",
        ".a@acme.test",
        "a.@acme.test",
        "a..b@acme.test",
        "a b@acme.test",
        "a@acme.t3st",
        "a@b@acme.test",
    ] {
        assert!(!is_email(bad), "{bad}");
    }
}
