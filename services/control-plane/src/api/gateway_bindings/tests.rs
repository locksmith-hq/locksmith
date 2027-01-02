use super::{name_suffixes, pin_name};
use uuid::Uuid;

#[test]
fn a_pin_is_named_after_its_host_and_secret() {
    let id = Uuid::parse_str("0199abcd-0000-7000-8000-00000012ab34").unwrap();
    assert_eq!(pin_name("api.example.com", id), "api-example-com-12ab34");
    assert_eq!(
        pin_name("a-very-long-subdomain.of.some.example.org", id),
        "a-very-long-subdomain-of-12ab34"
    );
    assert_eq!(pin_name("[::1]", id), "1-12ab34");
    assert_eq!(pin_name("...", id), "host-12ab34");
}

#[test]
fn secrets_saved_in_the_same_moment_get_different_names() {
    // Two UUIDv7 ids of the same millisecond share their first twelve characters.
    let a = Uuid::parse_str("019b0f2a-1c3d-7aaa-8bbb-000000000001").unwrap();
    let b = Uuid::parse_str("019b0f2a-1c3d-7ccc-8ddd-000000000002").unwrap();
    assert_ne!(pin_name("api.stripe.com", a), pin_name("api.stripe.com", b));
    assert_ne!(name_suffixes(a)[0], name_suffixes(b)[0]);
    for s in name_suffixes(a) {
        assert_eq!(s.len(), 6);
    }
}
