use super::*;

#[test]
fn a_source_is_an_owner_and_a_repository() {
    for good in ["acme/api", "a/b", "Acme-Corp/my_repo.js"] {
        assert!(repository(good), "{good}");
    }
    for bad in [
        "acme",
        "/api",
        "acme/",
        "acme/api/x",
        "https://github.com/acme/api",
        "acme/a b",
        "ac_me/api",
    ] {
        assert!(!repository(bad), "{bad}");
    }
}
