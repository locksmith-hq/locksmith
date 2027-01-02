use super::*;
use crate::config::Bindings;

const FIXTURE: &str = r#"
org_id = "0197c1f0-0000-7000-8000-000000000001"

[[git_binding]]
secret_id = "0197c1f0-0000-7000-8000-000000000003"
host = "github.com"
repo_prefix = "acme/widgets"
services = ["fetch"]

[[git_binding]]
secret_id = "0197c1f0-0000-7000-8000-000000000004"
host = "github.com"
repo_prefix = "acme"
services = ["fetch", "push"]
"#;

fn bindings() -> Bindings {
    Bindings::parse(FIXTURE).expect("fixture parses")
}

fn id(n: u8) -> Uuid {
    Uuid::parse_str(&format!("0197c1f0-0000-7000-8000-00000000000{n}")).unwrap()
}

/// Git's user name says the conversation, and an id may have a colon where a token has none.
#[test]
fn the_token_and_the_conversation_are_read_from_gits_sign_in() {
    let read = |sign_in: &str| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(sign_in);
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {b64}")).unwrap(),
        );
        let out = agent_headers(&h);
        let get = |name: &str| out.get(name).map(|v| v.to_str().unwrap().to_owned());
        (get("authorization"), get(crate::session::HEADER))
    };
    let token = Some("Bearer t.o.k".to_owned());
    for (sign_in, conversation) in [
        ("conversation=c-1:t.o.k", Some("c-1")),
        ("conversation=a:b:t.o.k", Some("a:b")),
        ("locksmith-agent:t.o.k", None),
    ] {
        let said = conversation.map(str::to_owned);
        assert_eq!(read(sign_in), (token.clone(), said), "{sign_in}");
    }
}

#[test]
fn git_binding_fixture_parses() {
    let b = bindings();
    assert_eq!(b.git_bindings.len(), 2);
    assert_eq!(b.git_for_secret(id(3)).unwrap().repo_prefix, "acme/widgets");
    assert!(b.git_for_secret(id(9)).is_none());
}

#[test]
fn git_binding_allows_bound_fetch_and_push() {
    let b = bindings();
    let org = b.git_for_secret(id(4)).unwrap();
    let t = org
        .authorize(
            "github.com",
            "acme/tools.git/info/refs",
            Some("service=git-receive-pack"),
            false,
        )
        .unwrap();
    assert_eq!(
        (t.repo.as_str(), t.service, t.advertisement),
        ("tools", GitService::Push, true)
    );
    let t = org
        .authorize("github.com", "acme/tools/git-upload-pack", None, true)
        .unwrap();
    assert_eq!((t.service, t.advertisement), (GitService::Fetch, false));
}

#[test]
fn git_binding_denies_unbound_repo_host_and_service() {
    let b = bindings();
    let one = b.git_for_secret(id(3)).unwrap();
    let refs = "info/refs";
    let q = Some("service=git-upload-pack");
    assert_eq!(
        one.authorize("github.com", &format!("acme/other/{refs}"), q, false),
        Err(GitDenied::NotBound)
    );
    assert_eq!(
        one.authorize("gitlab.com", &format!("acme/widgets/{refs}"), q, false),
        Err(GitDenied::NotBound)
    );
    assert_eq!(
        one.authorize("github.com", "acme/widgets.git.git/info/refs", q, false),
        Err(GitDenied::NotBound)
    );
    assert_eq!(
        one.authorize("github.com", "acme/widgets/git-receive-pack", None, true),
        Err(GitDenied::ServiceNotAllowed)
    );
}

#[test]
fn git_binding_denies_everything_but_the_three_paths() {
    let b = bindings();
    let org = b.git_for_secret(id(4)).unwrap();
    for (path, query, post) in [
        ("acme/widgets/objects/info/packs", None, false),
        ("acme/widgets/info/refs", None, false),
        (
            "acme/widgets/info/refs",
            Some("service=git-upload-pack"),
            true,
        ),
        ("acme/widgets/git-upload-pack", None, false),
        ("acme/widgets/git-upload-pack", Some("x=1"), true),
        (
            "acme/../widgets/info/refs",
            Some("service=git-upload-pack"),
            false,
        ),
        ("acme/widgets", None, false),
        (
            "acme/widgets/info/refs/",
            Some("service=git-upload-pack"),
            false,
        ),
        (
            "acme/%2e%2e/info/refs",
            Some("service=git-upload-pack"),
            false,
        ),
        (
            "acme/.git/info/refs",
            Some("service=git-upload-pack"),
            false,
        ),
        ("acme//info/refs", Some("service=git-upload-pack"), false),
        ("acme", None, false),
        ("api/v3/repos/acme/widgets", None, false),
    ] {
        assert!(
            org.authorize("github.com", path, query, post).is_err(),
            "{path}"
        );
    }
}

#[test]
fn git_binding_rejects_duplicate_secret_id() {
    let one = "[[git_binding]]\nsecret_id = \"0197c1f0-0000-7000-8000-000000000003\"\nhost = \"github.com\"\nrepo_prefix = \"a\"\nservices = [\"fetch\"]\n";
    let toml = format!("org_id = \"0197c1f0-0000-7000-8000-000000000001\"\n{one}{one}");
    assert!(Bindings::parse(&toml).is_err());
}

#[test]
fn git_binding_rejects_invalid_config() {
    for bad in [
        r#"host = "GitHub.com"
repo_prefix = "a"
services = ["fetch"]"#,
        r#"host = "github.com"
repo_prefix = "a/b/c"
services = ["fetch"]"#,
        r#"host = "github.com"
repo_prefix = "a"
services = []"#,
        r#"host = "https://github.com"
repo_prefix = "a"
services = ["fetch"]"#,
    ] {
        let toml = format!(
            "org_id = \"0197c1f0-0000-7000-8000-000000000001\"\n[[git_binding]]\nsecret_id = \"0197c1f0-0000-7000-8000-000000000003\"\n{bad}\n"
        );
        assert!(Bindings::parse(&toml).is_err(), "{bad}");
    }
}
