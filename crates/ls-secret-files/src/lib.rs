//! The one list of files that hold secrets, and of the programs made to open each.
//!
//! Everything that has to know whether a file holds secrets asks here: the agents' hooks, the scanner of the desktop
//! app, and the background programs of Locksmith Cloud. A new place is one line in [`PLACES`].
//!
//! Only names are looked at. Nothing here opens a file, so it can be asked while a program waits for its answer.

/// What a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The variables of a project: `.env` and its variants.
    Env,
    /// A private key, or a store of them.
    PrivateKey,
    /// What a tool, a cloud's command line or an agent signs in with.
    Login,
    /// A whole store of passwords.
    PasswordStore,
}

/// Whether the name alone is enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sure {
    /// The file is made for secrets.
    Yes,
    /// The file is often without one (`.npmrc`, `.envrc`): look at its text where that is possible.
    LookInside,
}

/// Where a file is, below a home folder. Written with `/` and in small letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// This file: `.aws/credentials`.
    File(&'static str),
    /// Every file in this folder and below it: `.aws/sso/cache`.
    Folder(&'static str),
}

/// One place that holds secrets, the same on every computer.
#[derive(Debug, Clone, Copy)]
pub struct Place {
    pub at: At,
    pub kind: Kind,
    pub sure: Sure,
    /// The programs made to sign in with it, by the names of their files.
    pub tools: &'static [&'static str],
}

/// One line of [`PLACES`]: where, what, whether the name is enough, and the programs made for it.
macro_rules! place {
    ($at:ident $path:literal, $kind:ident, $sure:ident, $tools:expr) => {
        Place {
            at: At::$at($path),
            kind: Kind::$kind,
            sure: Sure::$sure,
            tools: $tools,
        }
    };
}

const SSH: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "ssh-add",
    "ssh-agent",
    "ssh-keygen",
    "git",
    "rsync",
];
const GPG: &[&str] = &["gpg", "gpg2", "gpg-agent", "keyboxd"];
const AWS: &[&str] = &["aws", "terraform", "tofu", "cdk", "sam"];
const GCLOUD: &[&str] = &["gcloud", "gsutil", "bq"];
const NPM: &[&str] = &["npm", "npx", "npm-cli", "npx-cli", "pnpm", "yarn", "bun"];
const GIT: &[&str] = &["git", "git-remote-https", "git-credential-store"];
const DOCKER: &[&str] = &["docker", "docker-buildx", "docker-compose", "podman"];

/// Files at a fixed place. Files known by their name wherever they are (`.env`, `server.key`) are in [`find`].
pub const PLACES: &[Place] = &[
    place!(Folder ".ssh", PrivateKey, Yes, SSH),
    place!(Folder ".gnupg/private-keys-v1.d", PrivateKey, Yes, GPG),
    place!(File ".gnupg/secring.gpg", PrivateKey, Yes, GPG),
    // Clouds.
    place!(File ".aws/credentials", Login, Yes, AWS),
    place!(Folder ".aws/sso/cache", Login, Yes, AWS),
    place!(Folder ".aws/cli/cache", Login, Yes, AWS),
    place!(Folder ".aws/login/cache", Login, Yes, AWS),
    place!(File ".config/gcloud/credentials.db", Login, Yes, GCLOUD),
    place!(File ".config/gcloud/access_tokens.db", Login, Yes, GCLOUD),
    place!(File ".config/gcloud/application_default_credentials.json", Login, Yes, GCLOUD),
    place!(Folder ".config/gcloud/legacy_credentials", Login, Yes, GCLOUD),
    place!(File ".azure/msal_token_cache.json", Login, Yes, &["az"]),
    place!(File ".azure/msal_token_cache.bin", Login, Yes, &["az"]),
    place!(File ".azure/accesstokens.json", Login, Yes, &["az"]),
    place!(File ".azure/service_principal_entries.json", Login, Yes, &["az"]),
    place!(File ".azure/service_principal_entries.bin", Login, Yes, &["az"]),
    place!(File ".terraform.d/credentials.tfrc.json", Login, Yes, &["terraform", "tofu"]),
    place!(File ".vault-token", Login, Yes, &["vault", "bao"]),
    place!(File ".kube/config", Login, Yes, &["kubectl", "helm", "k9s"]),
    // Code hosts and registries.
    place!(File ".netrc", Login, Yes, &["git", "git-remote-https", "curl", "wget"]),
    place!(File ".git-credentials", Login, Yes, GIT),
    place!(File ".config/git/credentials", Login, Yes, GIT),
    place!(File ".config/gh/hosts.yml", Login, Yes, &["gh"]),
    place!(File ".config/glab-cli/config.yml", Login, LookInside, &["glab"]),
    place!(File ".docker/config.json", Login, LookInside, DOCKER),
    place!(File ".npmrc", Login, LookInside, NPM),
    place!(File ".pypirc", Login, Yes, &["twine", "uv", "pip", "pip3"]),
    place!(File ".cargo/credentials.toml", Login, Yes, &["cargo"]),
    place!(File ".cargo/credentials", Login, Yes, &["cargo"]),
    place!(File ".gem/credentials", Login, Yes, &["gem", "bundle"]),
    // Databases.
    place!(File ".pgpass", Login, Yes, &["psql", "pg_dump", "pg_restore", "createdb", "dropdb"]),
    place!(File ".cache/huggingface/token", Login, Yes, &["hf", "huggingface-cli"]),
    // The agents' own sign-in. Each agent opens its own; what it starts has no reason to.
    place!(File ".claude/.credentials.json", Login, Yes, &["claude"]),
    place!(File ".codex/auth.json", Login, Yes, &["codex"]),
    place!(File ".gemini/oauth_creds.json", Login, Yes, &["gemini"]),
    place!(File ".gemini/antigravity-cli/antigravity-oauth-token", Login, Yes, &["agy"]),
    place!(File ".local/share/opencode/auth.json", Login, Yes, &["opencode"]),
    place!(Folder ".password-store", PasswordStore, Yes, &["pass"]),
    place!(Folder ".local/share/keyrings", PasswordStore, Yes, &[]),
];

/// Ends of a file name that say it is an example: `.env.example`, `.env.local.sample`.
const EXAMPLES: &[&str] = &[
    "example", "sample", "template", "dist", "defaults", "schema",
];

/// Ends of the names of private keys and stores of them. A `.pem` may be a certificate, which is public.
const KEYS: &[&str] = &["key", "p12", "pfx", "jks", "keystore", "kdbx"];

/// A file that holds secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub kind: Kind,
    pub sure: Sure,
    /// The programs made to sign in with it; none when it has no program of its own.
    pub tools: &'static [&'static str],
}

impl Found {
    fn by_name(kind: Kind, sure: Sure) -> Option<Found> {
        Some(Found {
            kind,
            sure,
            tools: &[],
        })
    }

    /// Whether `program` (the name of its file) is made to open this file.
    pub fn is_for(&self, program: &str) -> bool {
        self.tools.contains(&program)
    }
}

/// Whether the file at `path` holds secrets, by its name and folder. Capital letters do not matter: on macOS and Windows
/// `.ENV` opens `.env`.
pub fn find(path: &str) -> Option<Found> {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    if let Some(rest) = name.strip_prefix(".env.") {
        let example = EXAMPLES
            .iter()
            .any(|x| rest == *x || rest.strip_suffix(x).is_some_and(|r| r.ends_with('.')));
        return if example {
            None
        } else {
            Found::by_name(Kind::Env, Sure::Yes)
        };
    }
    if name.ends_with(".env") {
        return Found::by_name(Kind::Env, Sure::Yes);
    }
    if name == ".envrc" {
        return Found::by_name(Kind::Env, Sure::LookInside);
    }
    if is_public(&p, name) {
        return None;
    }
    if let Some(place) = PLACES.iter().find(|l| l.holds(&p)) {
        return Some(Found {
            kind: place.kind,
            sure: place.sure,
            tools: place.tools,
        });
    }
    match name.rsplit_once('.').map(|(_, e)| e) {
        Some("pem") => return Found::by_name(Kind::PrivateKey, Sure::LookInside),
        Some(e) if KEYS.contains(&e) => return Found::by_name(Kind::PrivateKey, Sure::Yes),
        _ => {}
    }
    // An SSH key that was put somewhere else.
    ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|k| name.starts_with(k))
        .then_some(Found {
            kind: Kind::PrivateKey,
            sure: Sure::Yes,
            tools: SSH,
        })
}

/// Files made to be given away, or only about where to connect.
fn is_public(path: &str, name: &str) -> bool {
    name.ends_with(".pub")
        || At::Folder(".ssh").holds(path)
            && (name.starts_with("known_hosts")
                || matches!(
                    name,
                    "config" | "authorized_keys" | "environment" | "rc" | "allowed_signers"
                ))
}

impl Place {
    fn holds(&self, path: &str) -> bool {
        self.at.holds(path)
    }
}

impl At {
    /// `path` has `/` between its parts and small letters.
    fn holds(&self, path: &str) -> bool {
        match self {
            At::File(f) => path
                .strip_suffix(f)
                .is_some_and(|before| before.is_empty() || before.ends_with('/')),
            At::Folder(f) => path.match_indices(f).any(|(i, _)| {
                (i == 0 || path.as_bytes()[i - 1] == b'/')
                    && path[i + f.len()..]
                        .strip_prefix('/')
                        .is_some_and(|rest| !rest.is_empty())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(path: &str) -> Option<Kind> {
        find(path).map(|f| f.kind)
    }

    #[test]
    fn files_that_hold_secrets_are_found_wherever_they_are() {
        for (path, is) in [
            (".env", Kind::Env),
            ("/w/.env.production", Kind::Env),
            ("/w/.env.example.local", Kind::Env),
            ("/w/prod.env", Kind::Env),
            ("/w/.ENV", Kind::Env),
            ("/w/.envrc", Kind::Env),
            (r"C:\w\.env", Kind::Env),
            ("/w/tls.key", Kind::PrivateKey),
            ("/w/server.pem", Kind::PrivateKey),
            ("/w/store.kdbx", Kind::PrivateKey),
            ("id_ed25519", Kind::PrivateKey),
            ("/backup/id_rsa.old", Kind::PrivateKey),
            ("/h/.ssh/deploy", Kind::PrivateKey),
            ("/h/.gnupg/private-keys-v1.d/A.key", Kind::PrivateKey),
            ("~/.aws/credentials", Kind::Login),
            (".aws/credentials", Kind::Login),
            ("/h/.aws/sso/cache/ab12.json", Kind::Login),
            ("/h/.config/gh/hosts.yml", Kind::Login),
            (
                "/h/.config/gcloud/legacy_credentials/me/adc.json",
                Kind::Login,
            ),
            ("/h/.azure/accessTokens.json", Kind::Login),
            ("/h/.npmrc", Kind::Login),
            ("/h/.codex/auth.json", Kind::Login),
            ("/h/.password-store/mail.gpg", Kind::PasswordStore),
        ] {
            assert_eq!(kind(path), Some(is), "{path}");
        }
    }

    #[test]
    fn files_that_only_look_like_it_are_not() {
        for path in [
            "",
            "/w/.env.example",
            "/w/.env.local.sample",
            "/w/.env.Example",
            "/w/src/environment.ts",
            "/w/src/key.rs",
            "/w/my.aws/credentials",
            "/w/x.netrc",
            "/h/.ssh",
            "/h/.ssh/",
            "/h/.ssh/id_ed25519.pub",
            "/h/.ssh/known_hosts.old",
            "/h/.ssh/config",
            "/h/.aws/config",
            "/h/.config/gh/config.yml",
            "/h/.config/gcloud/configurations/config_default",
            "/h/.gnupg/pubring.kbx",
            "/h/.claude/settings.json",
        ] {
            assert_eq!(kind(path), None, "{path}");
        }
    }

    #[test]
    fn a_name_that_is_not_enough_says_so() {
        for path in [
            "/w/.npmrc",
            "/w/.envrc",
            "/w/ca.pem",
            "/h/.docker/config.json",
        ] {
            assert_eq!(find(path).unwrap().sure, Sure::LookInside, "{path}");
        }
        assert_eq!(find("/w/.env").unwrap().sure, Sure::Yes);
    }

    #[test]
    fn a_file_names_the_programs_made_for_it() {
        assert!(find("/h/.ssh/id_rsa").unwrap().is_for("ssh"));
        assert!(!find("/h/.ssh/id_rsa").unwrap().is_for("cat"));
        assert!(!find("/w/.env").unwrap().is_for("node"));
        assert!(!find("/h/.codex/auth.json").unwrap().is_for("claude"));
    }

    /// Paths are compared in small letters and with `/`, so a place written another way would never match.
    #[test]
    fn every_place_can_match() {
        for p in PLACES {
            let (At::File(at) | At::Folder(at)) = p.at;
            assert!(
                at.starts_with('.') && !at.ends_with('/') && !at.contains('\\'),
                "{at}"
            );
            let path = match p.at {
                At::File(f) => format!("/home/me/{f}"),
                At::Folder(f) => format!("/home/me/{f}/x"),
            };
            assert_eq!(kind(&path), Some(p.kind), "{path}");
        }
    }
}
