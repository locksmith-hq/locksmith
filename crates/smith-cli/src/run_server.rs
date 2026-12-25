//! `smith run --server` with a trust or a service account's API key: a CI job's or a server's command gets the secrets its service account was given.
//! With neither it is a user's terminal, which gets access and no value: see [`crate::run_access`].
//!
//! The job signs in with its platform's identity token, so there is no stored secret, or on a platform without one with
//! the key in `LOCKSMITH_API_KEY`. The values are opened in this
//! process, and go only into the command's environment, or with `--files` into a private folder that is removed when the
//! command ends. What the command prints is redacted, as for the local vault.
//!
//! This is containment: the command, and any code it runs, can read what it was given. So an agent gets nothing here:
//! inside an agent's session, or with an agent's marker in the environment, the read is refused before anything is
//! asked for. The marker is a hint a program can remove, not a protection; what keeps values from an agent is that it
//! has no identity the server trusts.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::Args;
use ls_connector::{SecretsAsk, ServerSecret, ServiceSignIn};
use ls_core::ExitCode;
use ls_redact::binding::Binding;
use ls_redact::{Redactor, Secret};
use secrecy::{ExposeSecret as _, SecretString};

use crate::{Fail, binding, input, run_cmd};

#[derive(Args)]
pub struct ServerArgs {
    /// Use the secrets of a Locksmith server instead of the local vault. In your terminal, signed in with `smith login
    /// --user`, the command gets working access and no value: a placeholder and a local address for each secret, and
    /// the gateway adds the real one to each call. In a CI job or on a server, --trust signs in as a service account
    /// with the platform's identity token (GitHub Actions, or $LOCKSMITH_IDENTITY_TOKEN, or the file
    /// $LOCKSMITH_IDENTITY_TOKEN_FILE names) and the command gets the values. Where there is no identity token, a service
    /// account's API key in $LOCKSMITH_API_KEY does the same.
    #[arg(long, conflicts_with_all = ["aws", "yes"])]
    pub server: bool,
    /// Write each secret to a file in a private folder, removed when the command ends; its variable holds the file's
    /// path.
    #[arg(long, requires = "server")]
    pub files: bool,
    /// The workspace's id (`org_…`), when you are in more than one. For your own terminal.
    #[arg(long, requires = "server", conflicts_with = "trust", value_name = "ID")]
    pub org: Option<String>,
    /// Handle of the service account's trust (`lst_...`, not a secret).
    #[arg(long, env = ls_connector::TRUST_ENV, value_name = "HANDLE")]
    pub trust: Option<String>,
    /// The Locksmith server's address, as the trust's page shows it.
    #[arg(long, env = ls_connector::CONTROL_PLANE_ENV, value_name = "URL")]
    pub control_plane_url: Option<String>,
}

/// What `smith run` was asked for.
pub struct Job {
    pub project: Option<String>,
    pub env: Option<String>,
    pub only: Vec<String>,
    pub cmd: Vec<String>,
}

/// Variables that make a program load or run something else. A secret with such a name is left out when a whole
/// environment is read: whoever may add a secret there would otherwise run code in the job. Named, it is taken.
const LOADS_CODE: &[&str] = &[
    "PATH",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "IFS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONWARNINGS",
    "BROWSER",
    "LUA_INIT",
    "ERL_AFLAGS",
    "ERL_FLAGS",
    "ERL_ZFLAGS",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "TF_CLI_CONFIG_FILE",
    "PERL5OPT",
    "PERL5LIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "CLASSPATH",
    "MAVEN_OPTS",
    "MAVEN_ARGS",
    "GRADLE_OPTS",
    "GRADLE_USER_HOME",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC",
    "RUSTFLAGS",
    "GOFLAGS",
    "MAKEFLAGS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PAGER",
    "GIT_TEMPLATE_DIR",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND",
    "EDITOR",
    "VISUAL",
    "PAGER",
    // Where programs look for the settings and startup files that name what to run.
    "HOME",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "ZDOTDIR",
];
const LOADS_CODE_PREFIX: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "GIT_CONFIG", "NPM_CONFIG_"];

pub fn loads_code(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    LOADS_CODE.contains(&upper.as_str())
        || LOADS_CODE_PREFIX.iter().any(|p| upper.starts_with(p))
        // Many of Cargo's settings name a program; its registry tokens are ordinary secrets.
        || (upper.starts_with("CARGO_") && !upper.ends_with("_TOKEN"))
}

/// A name that can be a variable, and a file in the private folder.
pub fn fits(name: &str) -> bool {
    !name.starts_with("LOCKSMITH_")
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
        && !name.is_empty()
}

fn usage(m: &str) -> Fail {
    Fail(ExitCode::Usage, m.to_owned())
}

fn failure(m: String) -> Fail {
    Fail(ExitCode::Failure, m)
}

/// The secrets a command needs: of which project and environment, and which, or all of them.
pub struct Wanted {
    pub project: String,
    pub env: String,
    pub names: Option<Vec<String>>,
}

/// From the command line, then `.locksmith.toml`.
pub fn wanted(job: &Job, bind: Option<&Binding>) -> Result<Wanted, Fail> {
    let missing = |what: &str| {
        usage(&format!(
            "name the {what}: --{what}, or `{what}` in .locksmith.toml"
        ))
    };
    let project = (job.project.clone())
        .or_else(|| bind?.project.clone())
        .ok_or_else(|| missing("project"))?;
    let env = (job.env.clone())
        .or_else(|| bind?.env.clone())
        .ok_or_else(|| missing("env"))?;
    let names = match (job.only.is_empty(), bind) {
        (false, _) => Some(job.only.clone()),
        (true, Some(b)) if b.keys.is_empty() => {
            return Err(usage(
                ".locksmith.toml lists no `keys`; add the names of the secrets this command needs, or use --only",
            ));
        }
        (true, Some(b)) => Some(b.keys.clone()),
        (true, None) => None,
    };
    if let Some(bad) = names.iter().flatten().find(|n| !fits(n)) {
        return Err(usage(&format!("{bad:?} can't be the name of a variable")));
    }
    Ok(Wanted {
        project,
        env,
        names,
    })
}

pub fn run(a: ServerArgs, job: Job) -> Result<ExitCode, Fail> {
    let trust = a.trust.filter(|t| !t.is_empty());
    // A user's key reads no value, so it changes nothing here. A trust wins: nothing of it can be copied.
    let key = std::env::var(ls_connector::API_KEY_ENV)
        .ok()
        .map(SecretString::from)
        .filter(|k| trust.is_none() && ls_connector::is_service_key(k.expose_secret()));
    if trust.is_none() && key.is_none() {
        if a.files {
            return Err(usage(
                "--files writes values, and only a service account reads them: pass --trust or $LOCKSMITH_TRUST, or \
                 set $LOCKSMITH_API_KEY to its API key",
            ));
        }
        return crate::run_access::run(a.org.as_deref(), job);
    }
    if let Some(marker) = input::agent_detected() {
        return Err(Fail(
            ExitCode::Blocked,
            format!(
                "an AI agent is running this ({marker} is set), and an agent never gets a value from the server; give \
                 the agent access through the gateway instead"
            ),
        ));
    }
    if crate::session::in_session() {
        return Err(Fail(
            ExitCode::Blocked,
            "an agent's session never gets a value from the server".into(),
        ));
    }
    let url = a.control_plane_url.ok_or_else(|| {
        usage("--control-plane-url or $LOCKSMITH_CONTROL_PLANE_URL is required for --server")
    })?;
    let sign_in = match key {
        Some(key) => ServiceSignIn::with_key(&url, key)?,
        None => ServiceSignIn::new(&url, &trust.unwrap_or_default())?,
    };

    let bound = binding::bound()?;
    let Wanted {
        project,
        env,
        names,
    } = wanted(&job, bound.as_ref().map(|(b, _)| b))?;

    // From here on this process holds the job's identity, then values.
    let _ = ls_platform::disable_core_dumps();
    let identity = sign_in.identity()?;
    let ask = SecretsAsk {
        project: &project,
        environment: &env,
        names: names.as_deref(),
    };
    let read = sign_in.read(&identity, &ask)?;
    drop(identity);
    let (items, skipped): (Vec<_>, Vec<_>) = read
        .items
        .into_iter()
        .partition(|s| fits(&s.name) && (names.is_some() || !loads_code(&s.name)));
    let skipped: Vec<String> = skipped.into_iter().map(|s| s.name).collect();
    for (list, why) in [
        (&read.left_out, "no stored value"),
        (&skipped, "a name that is not safe as a variable"),
    ] {
        if !list.is_empty() {
            // Names come from the server: quoted, so that none can write to the terminal or the CI log.
            eprintln!("smith: left out ({why}): {list:?}");
        }
    }

    let redactor = Redactor::new(
        &items
            .iter()
            .map(|s| Secret::new(s.name.clone(), &s.value))
            .collect::<Vec<_>>(),
    );
    if let Some((_, bytes)) = &bound {
        run_cmd::refuse_value_in_binding(bytes, &redactor)?;
    }
    let folder = a.files.then(Folder::create).transpose()?;
    let vars = items
        .iter()
        .map(|s| Ok((OsString::from(&s.name), variable(folder.as_ref(), s)?)))
        .collect::<Result<Vec<_>, Fail>>()?;
    drop(items);
    eprintln!(
        "smith: {} secret(s) of {}/{} for this command",
        vars.len(),
        crate::util::plain(&project),
        crate::util::plain(&env)
    );
    let code = run_cmd::exec(&job.cmd, &vars, &redactor);
    drop(folder);
    std::process::exit(code); // the command's own code, not an ExitCode variant
}

/// What the variable holds: the value, or the path of the file it was written to.
fn variable(folder: Option<&Folder>, s: &ServerSecret) -> Result<Vec<u8>, Fail> {
    match folder {
        Some(f) => f.write(&s.name, &s.value),
        None if s.value.contains(&0) => Err(failure(format!(
            "{} holds binary data, which a variable can't carry; use --files",
            s.name
        ))),
        None => Ok(s.value.to_vec()),
    }
}

/// A folder only this user can open, removed when it is dropped. In memory where the system has such a place.
struct Folder(PathBuf);

impl Folder {
    fn create() -> Result<Self, Fail> {
        let memory = Path::new("/dev/shm");
        let temp = std::env::temp_dir();
        [memory, temp.as_path()]
            .into_iter()
            .filter(|p| p.is_dir())
            .find_map(Self::inside)
            .ok_or_else(|| failure("cannot create a private folder for the secrets".into()))
    }

    fn inside(parent: &Path) -> Option<Self> {
        let path = parent.join(format!("smith-{}", ls_connector::random_name()));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        // Fails when the name is taken, by a link too.
        b.create(&path).ok()?;
        Some(Self(path))
    }

    fn write(&self, name: &str, value: &[u8]) -> Result<Vec<u8>, Fail> {
        let path = self.0.join(name);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, value))
            .map_err(|_| failure(format!("cannot write the file for {name}")))?;
        Ok(path.into_os_string().into_encoded_bytes())
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            eprintln!(
                "smith: could not remove {}: delete it yourself",
                self.0.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_name_becomes_a_variable_or_a_file() {
        for ok in ["API_KEY", "_x", "a1"] {
            assert!(fits(ok), "{ok}");
        }
        for bad in [
            "",
            "1A",
            "A-B",
            "A=B",
            "../A",
            "A/B",
            "A\n",
            "LOCKSMITH_X",
            "É",
        ] {
            assert!(!fits(bad), "{bad:?}");
        }
        for name in [
            "PATH",
            "LD_PRELOAD",
            "bash_env",
            "GIT_SSH_COMMAND",
            "GIT_EDITOR",
            "HOME",
            "MAVEN_OPTS",
            "CARGO_BUILD_RUSTC_WRAPPER",
        ] {
            assert!(loads_code(name), "{name}");
        }
        assert!(
            !loads_code("DATABASE_URL")
                && !loads_code("GIT_TOKEN")
                && !loads_code("CARGO_REGISTRY_TOKEN")
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_private_and_gone_afterwards() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = Folder::create().ok().unwrap();
        let path = f.0.clone();
        let file = f.write("A", b"v").ok().unwrap();
        let file = PathBuf::from(String::from_utf8(file).unwrap());
        assert_eq!(std::fs::read(&file).unwrap(), b"v");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(&file)), (0o700, 0o600));
        assert!(f.write("A", b"again").is_err());
        drop(f);
        assert!(!path.exists());
    }
}
