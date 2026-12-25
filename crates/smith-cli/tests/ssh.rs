//! `smith ssh` against a real OpenSSH server on this machine. The gateway is a stub that holds the key and signs as the
//! real one does (`ls_ssh::login::check`).
#![cfg(target_os = "linux")]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::Home;
use ls_ssh::login::{Allowed, Asked, check};
use ls_ssh::{PrivateKey, PublicKey};
use serde_json::{Value, json};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const AGENT: &str = "eyJhbGciOiJFZERTQSJ9.TOKEN_CANARY_PAYLOAD_0123456789.SIGNATURE_CANARY_abcdef";
const SECRET: &str = "01a25c6d-0000-7000-8000-000000000001";
const PUBLIC_ID: &str = "sec_4fT2kq8LmNpQ";
const SSHD: &str = "/usr/sbin/sshd";

fn seeded(n: u8) -> PrivateKey {
    PrivateKey::from_seed(&Zeroizing::new([n; 32]))
}

/// The key that logs in; no file of the test holds its private half.
fn login_key() -> PrivateKey {
    seeded(1)
}

fn me() -> String {
    let o = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

fn write(file: &Path, text: &str, mode: u32) {
    std::fs::write(file, text).unwrap();
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// An OpenSSH server that lets only [`login_key`] in, as the user who runs the test.
struct Sshd {
    child: Child,
    port: u16,
    host_key: PublicKey,
}

impl Sshd {
    fn start(dir: &Path) -> Self {
        assert!(
            Path::new(SSHD).is_file(),
            "these tests need OpenSSH's server: apt-get install openssh-server"
        );
        // Run as root, it wants the folder its service would have made.
        let _ = std::fs::create_dir_all("/run/sshd");
        let host = seeded(2);
        write(&dir.join("host"), &host.to_openssh("host", 7), 0o600);
        write(
            &dir.join("allowed"),
            &format!("{}\n", login_key().public()),
            0o600,
        );
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let at = dir.display();
        let config = format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {at}/host\nAuthorizedKeysFile {at}/allowed\n\
             StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n\
             PermitRootLogin prohibit-password\nPidFile none\nSubsystem sftp internal-sftp\n"
        );
        write(&dir.join("sshd_config"), &config, 0o600);
        let child = Command::new(SSHD)
            .args(["-D", "-e", "-f"])
            .arg(dir.join("sshd_config"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(dir.join("sshd.log")).unwrap())
            .spawn()
            .unwrap();
        let up = (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(25));
            TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        assert!(up, "sshd did not start");
        Self {
            child,
            port,
            host_key: host.public(),
        }
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct World {
    home: Home,
    sshd: Sshd,
    gateway: MockServer,
}

impl World {
    async fn new() -> Self {
        let home = Home::new();
        let sshd = Sshd::start(&home.0);
        let gateway = MockServer::start().await;
        let doc = json!({
            "access_token": AGENT, "expires_at_unix": 4_102_444_800_u64,
            "control_plane_url": "http://127.0.0.1:1", "gateway_url": gateway.uri(),
        });
        write(&home.0.join("agent.json"), &doc.to_string(), 0o600);
        Self {
            home,
            sshd,
            gateway,
        }
    }

    fn server(&self, name: &str) -> Value {
        json!({
            "secret_id": SECRET, "public_id": PUBLIC_ID, "name": name, "project": "shop",
            "environment": "production", "host": "127.0.0.1", "port": self.sshd.port, "user": me(),
            "host_key": self.sshd.host_key.to_string(), "public_key": login_key().public().to_string(),
        })
    }

    async fn servers(&self, servers: &[Value]) {
        Mock::given(method("GET"))
            .and(path("/v1/ssh/servers"))
            .and(header("authorization", format!("Bearer {AGENT}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "servers": servers })))
            .mount(&self.gateway)
            .await;
    }

    /// The gateway signs what passes its checks.
    async fn signs(&self) {
        let (host_key, user) = (self.sshd.host_key.clone(), me());
        Mock::given(method("POST"))
            .and(path("/v1/ssh/sign"))
            .and(header("authorization", format!("Bearer {AGENT}").as_str()))
            .respond_with(move |r: &Request| {
                let asked: Value = r.body_json().unwrap();
                let bytes = |k: &str| B64.decode(asked[k].as_str().unwrap()).unwrap();
                let (host, session, signature, data) = (
                    bytes("host_key"),
                    bytes("session_id"),
                    bytes("host_signature"),
                    bytes("data"),
                );
                let key = login_key();
                let public = key.public();
                let checked = check(
                    &Asked {
                        data: &data,
                        host_key: &host,
                        session_id: &session,
                        signature: &signature,
                        forwarding: false,
                    },
                    &Allowed {
                        host_key: &host_key,
                        user: &user,
                        key: &public,
                    },
                );
                match checked {
                    Ok(login) if asked["secret_id"] == SECRET => ResponseTemplate::new(200)
                        .set_body_json(
                            json!({ "signature": B64.encode(login.sign(&key).unwrap()) }),
                        ),
                    _ => {
                        ResponseTemplate::new(403).set_body_json(json!({ "error": "not_a_login" }))
                    }
                }
            })
            .mount(&self.gateway)
            .await;
    }

    async fn refuses(&self, status: u16, slug: &str) {
        Mock::given(method("POST"))
            .and(path("/v1/ssh/sign"))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({ "error": slug, "message": "SERVER_CANARY" })),
            )
            .mount(&self.gateway)
            .await;
    }

    async fn smith(&self, args: &[&str]) -> Output {
        let mut c = self.home.cmd(args);
        // A home with no SSH files of its own, and no agent.
        c.env("HOME", &self.home.0).env_remove("SSH_AUTH_SOCK");
        tokio::task::spawn_blocking(move || {
            let mut child = c.spawn().unwrap();
            drop(child.stdin.take());
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap()
    }

    async fn logins(&self) -> usize {
        let all = self.gateway.received_requests().await.unwrap();
        all.iter()
            .filter(|r| r.url.path().ends_with("sign"))
            .count()
    }

    fn left_behind(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.home.0)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("ssh-"))
            .collect()
    }
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_listed_and_reached_by_each_of_its_names() {
    let w = World::new().await;
    w.servers(&[w.server("web-1")]).await;
    w.signs().await;

    let o = w.smith(&["ssh", "list"]).await;
    let (user, port) = (me(), w.sshd.port);
    assert_eq!(
        out(&o).trim_end(),
        format!(
            "{PUBLIC_ID}  web-1  project=shop  environment=production  {user}@127.0.0.1  port={port}"
        )
    );
    let o = w.smith(&["--json", "ssh", "list"]).await;
    let doc: Value = serde_json::from_str(&out(&o)).unwrap();
    assert_eq!(doc["servers"][0], w.server("web-1"));

    // The command's words, output and exit code are the server's.
    for name in [
        "web-1",
        PUBLIC_ID,
        "127.0.0.1",
        &format!("{user}@127.0.0.1"),
    ] {
        let args = [
            "ssh",
            "connect",
            name,
            "--",
            "echo",
            "from $SSH_CONNECTION;",
            "exit 7",
        ];
        let o = w.smith(&args).await;
        assert_eq!(o.status.code(), Some(7), "{name}: {}", err(&o));
        assert!(out(&o).starts_with("from 127.0.0.1 "), "{}", out(&o));
    }
    assert_eq!(w.logins().await, 4);
    assert_eq!(w.left_behind(), Vec::<PathBuf>::new());

    let o = w.smith(&["ssh", "connect", "web-2", "--", "true"]).await;
    assert!(!o.status.success());
    assert!(err(&o).contains("smith ssh list"), "{}", err(&o));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_command_s_own_ssh_scp_and_git_log_in() {
    let w = World::new().await;
    w.servers(&[w.server("web-1")]).await;
    w.signs().await;
    // What the user set for another ssh does not get in the way.
    write(
        &w.home.0.join("script"),
        r#"set -e
cd "$HOME"
git init -q --bare there.git
echo copied > file
ssh web-1 echo by name
ssh 127.0.0.1 echo by host
scp -q file "web-1:$HOME/file-there"; cat file-there
git -c core.sshCommand=false ls-remote "ssh://127.0.0.1$HOME/there.git" && echo git
"#,
        0o700,
    );
    let script = w.home.0.join("script").display().to_string();
    let o = w.smith(&["ssh", "run", "--", "sh", &script]).await;
    assert_eq!(out(&o), "by name\nby host\ncopied\ngit\n", "{}", err(&o));
    assert_eq!(w.logins().await, 4);
    assert_eq!(w.left_behind(), Vec::<PathBuf>::new());

    let o = w.smith(&["ssh", "run", "--", "/no/such/command"]).await;
    assert_eq!(o.status.code(), Some(127));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_says_what_to_do_and_nobody_logs_in() {
    for (status, slug, says) in [
        (403, "approval_required", "once it is approved"),
        (403, "no_grant", "smith grants"),
        (403, "user_not_allowed", "smith ssh list"),
        (502, "ssh_key_unusable", "adds the server again"),
    ] {
        let w = World::new().await;
        w.servers(&[w.server("web-1")]).await;
        w.refuses(status, slug).await;
        let o = w.smith(&["ssh", "connect", "web-1", "--", "echo in"]).await;
        assert_eq!(o.status.code(), Some(255), "{}", err(&o));
        assert_eq!(out(&o), "");
        assert!(err(&o).contains(says), "{slug}: {}", err(&o));
        assert!(!err(&o).contains("CANARY"), "{}", err(&o));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_server_at_the_address_gets_no_login() {
    let w = World::new().await;
    let mut server = w.server("web-1");
    server["host_key"] = seeded(9).public().to_string().into();
    w.servers(&[server]).await;
    w.signs().await;
    let o = w.smith(&["ssh", "connect", "web-1", "--", "echo in"]).await;
    assert_eq!(o.status.code(), Some(255));
    assert!(
        err(&o).contains("Host key verification failed"),
        "{}",
        err(&o)
    );
    assert_eq!(w.logins().await, 0, "the gateway was not even asked");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_signs_nothing_but_a_login_to_its_own_server() {
    let w = World::new().await;
    w.servers(&[w.server("web-1")]).await;
    w.signs().await;
    write(
        &w.home.0.join("script"),
        r#"cd "$HOME"
export SSH_AUTH_SOCK="$(dirname "$(dirname "$(command -v ssh)")")/agent"
ssh-add -L
echo text > file
ssh-keygen -q -Y sign -f "$(dirname "$SSH_AUTH_SOCK")/0.pub" -n file file && echo SIGNED
ssh-add -D && echo REMOVED
echo "from outside" > ready
while [ ! -e done ]; do sleep 0.05; done
"#,
        0o700,
    );
    let script = w.home.0.join("script").display().to_string();
    // A process smith did not start finds the socket and gets no answer from it.
    let home = w.home.0.clone();
    let outsider = std::thread::spawn(move || {
        while !home.join("ready").exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        let folder = std::fs::read_dir(&home)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("ssh-"))
            .unwrap();
        let o = Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", folder.path().join("agent"))
            .output()
            .unwrap();
        std::fs::write(home.join("done"), "").unwrap();
        o
    });
    let o = w.smith(&["ssh", "run", "--", "sh", &script]).await;
    assert_eq!(out(&o), format!("{} web-1\n", login_key().public()));
    assert!(err(&o).contains("only log in to servers"), "{}", err(&o));
    let theirs = outsider.join().unwrap();
    assert!(!theirs.status.success());
    assert_eq!(out(&theirs), "");
    assert_eq!(w.logins().await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_two_servers_share_and_an_unusable_answer_are_refused() {
    let w = World::new().await;
    let mut other = w.server("web-1");
    other["secret_id"] = "01a25c6d-0000-7000-8000-000000000002".into();
    other["public_id"] = "sec_other".into();
    w.servers(&[w.server("web-1"), other]).await;
    let o = w.smith(&["ssh", "connect", "web-1"]).await;
    assert!(err(&o).contains("more than one server"), "{}", err(&o));

    // Nothing of an answer that could mean something else to `ssh` is used.
    for (field, value) in [
        ("host", "-oProxyCommand=touch pwned"),
        ("host", "a@b"),
        ("user", "root\n  ProxyCommand touch pwned"),
        ("host_key", "ssh-ed25519 AAAA\n* ssh-ed25519 BBBB"),
        ("name", "web\u{1b}[2J"),
    ] {
        let w = World::new().await;
        let mut bad = w.server("web-1");
        bad[field] = value.into();
        w.servers(&[bad]).await;
        let o = w.smith(&["ssh", "run", "--", "echo", "ran"]).await;
        assert!(
            err(&o).contains("unexpected response"),
            "{field}: {}",
            err(&o)
        );
        assert_eq!(out(&o), "");
    }

    let w = World::new().await;
    w.servers(&[]).await;
    assert_eq!(out(&w.smith(&["ssh", "list"]).await), "no servers\n");
    let o = w.smith(&["ssh", "run", "--", "echo", "ran"]).await;
    assert!(err(&o).contains("no server to log in to"), "{}", err(&o));
}

/// Gives the user a key of their own that the server lets in, and a `~/.ssh/config` that offers it everywhere.
fn users_own_config(w: &World, more: &str) {
    let home = &w.home.0;
    let own = seeded(3);
    write(&home.join("own"), &own.to_openssh("own", 8), 0o600);
    let both = format!("{}\n{}\n", login_key().public(), own.public());
    write(&home.join("allowed"), &both, 0o600);
    std::fs::create_dir(home.join(".ssh")).unwrap();
    let (at, user, port) = (home.display(), me(), w.sshd.port);
    let config = format!(
        "{more}Host mine prod\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n\
         Host *\n  IdentityFile {at}/own\n  UserKnownHostsFile {at}/own_hosts\n  StrictHostKeyChecking no\n"
    );
    write(&home.join(".ssh/config"), &config, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_login_does_not_go_through_with_the_user_s_own_key() {
    let w = World::new().await;
    users_own_config(&w, "");
    w.servers(&[w.server("web-1")]).await;
    w.refuses(403, "approval_required").await;
    // The user's key does log in to the same server, under a name that is not Locksmith's.
    let o = w
        .smith(&["ssh", "run", "--", "ssh", "mine", "echo in"])
        .await;
    assert_eq!(out(&o), "in\n", "{}", err(&o));
    assert_eq!(w.logins().await, 0);

    for args in [
        vec!["ssh", "connect", "web-1", "--", "echo in"],
        vec!["ssh", "run", "--", "ssh", "web-1", "echo in"],
        vec!["ssh", "run", "--", "ssh", "127.0.0.1", "echo in"],
    ] {
        let o = w.smith(&args).await;
        assert_eq!(o.status.code(), Some(255), "{args:?}: {}", err(&o));
        assert_eq!(out(&o), "", "{args:?}");
    }
    assert_eq!(w.logins().await, 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_s_way_to_reach_a_server_is_kept() {
    let w = World::new().await;
    // The jump logs in with the user's key, the server behind it with Locksmith's.
    users_own_config(&w, "Host 127.0.0.1\n  ProxyJump mine\n");
    w.servers(&[w.server("web-1")]).await;
    w.signs().await;
    let o = w.smith(&["ssh", "connect", "web-1", "--", "echo in"]).await;
    assert_eq!(out(&o), "in\n", "{}", err(&o));
    assert_eq!(w.logins().await, 1);
    let log = std::fs::read_to_string(w.home.0.join("sshd.log")).unwrap();
    assert_eq!(log.matches("Accepted publickey").count(), 2, "{log}");

    write(&w.home.0.join(".ssh/config"), "NoSuchSetting 1\n", 0o600);
    let o = w.smith(&["ssh", "connect", "web-1", "--", "echo in"]).await;
    assert!(err(&o).contains("your own ssh config"), "{}", err(&o));
    assert_eq!(out(&o), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_two_servers_share_stays_the_user_s_own() {
    let w = World::new().await;
    users_own_config(&w, "");
    let (mut one, mut other) = (w.server("prod"), w.server("prod"));
    one["host"] = "one.invalid".into();
    other["secret_id"] = "01a25c6d-0000-7000-8000-000000000002".into();
    other["public_id"] = "sec_other".into();
    other["host"] = "other.invalid".into();
    w.servers(&[one, other]).await;
    let o = w
        .smith(&["ssh", "run", "--", "ssh", "prod", "echo in"])
        .await;
    assert_eq!(out(&o), "in\n", "{}", err(&o));
    assert_eq!(w.logins().await, 0, "it is not Locksmith's server");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_saved_with_capitals_is_reached_as_listed() {
    let w = World::new().await;
    let mut server = w.server("web-1");
    server["host"] = "LocalHost".into();
    w.servers(&[server]).await;
    w.signs().await;
    for name in ["LocalHost", "localhost", "web-1"] {
        let o = w.smith(&["ssh", "run", "--", "ssh", name, "echo in"]).await;
        assert_eq!(out(&o), "in\n", "{name}: {}", err(&o));
    }
    assert_eq!(w.logins().await, 3);
}
