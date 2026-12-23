//! `smith` in a terminal, where a person types: passphrases that do not echo, showing and copying a secret, and the
//! questions before something is deleted. The terminal is a real pseudo-terminal.
#![cfg(unix)]

mod common;

use std::io::{Read as _, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Home, PW, VALUE};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

struct Terminal {
    screen: Arc<Mutex<Vec<u8>>>,
    keys: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    /// How much of the screen `sees` has gone past.
    read: usize,
    _master: Box<dyn MasterPty + Send>,
}

impl Terminal {
    fn new(home: &Home, dir: &Path, args: &[&str]) -> Terminal {
        let pty = native_pty_system().openpty(PtySize::default()).unwrap();
        let mut c = CommandBuilder::new(env!("CARGO_BIN_EXE_smith"));
        c.args(args);
        c.cwd(dir);
        c.env("LOCKSMITH_HOME", &home.0);
        c.env("LOCKSMITH_INSECURE_TEST_KDF", "1");
        let path = std::env::var("PATH").unwrap();
        c.env("PATH", format!("{}:{path}", home.0.join("bin").display()));
        for agent in [
            "CLAUDECODE",
            "CURSOR_TRACE_ID",
            "AI_AGENT",
            "WAYLAND_DISPLAY",
        ] {
            c.env_remove(agent);
        }
        let child = pty.slave.spawn_command(c).unwrap();
        drop(pty.slave);
        let screen = Arc::new(Mutex::new(Vec::new()));
        let (mut out, to) = (pty.master.try_clone_reader().unwrap(), screen.clone());
        std::thread::spawn(move || {
            let mut b = [0; 1024];
            while let Ok(n @ 1..) = out.read(&mut b) {
                to.lock().unwrap().extend_from_slice(&b[..n]);
            }
        });
        Terminal {
            screen,
            keys: pty.master.take_writer().unwrap(),
            child,
            read: 0,
            _master: pty.master,
        }
    }

    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    /// Waits until `text` appears after what was seen before.
    fn sees(&mut self, text: &str) -> &mut Self {
        let start = Instant::now();
        loop {
            let now = self.screen();
            if let Some(i) = now[self.read..].find(text) {
                self.read += i + text.len();
                return self;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "no {text:?} in: {now}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn types(&mut self, line: &str) -> &mut Self {
        self.keys.write_all(format!("{line}\r").as_bytes()).unwrap();
        self
    }

    /// Exit code and everything the terminal showed.
    fn ends(mut self) -> (u32, String) {
        let code = self.child.wait().unwrap().exit_code();
        std::thread::sleep(Duration::from_millis(100)); // the reader drains what is left
        (code, self.screen())
    }
}

fn ready() -> Home {
    let home = Home::new();
    home.ready();
    assert!(home.add("STRIPE_KEY", VALUE).status.success());
    home
}

#[test]
fn a_secret_is_typed_unseen_and_shown_only_on_request() {
    let home = ready();
    let smith = |args: &[&str]| Terminal::new(&home, &home.0, args);
    let mut t = smith(&["add", "TYPED"]);
    t.sees("Passphrase: ").types(PW);
    t.sees("Value for TYPED: ").types("typed-CANARY-value");
    let (code, screen) = t.ends();
    assert_eq!(code, 0, "{screen}");
    assert!(
        !screen.contains("CANARY") && !screen.contains(PW),
        "{screen}"
    );

    let mut t = smith(&["reveal", "TYPED", "--print"]);
    t.sees("Passphrase: ").types(PW).sees("typed-CANARY-value");
    assert_eq!(t.ends().0, 0);

    let mut t = smith(&["reveal", "TYPED", "--print"]);
    t.sees("Passphrase: ").types("not the passphrase");
    let (code, screen) = t.ends();
    assert!(code != 0 && !screen.contains("CANARY"), "{screen}");
}

#[cfg(target_os = "linux")] // the clipboard tool here is a stand-in for xclip
#[test]
fn a_copied_secret_goes_to_the_clipboard_and_not_to_the_screen() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = ready();
    let bin = home.0.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let clipboard = home.0.join("clipboard");
    let tool = |name: &str, body: String| {
        std::fs::write(bin.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // `sleep` says when it is asked to wait, and does not: the clearing is seen at once.
    let waited = home.0.join("waited");
    tool("xclip", format!("cat > {}", clipboard.display()));
    tool(
        "sleep",
        format!(
            "cp {0} {1}; echo $1 >> {1}",
            clipboard.display(),
            waited.display()
        ),
    );
    let mut t = Terminal::new(&home, &home.0, &["reveal", "STRIPE_KEY"]);
    t.sees("Passphrase: ")
        .types(PW)
        .sees("cleared in 30 seconds");
    let (code, screen) = t.ends();
    assert!(code == 0 && !screen.contains(VALUE), "{screen}");
    let start = Instant::now();
    while std::fs::read(&clipboard).is_ok_and(|c| !c.is_empty()) {
        assert!(start.elapsed() < Duration::from_secs(10), "never cleared");
        std::thread::sleep(Duration::from_millis(20));
    }
    let had = std::fs::read_to_string(&waited).unwrap();
    assert_eq!(had, format!("{VALUE}30\n"), "copied, then 30 seconds");
}

#[test]
fn deleting_asks_for_the_name_and_a_wrong_one_deletes_nothing() {
    let home = ready();
    let smith = |args: &[&str]| Terminal::new(&home, &home.0, args);
    assert!(home.run(&["project", "add", "shop"], "").status.success());
    let mut t = smith(&["project", "rm", "shop"]);
    t.sees("Passphrase: ").types(PW);
    t.sees("Type its name to confirm: ").types("shpo");
    let (code, screen) = t.ends();
    assert!(code != 0 && screen.contains("nothing deleted"), "{screen}");
    let list = || String::from_utf8(home.run(&["project", "ls"], "").stdout).unwrap();
    assert!(list().contains("shop"));
    let mut t = smith(&["project", "rm", "shop"]);
    t.sees("Passphrase: ").types(PW);
    t.sees("Type its name to confirm: ").types("shop");
    assert_eq!(t.ends().0, 0);
    assert!(!list().contains("shop"));

    // An imported file is deleted only after a yes.
    let env = home.0.join(".env");
    for (says, left) in [("n", true), ("y", false)] {
        std::fs::write(&env, "FROM_FILE=abc\n").unwrap();
        let mut t = smith(&["import", "dotenv", ".env"]);
        t.sees("Passphrase: ").types(PW);
        t.sees("[y/N]").types(says);
        assert_eq!(t.ends().0, 0);
        assert_eq!(env.exists(), left, "{says}");
    }
}

#[test]
fn a_new_passphrase_is_typed_twice_the_same() {
    let home = ready();
    let change = |again: &str| {
        let mut t = Terminal::new(&home, &home.0, &["vault", "passwd"]);
        t.sees(": ").types(PW);
        t.sees("New passphrase: ").types("a new passphrase");
        t.sees("Repeat new passphrase: ").types(again);
        t.ends()
    };
    let (code, screen) = change("a new passphrsae");
    assert!(code == 2 && screen.contains("do not match"), "{screen}");
    assert!(home.run(&["ls"], "").status.success(), "still the old one");
    let (code, screen) = change("a new passphrase");
    assert_eq!(code, 0, "{screen}");
    assert!(!home.run(&["ls"], "").status.success());
    let with_new = home.run_pw("a new passphrase", &["ls"], "");
    assert!(with_new.status.success());
}

/// `smith run` in a terminal: the child has a terminal too, its output is redacted, and how it ended comes back.
#[test]
fn a_command_runs_in_a_terminal_of_its_own() {
    let home = ready();
    let run = |script: &str| {
        let args = [
            "run",
            "--yes",
            "--only",
            "STRIPE_KEY",
            "--",
            "sh",
            "-c",
            script,
        ];
        let mut t = Terminal::new(&home, &home.0, &args);
        t.sees("Passphrase: ").types(PW);
        t
    };
    let mut t =
        run("test -t 0 && test -t 1 && echo both; read a; echo \"got $a $STRIPE_KEY\"; exit 4");
    t.sees("both")
        .types("hello")
        .sees("got hello [REDACTED:STRIPE_KEY]");
    let (code, screen) = t.ends();
    assert!(code == 4 && !screen.contains(VALUE), "{screen}");
    assert_eq!(run("kill -TERM $$").ends().0, 128 + 15);
    let args = [
        "run",
        "--yes",
        "--only",
        "STRIPE_KEY",
        "--",
        "/nonexistent/tool",
    ];
    let mut t = Terminal::new(&home, &home.0, &args);
    t.sees("Passphrase: ").types(PW).sees("cannot run");
    assert_eq!(t.ends().0, 127);
}
