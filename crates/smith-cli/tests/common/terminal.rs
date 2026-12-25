//! `smith` in a real pseudo-terminal, where a person types.
#![allow(dead_code)]

use std::io::{Read as _, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::common::Home;

pub struct Terminal {
    screen: Arc<Mutex<Vec<u8>>>,
    keys: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    /// How much of the screen `sees` has gone past.
    read: usize,
    _master: Box<dyn MasterPty + Send>,
}

impl Terminal {
    pub fn new(home: &Home, dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Terminal {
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
        for (name, value) in envs {
            c.env(name, value);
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

    pub fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).into_owned()
    }

    /// Waits until `text` appears after what was seen before.
    pub fn sees(&mut self, text: &str) -> &mut Self {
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

    pub fn types(&mut self, line: &str) -> &mut Self {
        self.keys.write_all(format!("{line}\r").as_bytes()).unwrap();
        self
    }

    /// Exit code and everything the terminal showed.
    pub fn ends(mut self) -> (u32, String) {
        let code = self.child.wait().unwrap().exit_code();
        std::thread::sleep(Duration::from_millis(100)); // the reader drains what is left
        (code, self.screen())
    }
}
