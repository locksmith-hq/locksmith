//! A desktop session's keystore, where a user's sign-in lives: a stand-in for the Secret Service on a private D-Bus.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use crate::common::Home;

const ROOT: &str = "/org/freedesktop/secrets";
const LOGIN: &str = "/org/freedesktop/secrets/collection/login";

pub type Attributes = HashMap<String, String>;
/// Session, parameters (the cipher's IV), ciphertext, content type.
pub type Sealed = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);
pub type Items = Arc<Mutex<HashMap<String, (Attributes, Sealed)>>>;

fn object(p: &str) -> OwnedObjectPath {
    ObjectPath::try_from(p.to_owned()).unwrap().into()
}

fn matching(items: &Items, wanted: &Attributes) -> Vec<OwnedObjectPath> {
    let items = items.lock().unwrap();
    let is = |a: &Attributes| wanted.iter().all(|(k, v)| a.get(k) == Some(v));
    let found = items.iter().filter(|(_, (a, _))| is(a));
    found.map(|(p, _)| object(p)).collect()
}

struct Service(Items);

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    /// The public key 1 gives every session the same shared key, so what one `smith` stored the next can read, and
    /// this stand-in never needs to open anything.
    fn open_session(
        &self,
        algorithm: &str,
        _input: Variant<'_>,
    ) -> (OwnedVariant, OwnedObjectPath) {
        assert!(algorithm.starts_with("dh-"), "secrets cross the bus sealed");
        let one = Variant::from(vec![1u8]).try_into().unwrap();
        (one, object("/org/freedesktop/secrets/session/1"))
    }

    fn search_items(&self, attributes: Attributes) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        (matching(&self.0, &attributes), Vec::new())
    }

    fn read_alias(&self, _name: &str) -> OwnedObjectPath {
        object(LOGIN)
    }
}

struct Collection(Items);

#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
    async fn create_item(
        &self,
        mut properties: HashMap<String, OwnedVariant>,
        secret: Sealed,
        _replace: bool,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> (OwnedObjectPath, OwnedObjectPath) {
        let attributes = properties
            .remove("org.freedesktop.Secret.Item.Attributes")
            .unwrap();
        let attributes: Attributes = attributes.try_into().unwrap();
        let at = {
            let mut items = self.0.lock().unwrap();
            let at = format!("{LOGIN}/{}", items.len() + 1);
            items.insert(at.clone(), (attributes, secret));
            at
        };
        let item = Item(self.0.clone(), at.clone());
        server.at(at.as_str(), item).await.unwrap();
        (object(&at), object("/"))
    }

    fn search_items(&self, attributes: Attributes) -> Vec<OwnedObjectPath> {
        matching(&self.0, &attributes)
    }

    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
}

struct Item(Items, String);

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    /// One struct, not four answers: hence the tuple of one.
    fn get_secret(&self, _session: OwnedObjectPath) -> (Sealed,) {
        (self.0.lock().unwrap()[&self.1].1.clone(),)
    }

    fn set_secret(&self, secret: Sealed) {
        self.0.lock().unwrap().get_mut(&self.1).unwrap().1 = secret;
    }

    fn delete(&self) -> OwnedObjectPath {
        self.0.lock().unwrap().remove(&self.1);
        object("/")
    }

    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
}

/// A desktop session's bus with a keystore on it.
pub struct Desktop {
    bus: Child,
    pub address: String,
    pub items: Items,
    _serving: zbus::Connection,
}

impl Drop for Desktop {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

pub async fn desktop() -> Option<Desktop> {
    let mut bus = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .inspect_err(|_| eprintln!("dbus-daemon not installed; skipping"))
        .ok()?;
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim().to_owned();
    let items = Items::default();
    let serving = zbus::connection::Builder::address(address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at(ROOT, Service(items.clone()))
        .serve_at(LOGIN, Collection(items.clone()))
        .build()
        .await
        .unwrap();
    Some(Desktop {
        bus,
        address,
        items,
        _serving: serving,
    })
}

impl Desktop {
    /// One `smith` run on that desktop, with `input` on stdin. Every word it says is checked for tokens and values.
    pub async fn smith(&self, home: &Home, args: &[&str], input: &str) -> (i32, String, String) {
        self.run(home.cmd(args), args, input).await
    }

    /// The same, in a folder.
    pub async fn smith_in(
        &self,
        home: &Home,
        dir: &std::path::Path,
        args: &[&str],
        input: &str,
    ) -> (i32, String, String) {
        let mut c = home.cmd(args);
        c.current_dir(dir);
        self.run(c, args, input).await
    }

    async fn run(&self, mut c: Command, args: &[&str], input: &str) -> (i32, String, String) {
        c.env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .env("LOCKSMITH_ENROLLMENT_SECRET", "not-for-the-command")
            .env_remove("LOCKSMITH_CONTROL_PLANE_URL")
            .env_remove("SMITH_OIDC_ISSUER");
        let input = input.to_owned();
        let run = tokio::task::spawn_blocking(move || {
            let mut c = c.spawn().unwrap();
            // It may refuse and end before it reads this.
            let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
            c.wait_with_output().unwrap()
        });
        let o = run.await.unwrap();
        let (out, err) = (
            String::from_utf8(o.stdout).unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        );
        for said in [&out, &err] {
            assert!(!said.contains("CANARY"), "{args:?} printed a token: {said}");
        }
        (o.status.code().unwrap(), out, err)
    }
}
