//! Which logins are signed. The gateway relies on every refusal here.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
    RSA_PKCS1_SHA512, RsaKeyPair,
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use ls_ssh::agent::{self, Request, SessionBind};
use ls_ssh::login::{Allowed, Asked, LoginRequest, Refusal, check};
use ls_ssh::{PrivateKey, PublicKey};
use proptest::prelude::*;
use zeroize::Zeroizing;

const SESSION: [u8; 32] = [9; 32];

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

fn strings(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    parts.iter().for_each(|p| put(&mut out, p));
    out
}

type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct Host {
    key: PublicKey,
    sign: Signer,
}

fn ed25519_host(seed: u8) -> Host {
    let pair = SigningKey::from_bytes(&[seed; 32]);
    let blob = strings(&[b"ssh-ed25519", pair.verifying_key().as_bytes()]);
    Host {
        key: PublicKey::from_blob(&blob).unwrap(),
        sign: Box::new(move |m| strings(&[b"ssh-ed25519", &pair.sign(m).to_bytes()])),
    }
}

/// An SSH `mpint` of a positive number.
fn mpint(n: &[u8]) -> Vec<u8> {
    let at = n.iter().position(|b| *b != 0).unwrap_or(n.len());
    let mut out = n[at..].to_vec();
    if out.first().is_some_and(|b| b & 0x80 != 0) {
        out.insert(0, 0);
    }
    out
}

fn ecdsa_host() -> Host {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let kind = b"ecdsa-sha2-nistp256";
    let blob = strings(&[kind, b"nistp256", pair.public_key().as_ref()]);
    Host {
        key: PublicKey::from_blob(&blob).unwrap(),
        sign: Box::new(move |m| {
            let fixed = pair.sign(&SystemRandom::new(), m).unwrap();
            let (r, s) = fixed.as_ref().split_at(32);
            strings(&[kind, &strings(&[&mpint(r), &mpint(s)])])
        }),
    }
}

fn rsa_host(algorithm: &'static str) -> Host {
    let pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    // PKCS#1: a header, the modulus with its leading zero, a header, the exponent 65537.
    let der = pair.public_key().as_ref().to_vec();
    let (n, e) = (&der[8..265], &der[267..]);
    Host {
        key: PublicKey::from_blob(&strings(&[b"ssh-rsa", e, n])).unwrap(),
        sign: Box::new(move |m| {
            let with = if algorithm == "rsa-sha2-512" {
                &RSA_PKCS1_SHA512
            } else {
                &RSA_PKCS1_SHA256
            };
            let mut out = vec![0; pair.public_modulus_len()];
            pair.sign(with, &SystemRandom::new(), m, &mut out).unwrap();
            strings(&[algorithm.as_bytes(), &out])
        }),
    }
}

fn agent_key() -> PrivateKey {
    PrivateKey::from_seed(&Zeroizing::new([3; 32]))
}

/// The bytes OpenSSH signs to log in.
fn login(session: &[u8], user: &str, key: &PublicKey, host: Option<&PublicKey>) -> Vec<u8> {
    let mut out = strings(&[session]);
    out.push(50);
    let method = if host.is_some() {
        "publickey-hostbound-v00@openssh.com"
    } else {
        "publickey"
    };
    out.extend(strings(&[
        user.as_bytes(),
        b"ssh-connection",
        method.as_bytes(),
    ]));
    out.push(1);
    out.extend(strings(&[key.kind().as_bytes(), key.blob()]));
    if let Some(host) = host {
        put(&mut out, host.blob());
    }
    out
}

/// Ask for `data` on a session `reached` signed, when `saved` is the server allowed.
fn ask(data: &[u8], reached: &Host, saved: &PublicKey) -> Result<Vec<u8>, Refusal> {
    let key = agent_key();
    let signature = (reached.sign)(&SESSION);
    check(
        &Asked {
            data,
            host_key: reached.key.blob(),
            session_id: &SESSION,
            signature: &signature,
            forwarding: false,
        },
        &Allowed {
            host_key: saved,
            user: "deploy",
            key: &key.public(),
        },
    )
    .map(|checked| checked.sign(&key).unwrap())
}

#[test]
fn a_login_to_the_saved_server_is_signed() {
    let key = agent_key().public();
    let hosts = [
        ed25519_host(1),
        ecdsa_host(),
        rsa_host("rsa-sha2-256"),
        rsa_host("rsa-sha2-512"),
    ];
    for host in &hosts {
        for bound in [Some(&host.key), None] {
            let data = login(&SESSION, "deploy", &key, bound);
            let signature = ask(&data, host, &host.key).unwrap();
            let raw: &[u8; 32] = key.blob().last_chunk().unwrap();
            let bytes: &[u8; 64] = signature.last_chunk().unwrap();
            assert_eq!(signature, strings(&[b"ssh-ed25519", bytes]));
            VerifyingKey::from_bytes(raw)
                .unwrap()
                .verify_strict(&data, &ed25519_dalek::Signature::from_bytes(bytes))
                .unwrap();
        }
    }
}

#[test]
fn a_login_to_another_server_is_refused() {
    let key = agent_key().public();
    let (saved, other) = (ed25519_host(1), ed25519_host(2));
    // The other server proves honestly who it is.
    let data = login(&SESSION, "deploy", &key, Some(&other.key));
    assert_eq!(
        ask(&data, &other, &saved.key),
        Err(Refusal::HostKeyMismatch)
    );
    // The login itself names the other server.
    let data = login(&SESSION, "deploy", &key, Some(&other.key));
    assert_eq!(
        ask(&data, &saved, &saved.key),
        Err(Refusal::HostKeyMismatch)
    );
}

/// A server that claims to be the saved one signs with a key of the same kind that is not the saved one: the signature
/// is well formed, and only checking it tells.
#[test]
fn a_server_that_only_claims_to_be_the_saved_one_is_refused() {
    let key = agent_key().public();
    let pairs = [
        (ed25519_host(1), ed25519_host(2)),
        (ecdsa_host(), ecdsa_host()),
        (rsa_host("rsa-sha2-256"), rsa_host("rsa-sha2-256")),
        (rsa_host("rsa-sha2-512"), rsa_host("rsa-sha2-512")),
    ];
    for (saved, other) in pairs {
        let claims = Host {
            key: saved.key.clone(),
            sign: other.sign,
        };
        let data = login(&SESSION, "deploy", &key, Some(&saved.key));
        assert_eq!(
            ask(&data, &claims, &saved.key),
            Err(Refusal::HostNotProven),
            "{}",
            saved.key.kind()
        );
    }
}

#[test]
fn a_login_as_another_user_or_with_another_key_is_refused() {
    let host = ed25519_host(1);
    let key = agent_key().public();
    let data = login(&SESSION, "root", &key, None);
    assert_eq!(ask(&data, &host, &host.key), Err(Refusal::UserNotAllowed));
    let other = PrivateKey::from_seed(&Zeroizing::new([4; 32])).public();
    let data = login(&SESSION, "deploy", &other, None);
    assert_eq!(ask(&data, &host, &host.key), Err(Refusal::KeyMismatch));
}

#[test]
fn a_login_of_another_session_is_refused() {
    let host = ed25519_host(1);
    let key = agent_key().public();
    let data = login(&[8; 32], "deploy", &key, None);
    assert_eq!(ask(&data, &host, &host.key), Err(Refusal::NotALogin));
    // Too short to be the hash of a key exchange, though the server signed it.
    let data = login(b"short", "deploy", &key, None);
    let asked = Asked {
        data: &data,
        host_key: host.key.blob(),
        session_id: b"short",
        signature: &(host.sign)(b"short"),
        forwarding: false,
    };
    let allowed = Allowed {
        host_key: &host.key,
        user: "deploy",
        key: &key,
    };
    assert_eq!(check(&asked, &allowed).err(), Some(Refusal::NotALogin));
}

#[test]
fn a_forwarded_connection_is_refused() {
    let host = ed25519_host(1);
    let key = agent_key().public();
    let data = login(&SESSION, "deploy", &key, None);
    let asked = Asked {
        data: &data,
        host_key: host.key.blob(),
        session_id: &SESSION,
        signature: &(host.sign)(&SESSION),
        forwarding: true,
    };
    let allowed = Allowed {
        host_key: &host.key,
        user: "deploy",
        key: &key,
    };
    assert_eq!(check(&asked, &allowed).err(), Some(Refusal::Forwarding));
}

#[test]
fn nothing_but_a_login_is_signed() {
    let host = ed25519_host(1);
    let key = agent_key().public();
    let good = login(&SESSION, "deploy", &key, None);
    // What `ssh-keygen -Y sign` and signed Git commits send.
    let file = [b"SSHSIG".as_slice(), &strings(&[b"git", b"", b"sha512"])].concat();
    let swap = |from: &[u8], to: &[u8]| {
        let at = good.windows(from.len()).position(|w| w == from).unwrap();
        [&good[..at], to, &good[at + from.len()..]].concat()
    };
    let flag = [b"publickey".as_slice(), &[1]].concat();
    for data in [
        file,
        Vec::new(),
        [good.as_slice(), b"x"].concat(),
        good[..good.len() - 1].to_vec(),
        swap(b"ssh-connection", b"ssh-connectiom"),
        swap(b"publickey", b"hostbased"),
        swap(&flag, &[b"publickey".as_slice(), &[0]].concat()),
        swap(&flag, &[b"publickey".as_slice(), &[2]].concat()),
        swap(&[50, 0, 0, 0, 6], &[51, 0, 0, 0, 6]),
        swap(b"ssh-ed25519", b"ssh-ed25518"),
    ] {
        assert_eq!(ask(&data, &host, &host.key), Err(Refusal::NotALogin));
    }
}

#[test]
fn a_host_signature_of_the_wrong_kind_is_refused() {
    let data = login(&SESSION, "deploy", &agent_key().public(), None);
    let ecdsa = ecdsa_host();
    let r_only = strings(&[b"ecdsa-sha2-nistp256", &strings(&[&[1; 33], &[1; 32]])]);
    // SHA-1 signatures, a signature of another kind, and numbers that do not fit the curve.
    for (key, signature) in [
        (
            rsa_host("rsa-sha2-256").key,
            strings(&[b"ssh-rsa", &[1; 256]]),
        ),
        (ecdsa.key.clone(), strings(&[b"ssh-ed25519", &[1; 64]])),
        (ecdsa.key.clone(), r_only),
        (ed25519_host(1).key, strings(&[b"ssh-ed25519", &[1; 63]])),
        (ed25519_host(1).key, Vec::new()),
    ] {
        let saved = key.clone();
        let host = Host {
            key,
            sign: Box::new(move |_| signature.clone()),
        };
        assert_eq!(ask(&data, &host, &saved), Err(Refusal::HostNotProven));
    }
}

#[test]
fn only_the_private_half_of_the_checked_key_signs() {
    let host = ed25519_host(1);
    let key = agent_key().public();
    let data = login(&SESSION, "deploy", &key, None);
    let signature = (host.sign)(&SESSION);
    let asked = Asked {
        data: &data,
        host_key: host.key.blob(),
        session_id: &SESSION,
        signature: &signature,
        forwarding: false,
    };
    let allowed = Allowed {
        host_key: &host.key,
        user: "deploy",
        key: &key,
    };
    let other = PrivateKey::from_seed(&Zeroizing::new([4; 32]));
    assert!(check(&asked, &allowed).unwrap().sign(&other).is_none());
}

#[test]
fn agent_messages_are_read_and_written() {
    assert_eq!(Request::parse(&[11]), Ok(Request::List));
    let mut sign = vec![13];
    sign.extend(strings(&[b"key", b"data"]));
    sign.extend([0; 4]);
    assert_eq!(
        Request::parse(&sign),
        Ok(Request::Sign {
            key: b"key".to_vec(),
            data: b"data".to_vec()
        })
    );
    assert!(Request::parse(&sign[..sign.len() - 1]).is_err());
    let mut bind = vec![27];
    bind.extend(strings(&[b"session-bind@openssh.com", b"h", b"s", b"g"]));
    bind.push(1);
    assert_eq!(
        Request::parse(&bind),
        Ok(Request::Bind(SessionBind {
            host_key: b"h".to_vec(),
            session_id: b"s".to_vec(),
            signature: b"g".to_vec(),
            forwarding: true,
        }))
    );
    let mut query = vec![27];
    query.extend(strings(&[b"query"]));
    // Another extension, adding a key, removing all keys.
    for other in [&query[..], &[17, 1, 2], &[19]] {
        assert_eq!(Request::parse(other), Ok(Request::Other));
    }
    assert!(Request::parse(&[]).is_err());

    assert_eq!(agent::failure(), [0, 0, 0, 1, 5]);
    assert_eq!(agent::success(), [0, 0, 0, 1, 6]);
    assert_eq!(
        agent::signed(b"ab"),
        [0, 0, 0, 7, 14, 0, 0, 0, 2, b'a', b'b']
    );
    let key = agent_key().public();
    let list = agent::identities([(&key, "web")]);
    assert_eq!(list[4..9], [12, 0, 0, 0, 1]);
    assert_eq!(list[9..], strings(&[key.blob(), b"web"]));
}

proptest! {
    /// Whatever the agent sends, reading it never panics.
    #[test]
    fn any_bytes_are_read_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Request::parse(&bytes);
        let _ = LoginRequest::parse(&bytes);
        let _ = PublicKey::from_blob(&bytes);
        let _ = PrivateKey::from_openssh(&bytes);
    }

    /// One changed bit in the login or in the server's proof and nothing is signed for the wrong thing.
    #[test]
    fn a_changed_bit_is_never_signed_for_another_server_or_user(at in 0usize..1000, bit in 0u8..8) {
        let host = ed25519_host(1);
        let key = agent_key().public();
        let mut data = login(&SESSION, "deploy", &key, Some(&host.key));
        let at = at % data.len();
        data[at] ^= 1 << bit;
        prop_assert!(ask(&data, &host, &host.key).is_err());
    }
}
