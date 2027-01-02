use super::*;
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn proxy_url_userinfo_is_percent_decoded_and_no_proxy_bypasses() {
    let p = parse_proxy("http://us%40er:p%3Ass@proxy.test:3128/", None, "api.test")
        .unwrap()
        .unwrap();
    assert_eq!((p.host.as_str(), p.port), ("proxy.test", 3128));
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("us@er:p:ss")
    );
    assert_eq!(p.auth.as_deref().map(String::as_str), Some(want.as_str()));
    assert!(
        parse_proxy(
            "http://proxy.test",
            Some("x.test, .api.test"),
            "v1.api.test"
        )
        .unwrap()
        .is_none()
    );
    assert!(parse_proxy("socks5://proxy.test", None, "api.test").is_err());
}

#[test]
fn proxied_reports_a_refusal_and_does_not_retry() {
    let (p, l) = fake_proxy();
    let answered = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        drop(s);
        l.set_nonblocking(true).unwrap();
        l.accept().is_err() // no second CONNECT for the other address
    });
    let r = |_: &str, _: u16| {
        Ok(vec![
            "93.184.215.14:443".parse().unwrap(),
            "93.184.215.15:443".parse().unwrap(),
        ])
    };
    let e = proxied(&p, "api.test", 443, &[], &r).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        e.to_string(),
        "proxy refused CONNECT 93.184.215.14:443 (403)"
    );
    assert!(answered.join().unwrap(), "retried after a refusal");
}

fn fake_proxy() -> (Proxy, TcpListener) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let p = Proxy {
        host: "127.0.0.1".into(),
        port,
        auth: None,
    };
    (p, l)
}

#[test]
fn proxied_refuses_an_internal_name_before_contacting_the_proxy() {
    let (p, l) = fake_proxy();
    let r = |_: &str, _: u16| Ok(vec!["169.254.169.254:443".parse().unwrap()]);
    let e = proxied(&p, "rebind.test", 443, &[], &r).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    let r = |_: &str, _: u16| Ok(vec!["10.0.0.5:443".parse().unwrap()]);
    assert!(proxied(&p, "rebind.test", 443, &[], &r).is_err());
    l.set_nonblocking(true).unwrap();
    assert_eq!(
        l.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "the proxy was contacted"
    );
}

#[test]
fn proxied_connects_to_the_checked_ip_not_the_name() {
    let (p, l) = fake_proxy();
    let seen = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            head.push(b[0]);
        }
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        String::from_utf8(head).unwrap()
    });
    let r = |_: &str, _: u16| {
        Ok(vec![
            "10.0.0.5:443".parse().unwrap(),
            "[2606:4700::1111]:443".parse().unwrap(),
        ])
    };
    proxied(&p, "api.test", 443, &[], &r).unwrap();
    let head = seen.join().unwrap();
    assert!(
        head.starts_with("CONNECT [2606:4700::1111]:443 HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(!head.contains("api.test"), "{head}");
}

#[test]
fn guard_ranges() {
    for p in [
        "127.0.0.1",
        "127.9.9.9",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "192.0.0.8",
        "192.0.2.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "::10.0.0.1",
        "::8.8.8.8",
        "fec0::1",
        "100::1",
        "ff02::1",
        "2001:db8::1",
        "3fff:fff::1",
        "2001:0:808:808::1",
        "2001:2::1",
        "2002:808:808::1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::8.8.8.8",
    ] {
        assert!(is_private(ip(p)), "{p} should be private");
    }
    for p in [
        "8.8.8.8",
        "1.1.1.1",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "2606:4700::1111",
        "::ffff:8.8.8.8",
        "192.0.1.1",
        "198.17.255.255",
        "198.20.0.1",
        "223.255.255.255",
        "2001:200::1",
        "2001:4860:4860::8888",
        "2a00:1450::1",
        // How an IPv6-only network reaches an IPv4 host.
        "64:ff9b::8.8.8.8",
    ] {
        assert!(!is_private(ip(p)), "{p} should be public");
    }
    for m in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
    ] {
        assert!(is_metadata(ip(m)), "{m}");
        assert!(!address_allowed(ip(m), true), "{m}");
    }
    assert!(!is_metadata(ip("169.254.169.253")));
    for t in [
        "::10.0.0.1",
        "2002:a00:1::1",
        "2001:0:a00:1::1",
        "::ffff:0:10.0.0.1",
        "64:ff9b:1::10.0.0.1",
    ] {
        assert!(is_tunnel(ip(t)), "{t}");
        assert!(!address_allowed(ip(t), true), "{t}");
    }
    for p in ["::1", "10.0.0.1", "64:ff9b::10.0.0.1", "fd12::1"] {
        assert!(!is_tunnel(ip(p)), "{p}");
        assert!(address_allowed(ip(p), true), "{p}");
        assert!(!address_allowed(ip(p), false), "{p}");
    }
}

#[test]
fn guard_filters_resolved_addresses_and_honours_the_exact_allowlist() {
    let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
    let fixed = |v: Vec<SocketAddr>| move |_: &str, _: u16| Ok(v.clone());
    // Mixed answer: only the public address is kept.
    let r = fixed(vec![sa("10.0.0.5:443"), sa("93.184.215.14:443")]);
    assert_eq!(
        checked_addrs("x.test", 443, &[], &r).unwrap(),
        [sa("93.184.215.14:443")]
    );
    // Private only: refused with a message naming the policy knob.
    let r = fixed(vec![sa("127.0.0.1:3000")]);
    let e = checked_addrs("x.test", 3000, &[], &r).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert!(e.to_string().contains("allow_private"), "{e}");
    // Exact ip:port only: another port, or another loopback address, stays blocked.
    assert!(checked_addrs("x.test", 3000, &[sa("127.0.0.1:3000")], &r).is_ok());
    assert!(checked_addrs("x.test", 3000, &[sa("127.0.0.1:3001")], &r).is_err());
    assert!(checked_addrs("x.test", 3000, &[sa("127.0.0.2:3000")], &r).is_err());
    // Mapped form of an allowlisted address is the same address.
    let r = fixed(vec![sa("[::ffff:127.0.0.1]:3000")]);
    assert!(checked_addrs("x.test", 3000, &[sa("127.0.0.1:3000")], &r).is_ok());
    // So is its NAT64 form, which an IPv6-only network answers with.
    let r = fixed(vec![sa("[64:ff9b::10.0.0.12]:443")]);
    assert!(checked_addrs("x.test", 443, &[sa("10.0.0.12:443")], &r).is_ok());
    assert!(checked_addrs("x.test", 443, &[], &r).is_err());
    // A VPN or proxy app on this computer answers with a made-up address: accepted here only.
    let r = fixed(vec![sa("198.18.0.7:443")]);
    assert!(checked_addrs("x.test", 443, &[], &r).is_ok());
    assert!(!address_allowed(ip("198.18.0.7"), false));
    // Metadata: refused even when allowlisted, in either family.
    for m in [
        "169.254.169.254:80",
        "[fd00:ec2::254]:80",
        "[::ffff:169.254.169.254]:80",
    ] {
        let r = fixed(vec![sa(m)]);
        assert!(checked_addrs("meta.test", 80, &[sa(m)], &r).is_err(), "{m}");
    }
}

/// DNS rebinding: the first answer is checked and dialled; a later, different answer is never
/// asked for. Conversely a blocked first answer is refused without connecting anywhere.
#[test]
fn guard_resolves_once_and_dials_the_checked_address() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let good = l.local_addr().unwrap();
    let calls = AtomicUsize::new(0);
    let rebinding = |_: &str, _: u16| {
        Ok(match calls.fetch_add(1, Ordering::SeqCst) {
            0 => vec![good],
            _ => vec!["10.9.9.9:1".parse().unwrap()],
        })
    };
    let s = dial_checked("rebind.test", good.port(), &[good], &rebinding).unwrap();
    assert_eq!(s.peer_addr().unwrap(), good);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "resolved exactly once");
    let (accepted, _) = l.accept().unwrap();
    drop(accepted);

    // Public at check time is what an attacker hopes for; private first is refused outright.
    let calls = AtomicUsize::new(0);
    let private_first = |_: &str, _: u16| {
        Ok(match calls.fetch_add(1, Ordering::SeqCst) {
            0 => vec![good],
            _ => vec!["93.184.215.14:443".parse().unwrap()],
        })
    };
    let e = dial_checked("rebind.test", good.port(), &[], &private_first).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn routes() {
    let r = parse_route("/git/GitHub.com/acme/app.git/info/refs?service=git-upload-pack").unwrap();
    assert_eq!(r.host, "github.com");
    assert_eq!(r.repo, "acme/app");
    assert_eq!(r.rest, "info/refs");
    assert_eq!(r.query.as_deref(), Some("service=git-upload-pack"));
    let r = parse_route("/git/gitlab.com/g/sub/app.git/git-receive-pack").unwrap();
    assert_eq!(
        (r.repo.as_str(), r.rest.as_str(), r.query),
        ("g/sub/app", "git-receive-pack", None)
    );
}

#[test]
fn bad_routes() {
    for p in [
        "/git/h/o/r.git",
        "/git/h/o/r.git/",
        "/git/h/o/r/info/refs",
        "/git/h/../r.git/info/refs",
        "/git/h/o//r.git/info/refs",
        "/git/h/o/r.git/../x",
        "/git/h/o/r.git/%2e%2e/x",
        "/git/h/r.git/info/refs",
        "/git/h/o/.git/info/refs",
        "/x/h/o/r.git/info/refs",
        "/git/h@x/o/r.git/info/refs",
    ] {
        assert!(parse_route(p).is_none(), "{p}");
    }
}

#[test]
fn framer_chunked_and_length() {
    let mut f = Framer::new(true, 0, true);
    let body = b"4\r\nabcd\r\n3;x=y\r\nefg\r\n0\r\n\r\nNEXT";
    assert_eq!(f.feed(&body[..5]), Ok(5));
    assert_eq!(f.feed(&body[5..]), Ok(body.len() - 5 - 4));
    assert!(f.done());
    assert_eq!(f.decoded, b"abcdefg");
    let mut f = Framer::new(false, 3, false);
    assert_eq!(f.feed(b"abcde"), Ok(3));
    assert!(f.done());
    assert!(Framer::new(true, 0, false).feed(b"zz\r\n").is_err());
}
