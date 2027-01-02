use super::*;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};

const V: &[u8] = b"sk_live_51Hx9/zQ+AbC";

fn r() -> Redactor {
    let mut s = Secret::new("STRIPE_KEY", V);
    s.basic_auth_user = Some("api".into());
    Redactor::new(&[s])
}

fn clean(out: &[u8]) -> bool {
    !out.windows(V.len()).any(|w| w == V)
}

#[test]
fn plain_is_labelled() {
    let out = r().redact_all(b"key=sk_live_51Hx9/zQ+AbC;");
    assert_eq!(out, b"key=[REDACTED:STRIPE_KEY];");
}

#[test]
fn base64_every_offset_and_alphabet() {
    let red = r();
    for prefix in [&b""[..], b"x", b"xy", b"xyz"] {
        for eng in [&STANDARD, &URL_SAFE] {
            let mut data = prefix.to_vec();
            data.extend_from_slice(V);
            data.extend_from_slice(b"tail");
            let enc = eng.encode(&data);
            let out = red.redact_all(enc.as_bytes());
            assert!(
                String::from_utf8_lossy(&out).contains("[REDACTED:STRIPE_KEY]"),
                "offset {}",
                prefix.len()
            );
        }
    }
}

#[test]
fn hex_percent_json_basic() {
    let red = r();
    let cases = [
        hex(V, false),
        hex(V, true),
        percent(V, true),
        serde_json::to_string(std::str::from_utf8(V).unwrap())
            .unwrap()
            .into_bytes(),
        format!(
            "Authorization: Basic {}",
            STANDARD.encode(b"api:sk_live_51Hx9/zQ+AbC")
        )
        .into_bytes(),
    ];
    for c in cases {
        let out = red.redact_all(&c);
        assert!(
            String::from_utf8_lossy(&out).contains("[REDACTED:STRIPE_KEY]"),
            "{}",
            String::from_utf8_lossy(&c)
        );
    }
}

fn split_check(enc: &[u8]) {
    let red = r();
    let out = red.redact_all(enc);
    assert!(String::from_utf8_lossy(&out).contains("[REDACTED:STRIPE_KEY]"));
    // split across chunks at every position
    for cut in 1..enc.len() {
        let mut st = red.stream();
        let mut got = st.push(&enc[..cut]);
        got.extend(st.push(&enc[cut..]));
        got.extend(st.finish());
        assert_eq!(got, out, "cut {cut}");
    }
}

#[test]
fn base32_forms() {
    assert_eq!(base32(b"foobar", true, false), b"MZXW6YTBOI======");
    assert_eq!(base32(b"foobar", false, true), b"mzxw6ytboi");
    assert_eq!(base32(b"fooba", true, false), b"MZXW6YTB");
    for (pad, lower) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut data = b"x=".to_vec();
        data.extend(base32(V, pad, lower));
        data.extend_from_slice(b";");
        split_check(&data);
    }
}

#[test]
fn utf16_forms() {
    for be in [false, true] {
        let mut data = b"\0\0".to_vec();
        data.extend(utf16(V, be));
        data.extend_from_slice(b"\0\0");
        split_check(&data);
    }
}

#[test]
fn json_u_forms() {
    assert_eq!(json_u(b"a/", false), b"\\u0061\\u002f");
    for upper in [false, true] {
        let mut data = b"\"".to_vec();
        data.extend(json_u(V, upper));
        data.extend_from_slice(b"\"");
        split_check(&data);
    }
}

/// A page or an XML answer that shows the value back escapes it, each writer in its own way.
#[test]
fn html_and_html_safe_json_forms() {
    let r = Redactor::new(&[Secret::new("K", br#"p&ss<w>o"r'd+/=x"#)]);
    for shown in [
        r#"p&amp;ss&lt;w&gt;o&quot;r&#39;d+/=x"#,
        r#"p&amp;ss&lt;w&gt;o&#34;r&#39;d+/=x"#,
        r#"p&amp;ss&lt;w&gt;o"r'd+/=x"#,
        r#"p&amp;ss&lt;w>o"r'd+/=x"#,
        r#"p&amp;ss&lt;w&gt;o&quot;r&#x27;d+/=x"#,
        r#"p&amp;ss&lt;w&gt;o&quot;r&#039;d+/=x"#,
        r#"p&amp;ss&lt;w&gt;o&quot;r&apos;d+/=x"#,
        r#"p&amp;ss&lt;w&gt;o&#34;r&#39;d&#43;/=x"#,
        r#"p&amp;ss&lt;w&gt;o&quot;r&#x27;d&#x2B;/=x"#,
        r#"p&amp;ss&lt;w&gt;o&quot;r&#39;d+&#x2F;&#x3D;x"#,
        r#"p\u0026ss\u003cw\u003eo\"r'd+/=x"#,
        r#"p\u0026ss\u003Cw\u003Eo\"r\u0027d+/=x"#,
        r#"p\u0026ss\u003Cw\u003Eo\u0022r\u0027d\u002B/=x"#,
    ] {
        let page = format!("<b>{shown}</b>");
        let out = String::from_utf8(r.redact_all(page.as_bytes())).unwrap();
        assert_eq!(out, "<b>[REDACTED:K]</b>", "{shown}");
    }
    let numbered: String =
        r#"p&ss<w>o"r'd+/=x"#.chars().map(|c| format!("&#{};", u32::from(c))).collect();
    assert_eq!(r.redact_all(numbered.as_bytes()), b"[REDACTED:K]");
}

#[test]
fn short_secret_plain_only() {
    let red = Redactor::new(&[Secret::new("PIN", b"1234")]);
    assert_eq!(
        red.redact_all(b"pin 1234 / 31323334"),
        b"pin [REDACTED:PIN] / 31323334"
    );
}

#[test]
fn split_one_byte_at_a_time_with_idle_flushes() {
    let red = r();
    let mut s = red.stream();
    let mut out = Vec::new();
    for b in b"before sk_live_51Hx9/zQ+AbC after" {
        out.extend(s.push(&[*b]));
        out.extend(s.flush_idle());
    }
    out.extend(s.finish());
    assert_eq!(out, b"before [REDACTED:STRIPE_KEY] after");
}

#[test]
fn idle_flush_shows_prompt_promptly() {
    let red = r();
    let mut s = red.stream();
    let mut out = s.push(b"password> ");
    out.extend(s.flush_idle());
    assert_eq!(out, b"password> ");
}

#[test]
fn idle_flush_interval_stays_interactive() {
    // smith-cli's PTY test only bounds prompt latency at 1 s (shared runners flake, #500),
    // so the interval that releases a held-back prompt is pinned here instead.
    assert!(IDLE <= Duration::from_millis(50), "{IDLE:?}");
}

#[test]
fn idle_flush_holds_only_a_possible_secret_prefix() {
    let red = r();
    let mut s = red.stream();
    let mut out = s.push(b"token: sk_li");
    out.extend(s.flush_idle());
    assert_eq!(out, b"token: ");
    out.extend(s.push(b"ve_51Hx9/zQ+AbC!"));
    out.extend(s.finish());
    assert_eq!(out, b"token: [REDACTED:STRIPE_KEY]!");
}

#[test]
fn utf8_passthrough_is_byte_identical() {
    let red = r();
    let text = "héllo 🌍 世界 — ok ✓".repeat(50);
    let mut s = red.stream();
    let mut out = Vec::new();
    for c in text.as_bytes().chunks(7) {
        let o = s.push(c);
        assert!(
            std::str::from_utf8(&o).is_ok(),
            "emitted a split code point"
        );
        out.extend(o);
    }
    out.extend(s.finish());
    assert_eq!(out, text.as_bytes());
}

#[test]
fn no_secrets_is_identity() {
    let red = Redactor::new(&[]);
    assert!(red.is_empty());
    let mut s = red.stream();
    let mut out = s.push(b"abc");
    out.extend(s.finish());
    assert_eq!(out, b"abc");
    assert!(clean(&out));
}

#[test]
fn find_reports_labels_and_offsets_in_any_encoding() {
    use base64::Engine as _;
    let r = Redactor::new(&[Secret::new("K", b"fake_value_123456")]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(b"fake_value_123456");
    let text = format!("a fake_value_123456 b {b64}");
    let got = r.find(text.as_bytes());
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], ("K", 2));
    assert!(got.iter().all(|(l, _)| *l == "K"));
    assert!(r.find(b"nothing here").is_empty());
}

/// The redacted text, checked to be the same whole, split at every byte, and one byte at a time
/// with the idle flush between.
fn redacted_every_way(red: &Redactor, input: &[u8]) -> String {
    let whole = red.redact_all(input);
    for cut in 0..=input.len() {
        for idle in [false, true] {
            let mut st = red.stream();
            let mut got = st.push(&input[..cut]);
            if idle {
                got.extend(st.flush_idle());
            }
            got.extend(st.push(&input[cut..]));
            got.extend(st.finish());
            assert_eq!(got, whole, "cut {cut}, idle {idle}");
        }
    }
    let mut st = red.stream();
    let mut got = Vec::new();
    for b in input {
        got.extend(st.push(&[*b]));
        got.extend(st.flush_idle());
    }
    got.extend(st.finish());
    assert_eq!(got, whole, "one byte at a time");
    assert!(red.find(&whole).is_empty());
    String::from_utf8(whole).unwrap()
}

#[test]
fn copies_that_share_bytes_are_both_redacted() {
    // The plain value ends with the character its hex form starts with.
    let red = Redactor::new(&[Secret::new("K", b"s3cret-value-7")]);
    let encoded = String::from_utf8(hex(b"s3cret-value-7", false)).unwrap();
    assert!(encoded.starts_with('7'));
    let text = format!("a s3cret-value-{encoded} b");
    assert_eq!(
        redacted_every_way(&red, text.as_bytes()),
        "a [REDACTED:K] b"
    );
    assert_eq!(red.find(text.as_bytes()), [("K", 2), ("K", 15)]);
}

#[test]
fn a_chain_of_overlapping_copies_is_one_label() {
    let red = Redactor::new(&[Secret::new("K", b"abcab")]);
    assert_eq!(
        redacted_every_way(&red, b"<abcabcabcabcab>"),
        "<[REDACTED:K]>"
    );
    // Copies that only touch keep a label each.
    assert_eq!(
        redacted_every_way(&red, b"<abcababcab>"),
        "<[REDACTED:K][REDACTED:K]>"
    );
}

#[test]
fn overlapping_secrets_each_show_their_label() {
    let red = Redactor::new(&[Secret::new("A", b"one-two"), Secret::new("B", b"two-six")]);
    assert_eq!(
        redacted_every_way(&red, b"x one-two-six y"),
        "x [REDACTED:A][REDACTED:B] y"
    );
}
