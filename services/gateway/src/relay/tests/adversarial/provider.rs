//! The provider that answers with what it was sent.

use super::*;

// ---------------------------------------------------------------------------------------------
// The reflecting provider (the in-process twin of fixtures/http_upstream.py `api`)
// ---------------------------------------------------------------------------------------------

/// One header value in every encoding an echo could use.
fn echo_forms(name: &str, value: &str) -> Vec<String> {
    let mut lines = vec![
        format!("{name}: {value}"),
        format!("{name}.b64: {}", B64.encode(value)),
        format!("{name}.b64url: {}", URL_SAFE.encode(value)),
        format!("{name}.hex: {}", hex(value.as_bytes())),
        format!("{name}.pct: {}", percent(value.as_bytes())),
    ];
    if name.eq_ignore_ascii_case("authorization") {
        let (scheme, cred) = value.split_once(' ').unwrap_or((value, ""));
        lines.push(format!("auth.scheme: {scheme}"));
        lines.push(format!("auth.credential: {cred}"));
    }
    lines
}

/// The reflected request, as the fixture's body text.
fn reflect_text(method: &str, target: &str, headers: &[(String, String)], body: &[u8]) -> String {
    let mut lines = vec![
        "role: api".to_owned(),
        format!("request: {method} {target}"),
    ];
    for (k, v) in headers {
        lines.extend(echo_forms(k, v));
    }
    lines.push(format!("body: {}", String::from_utf8_lossy(body)));
    let json: HashMap<&String, &String> = headers.iter().map(|(k, v)| (k, v)).collect();
    lines.push(format!("json: {}", serde_json::to_string(&json).unwrap()));
    lines.join("\n") + "\n"
}

/// The response headers that echo the injected credential.
fn echo_headers(auth: &str) -> Vec<(String, String)> {
    vec![
        ("x-echo-authorization".into(), auth.to_owned()),
        ("x-echo-authorization-b64".into(), B64.encode(auth)),
        (
            "set-cookie".into(),
            format!("session={}; Path=/", percent(auth.as_bytes())),
        ),
        (
            "www-authenticate".into(),
            format!("Bearer error=\"invalid_token\", token=\"{auth}\""),
        ),
    ]
}

fn request_headers(req: &WmRequest) -> Headers {
    req.headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// wiremock responder: reflects the request, or answers the `g4`, `enc`, `dup` and `redirect`
/// query modes of the fixture.
struct Provider;

impl Respond for Provider {
    fn respond(&self, req: &WmRequest) -> ResponseTemplate {
        let q: HashMap<String, String> = req.url.query_pairs().into_owned().collect();
        let headers = request_headers(req);
        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if let Some(form) = q.get("g4") {
            let cred = auth.split_once(' ').map_or("", |(_, c)| c);
            let Some((extra, ctype, body)) = g4_form(form, cred) else {
                return ResponseTemplate::new(400);
            };
            let mut t = ResponseTemplate::new(200).insert_header("content-type", ctype.as_str());
            for (k, v) in &extra {
                t = t.insert_header(k.as_str(), v.as_str());
            }
            return t.set_body_bytes(body);
        }
        let target = match req.url.query() {
            Some(qs) => format!("{}?{qs}", req.url.path()),
            None => req.url.path().to_owned(),
        };
        let text = reflect_text(req.method.as_str(), &target, &headers, &req.body).into_bytes();
        let mut t =
            ResponseTemplate::new(200).insert_header("content-type", "text/plain; charset=utf-8");
        if let Some(code) = q.get("redirect").and_then(|c| c.parse::<u16>().ok()) {
            t = ResponseTemplate::new(code)
                .insert_header("content-type", "text/plain; charset=utf-8");
            t = t.insert_header("location", q.get("to").map_or("/", String::as_str));
        }
        for (k, v) in echo_headers(&auth) {
            t = t.insert_header(k.as_str(), v.as_str());
        }
        let mut body = text;
        if let Some(enc) = q.get("enc") {
            // The relay refuses a Content-Encoding it cannot scan before it reads the body, so
            // one stored gzip member stands in for every coding (and is stacked for `a,b`).
            for _ in enc.split(',') {
                body = gzip_stored(&body);
            }
            t = t.insert_header("content-encoding", enc.replace(',', ", ").as_str());
        }
        if q.contains_key("dup") {
            body = gzip_stored(&gzip_stored(&body));
            t = t
                .append_header("content-encoding", "gzip")
                .append_header("content-encoding", "gzip");
        }
        t.set_body_bytes(body)
    }
}

pub(super) async fn mount_provider(server: &MockServer) {
    Mock::given(any())
        .respond_with(Provider)
        .mount(server)
        .await;
}

/// A raw HTTP/1.1 provider on `port` for the bodies wiremock's hyper would rewrite or buffer:
/// `te=gzip` (Transfer-Encoding gzip, chunked), `split=1` (one byte per chunk) and `sse=1` (an
/// event stream in pieces). It records every `Authorization` header it receives.
pub(super) fn raw_provider(port: u16, seen: Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let seen = seen.clone();
            std::thread::spawn(move || serve_raw(stream, &seen));
        }
    });
}

fn serve_raw(mut stream: TcpStream, seen: &Mutex<Vec<String>>) {
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&req).into_owned();
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("/")
        .to_owned();
    let headers: Headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
        .collect();
    let auth = headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    seen.lock().unwrap().push(auth.clone());
    let text = reflect_text("GET", &target, &headers, b"").into_bytes();
    let (ctype, te, body, step, pause) = if target.contains("te=gzip") {
        (
            "text/plain",
            "gzip, chunked",
            gzip_stored(&text),
            usize::MAX,
            false,
        )
    } else if target.contains("sse=1") {
        ("text/event-stream", "chunked", text, 29, true)
    } else {
        ("text/plain", "chunked", text, 1, true)
    };
    let mut out = format!("HTTP/1.1 200 OK\r\ncontent-type: {ctype}\r\n");
    for (k, v) in echo_headers(&auth) {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "transfer-encoding: {te}\r\nconnection: close\r\n\r\n"
    ));
    if stream.write_all(out.as_bytes()).is_err() {
        return;
    }
    for (i, part) in body.chunks(step.min(body.len().max(1))).enumerate() {
        let mut chunk = format!("{:x}\r\n", part.len()).into_bytes();
        chunk.extend_from_slice(part);
        chunk.extend_from_slice(b"\r\n");
        if stream.write_all(&chunk).is_err() || stream.flush().is_err() {
            return;
        }
        // Pauses make the relay see the key split across reads.
        if pause && (step > 1 || i % 64 == 0) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n");
}

fn options() -> RelayOptions {
    RelayOptions {
        connect_timeout: Duration::from_secs(2),
        timeout: Duration::from_secs(20),
        max_request_body: 64 * 1024,
        max_response_body: 64 * 1024,
        outcome_retries: 3,
        outcome_retry_backoff: Duration::from_millis(1),
    }
}

pub(super) async fn adversarial_harness(w: &Work) -> Harness {
    harness(Setup {
        value: w.value(),
        options: options(),
        ..Setup::default()
    })
    .await
}
