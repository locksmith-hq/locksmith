//! The two mail transports against real stand-ins: Mailpit for SMTP, Floci for SQS (never real
//! AWS). Needs Docker. All credentials here are fakes.

use std::time::{Duration, SystemTime};

use ls_control_plane::notify::email;
use ls_control_plane::notify::mailer::{
    MailError, Mailer, OutboundMail, QueueConfig, QueueMailer, SmtpConfig, SmtpMailer,
};
use ls_control_plane::notify::{ActorType, Kind, Payload, PayloadActor};
use ls_proxy::aws::{Credentials, sigv4};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use testcontainers::core::IntoContainerPort;
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use zeroize::Zeroizing;

const KEY: &str = "0193a2b0-0000-7000-8000-000000000001";

fn mail() -> OutboundMail {
    let payload = Payload {
        kind: Kind::AgentsPaused,
        actor: Some(PayloadActor {
            kind: ActorType::User,
            id: "u1".into(),
            name: "dana@acme.test".into(),
        }),
        object_name: None,
        count: None,
        occurred_at: "2026-12-03T10:00:00.000Z".into(),
        link: "/access/agents".into(),
    };
    let m = email::render(&payload, "Acme", Some("https://console.example.test"));
    OutboundMail {
        to: "owner@acme.test".into(),
        subject: m.subject,
        html: m.html,
        text: m.text,
        idempotency_key: KEY.into(),
        inline: email::inline_images(),
    }
}

fn http() -> reqwest::Client {
    // The workspace's client builder: it installs the TLS provider reqwest needs.
    ls_http::builder()
        .unwrap()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// Start `image` and wait until `GET <ready>` on `port` answers 2xx.
async fn start(
    name: &str,
    tag: &str,
    ports: &[u16],
    port: u16,
    ready: &str,
) -> (ContainerAsync<GenericImage>, Vec<u16>) {
    let mut image = GenericImage::new(name, tag);
    for p in ports {
        image = image.with_exposed_port(p.tcp());
    }
    let container = image
        .with_startup_timeout(Duration::from_secs(120))
        .start()
        .await
        .unwrap();
    let mut mapped = Vec::new();
    for p in ports {
        mapped.push(container.get_host_port_ipv4(p.tcp()).await.unwrap());
    }
    let at = mapped[ports.iter().position(|p| *p == port).unwrap()];
    let url = format!("http://127.0.0.1:{at}{ready}");
    for _ in 0..240 {
        if http()
            .get(&url)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            return (container, mapped);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("{name} did not become ready");
}

fn smtp(host: &str, port: u16) -> SmtpMailer {
    SmtpMailer::new(&SmtpConfig {
        host: host.into(),
        port,
        from: "Locksmith <alerts@locksmith.test>".into(),
        secure: false,
        user: None,
        password: None,
    })
    .ok()
    .unwrap()
}

#[tokio::test]
async fn smtp_delivers_html_text_and_the_inline_logo_to_mailpit() {
    let (_mailpit, ports) =
        start("axllent/mailpit", "v1.34.0", &[1025, 8025], 8025, "/readyz").await;
    let m = smtp("127.0.0.1", ports[0]);
    assert_eq!(m.kind(), "smtp");
    m.send(&mail()).await.unwrap();

    let base = format!("http://127.0.0.1:{}", ports[1]);
    let get = |path: String| async move {
        let reply = http().get(path).send().await.unwrap();
        serde_json::from_slice::<Value>(&reply.bytes().await.unwrap()).unwrap()
    };
    let list = get(format!("{base}/api/v1/messages")).await;
    let first = &list["messages"][0];
    assert_eq!(first["Subject"], "Action needed: All agents are paused");
    assert_eq!(first["MessageID"], format!("{KEY}@locksmith"));
    assert_eq!(first["To"][0]["Address"], "owner@acme.test");
    let id = first["ID"].as_str().unwrap();
    let msg = get(format!("{base}/api/v1/message/{id}")).await;
    let html = msg["HTML"].as_str().unwrap();
    assert!(html.contains("Open in Locksmith"));
    assert!(html.contains("cid:locksmith-logo-light"));
    // The logo travels with the email: light, dark and Gmail's mono.
    let mut inline: Vec<&str> = msg["Inline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["ContentID"].as_str().unwrap())
        .collect();
    inline.sort_unstable();
    assert_eq!(
        inline,
        [
            "locksmith-logo-dark",
            "locksmith-logo-light",
            "locksmith-logo-mono"
        ]
    );
    assert!(
        msg["Text"]
            .as_str()
            .unwrap()
            .contains("https://console.example.test/#/access/agents")
    );
}

#[tokio::test]
async fn an_unreachable_relay_is_a_retryable_fixed_slug() {
    let sent = smtp("127.0.0.1", 1).send(&mail()).await;
    assert_eq!(sent, Err(MailError::UNREACHABLE));
}

fn keys() -> Credentials {
    Credentials {
        access_key_id: "test".into(),
        secret_access_key: Zeroizing::new("test".into()),
        session_token: None,
    }
}

/// One signed SQS call to Floci (the JSON protocol), as the test's own client.
async fn sqs(base: &str, action: &str, body: Value) -> Value {
    let body = body.to_string();
    let host = base.trim_start_matches("http://").to_owned();
    let headers = vec![
        ("host".to_owned(), host),
        (
            "content-type".to_owned(),
            "application/x-amz-json-1.0".to_owned(),
        ),
        ("x-amz-target".to_owned(), format!("AmazonSQS.{action}")),
    ];
    let amz_date = sigv4::amz_date(SystemTime::now());
    let signed = sigv4::sign(
        &sigv4::Request {
            method: "POST".into(),
            path: "/".into(),
            query: String::new(),
            headers: headers.clone(),
            payload_hash: Sha256::digest(body.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        },
        &keys(),
        &sigv4::Scope {
            date: amz_date[..8].to_owned(),
            region: "us-east-1".into(),
            service: "sqs".into(),
        },
        &amz_date,
        &[],
    );
    let mut request = http().post(format!("{base}/")).body(body);
    for (name, value) in headers.iter().skip(1) {
        request = request.header(name.as_str(), value.as_str());
    }
    for (name, value) in &signed.headers {
        request = request.header(*name, value.as_str());
    }
    let reply = request.send().await.unwrap();
    assert!(reply.status().is_success(), "{action}: {}", reply.status());
    serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap()
}

fn queue(url: &str) -> QueueMailer {
    QueueMailer::new(&QueueConfig {
        queue_url: url.into(),
        region: Some("us-east-1".into()),
        access_key_id: "test".into(),
        secret_access_key: SecretString::from("test".to_owned()),
        session_token: None,
    })
    .ok()
    .unwrap()
}

#[tokio::test]
async fn the_queue_mailer_puts_one_message_with_the_rendered_email_on_the_queue() {
    let (_floci, ports) = start("floci/floci", "2.5.0", &[4566], 4566, "/_floci/health").await;
    let base = format!("http://127.0.0.1:{}", ports[0]);
    let made = sqs(&base, "CreateQueue", json!({ "QueueName": "mail" })).await;
    // Floci names its own host in the URL; the queue is reached through the mapped port.
    let path = made["QueueUrl"]
        .as_str()
        .unwrap()
        .rsplitn(3, '/')
        .collect::<Vec<_>>();
    let url = format!("{base}/{}/{}", path[1], path[0]);

    let m = queue(&url);
    assert_eq!(m.kind(), "queue");
    m.send(&mail()).await.unwrap();

    let got = sqs(
        &base,
        "ReceiveMessage",
        json!({ "QueueUrl": url, "WaitTimeSeconds": 2, "MaxNumberOfMessages": 10 }),
    )
    .await;
    let messages = got["Messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    let body: Value = serde_json::from_str(messages[0]["Body"].as_str().unwrap()).unwrap();
    assert_eq!(body["v"], 1);
    assert_eq!(body["to"], "owner@acme.test");
    assert_eq!(body["subject"], "Action needed: All agents are paused");
    assert_eq!(body["idempotency_key"], KEY);
    assert!(
        body["html"]
            .as_str()
            .unwrap()
            .contains("All agents are paused")
    );
    assert!(
        body["text"]
            .as_str()
            .unwrap()
            .contains("https://console.example.test/#/access/agents")
    );
    let inline = body["inline"].as_array().unwrap();
    assert_eq!(
        inline.iter().map(|i| &i["content_id"]).collect::<Vec<_>>(),
        [
            "locksmith-logo-light",
            "locksmith-logo-dark",
            "locksmith-logo-mono"
        ]
    );
    assert_eq!(inline[0]["content_type"], "image/png");
    assert!(inline[0]["content"].as_str().unwrap().starts_with("iVBOR"));
    assert_eq!(inline[0]["filename"], "locksmith-light.png");
}

#[tokio::test]
async fn a_queue_that_cannot_be_reached_is_a_retryable_fixed_slug() {
    let sent = queue("http://127.0.0.1:1/1/mail").send(&mail()).await;
    assert_eq!(sent, Err(MailError::UNREACHABLE));
}
