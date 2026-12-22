//! `AwsKms` against an in-process fake of the AWS KMS JSON API (wiremock). The fake encrypts for
//! real (AES-256-GCM, with the encryption context and key id as AAD), requires a SigV4
//! `Authorization` for the test access key and a session token, and refuses a Decrypt whose
//! `KeyId` or encryption context differs from the Encrypt, as KMS does.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{
    AwsCredentials, AwsKms, BaoToken, Binding, DataKey, Header, KeyWrapper, OpenBaoTransit,
    Purpose, SecretBytes, WrapError, WrapKeyId, WrappedDek, open_version, seal_version,
};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const KEY_ARN: &str = "arn:aws:kms:us-east-1:111122223333:key/00000000-0000-0000-0000-000000000001";
// Test-only fake credentials (not real).
const ACCESS_KEY: &str = "AKIDTESTONLY";
const SECRET_KEY: &str = "fake-secret-access-key-for-tests";
const SESSION: &str = "fake-session-token";
const FAKE_KMS_KEY: [u8; 32] = [0x5a; 32];

struct FakeKms;

fn kms_err(kind: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({ "__type": kind, "message": "fake" }))
}

fn aad(body: &Value) -> Vec<u8> {
    let mut a = body["KeyId"].as_str().unwrap_or("").as_bytes().to_vec();
    a.push(0);
    a.extend_from_slice(body["EncryptionContext"].to_string().as_bytes());
    a
}

impl Respond for FakeKms {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let h = |n: &str| {
            req.headers
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        let auth = h("authorization");
        let signed_ok = auth.starts_with(&format!(
            "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/"
        )) && auth.contains("/us-east-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature=")
            && h("x-amz-security-token") == SESSION
            && h("x-amz-date").len() == 16;
        if !signed_ok {
            return kms_err("UnrecognizedClientException");
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        if body["KeyId"] != KEY_ARN {
            return kms_err("AccessDeniedException");
        }
        let gcm = aes_gcm::Aes256Gcm::new((&FAKE_KMS_KEY).into());
        match h("x-amz-target") {
            "TrentService.Encrypt" => {
                let pt = B64.decode(body["Plaintext"].as_str().unwrap()).unwrap();
                let mut nonce = [0u8; 12];
                getrandom::fill(&mut nonce).unwrap();
                let ct = gcm
                    .encrypt(
                        &nonce.into(),
                        Payload {
                            msg: &pt,
                            aad: &aad(&body),
                        },
                    )
                    .unwrap();
                // Real blobs are about 180 bytes; pad so the stored length is not the v1 80.
                let mut blob = vec![0x01; 100];
                blob.extend_from_slice(&nonce);
                blob.extend_from_slice(&ct);
                ResponseTemplate::new(200).set_body_json(json!({
                    "CiphertextBlob": B64.encode(&blob), "KeyId": KEY_ARN,
                    "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                }))
            }
            "TrentService.Decrypt" => {
                let blob = B64
                    .decode(body["CiphertextBlob"].as_str().unwrap())
                    .unwrap();
                if blob.len() < 100 + 12 + 16 {
                    return kms_err("InvalidCiphertextException");
                }
                let nonce = &blob[100..112];
                match gcm.decrypt(
                    &aes_gcm::Nonce::try_from(nonce).unwrap(),
                    Payload {
                        msg: &blob[112..],
                        aad: &aad(&body),
                    },
                ) {
                    Ok(pt) => ResponseTemplate::new(200).set_body_json(json!({
                        "Plaintext": B64.encode(pt), "KeyId": KEY_ARN,
                    })),
                    Err(_) => kms_err("InvalidCiphertextException"),
                }
            }
            _ => kms_err("UnknownOperationException"),
        }
    }
}

async fn server() -> MockServer {
    let s = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(header("content-type", "application/x-amz-json-1.1"))
        .respond_with(FakeKms)
        .mount(&s)
        .await;
    s
}

fn client() -> reqwest::Client {
    ls_http::builder().unwrap().build().unwrap()
}

fn creds() -> AwsCredentials {
    AwsCredentials::new(ACCESS_KEY.into(), SECRET_KEY.into(), Some(SESSION.into())).unwrap()
}

fn kms(s: &MockServer, kms_key: &str) -> AwsKms {
    AwsKms::with_client(
        client(),
        &format!("{}/", s.uri()),
        "us-east-1",
        kms_key,
        WrapKeyId::new("aws-dev", 1).unwrap(),
        creds(),
    )
    .unwrap()
}

fn binding(version: u32) -> Binding {
    Binding {
        org_id: [1; 16],
        secret_id: [2; 16],
        version,
        purpose: Purpose::SecretPayload,
    }
}

fn wrap_binding(version: u32) -> Binding {
    Binding {
        purpose: Purpose::DekWrap,
        ..binding(version)
    }
}

#[tokio::test]
async fn wrap_then_unwrap_opens_the_version() {
    let s = server().await;
    let sealed = seal_version(&binding(1), &SecretBytes::new(b"s3cr3t value".to_vec())).unwrap();
    let wrapped = kms(&s, KEY_ARN)
        .wrap(sealed.dek(), &wrap_binding(1))
        .await
        .unwrap();

    // Stored form: the alg 2 header, then the KMS blob (not the v1 80 bytes).
    assert!(wrapped.is_aws_kms());
    assert_eq!(wrapped.key_id().to_string(), "aws-dev:v1");
    assert_eq!(wrapped.as_bytes()[3], 2);
    assert_ne!(wrapped.as_bytes().len(), 80);
    // A wrap is never a payload header.
    assert!(Header::parse(wrapped.as_bytes()).is_err());

    let stored = WrappedDek::from_bytes(wrapped.into_bytes()).unwrap();
    let key = kms(&s, KEY_ARN)
        .unwrap(&stored, &wrap_binding(1))
        .await
        .unwrap();
    assert!(key.expose() == sealed.dek().expose(), "DEK mismatch");

    let blob = sealed.ciphertext();
    let dek = DataKey::from_parts(Header::parse(blob).unwrap().key_id, key);
    assert!(open_version(&dek, &binding(1), blob).unwrap().expose() == b"s3cr3t value");
}

#[tokio::test]
async fn unwrap_under_another_binding_or_key_fails() {
    let s = server().await;
    let sealed = seal_version(&binding(1), &SecretBytes::new(b"x".to_vec())).unwrap();
    let wrapped = kms(&s, KEY_ARN)
        .wrap(sealed.dek(), &wrap_binding(1))
        .await
        .unwrap();
    let other = Binding {
        secret_id: [9; 16],
        ..wrap_binding(1)
    };
    assert_eq!(
        kms(&s, KEY_ARN).unwrap(&wrapped, &other).await.err(),
        Some(WrapError::Rejected { status: 400 })
    );
    assert_eq!(
        kms(&s, KEY_ARN)
            .unwrap(&wrapped, &wrap_binding(2))
            .await
            .err(),
        Some(WrapError::Rejected { status: 400 })
    );
    // Another KMS key: refused by KMS (here, access denied).
    let elsewhere = "arn:aws:kms:us-east-1:111122223333:key/other";
    assert_eq!(
        kms(&s, elsewhere)
            .unwrap(&wrapped, &wrap_binding(1))
            .await
            .err(),
        Some(WrapError::Denied)
    );
    // A payload binding is refused before any call.
    assert_eq!(
        kms(&s, KEY_ARN).unwrap(&wrapped, &binding(1)).await.err(),
        Some(WrapError::Purpose)
    );
}

#[tokio::test]
async fn wraps_of_the_other_kind_are_refused_without_a_call() {
    let s = server().await;
    let sealed = seal_version(&binding(1), &SecretBytes::new(b"x".to_vec())).unwrap();
    let aws = kms(&s, KEY_ARN)
        .wrap(sealed.dek(), &wrap_binding(1))
        .await
        .unwrap();
    // OpenBao does not try to unwrap an AWS KMS blob (its address is unreachable on purpose).
    let bao = OpenBaoTransit::new(
        "http://127.0.0.1:9",
        WrapKeyId::new("aws-dev", 1).unwrap(),
        BaoToken::new("fake".into()),
    )
    .unwrap();
    assert_eq!(
        bao.unwrap(&aws, &wrap_binding(1)).await.err(),
        Some(WrapError::KeyMismatch)
    );
    // And AwsKms refuses an 80-byte transit wrap.
    let mut v1 = Header::v1(WrapKeyId::new("aws-dev", 1).unwrap().to_key_id())
        .encode()
        .to_vec();
    v1.extend_from_slice(&[0u8; 60]);
    let v1 = WrappedDek::from_bytes(v1).unwrap();
    assert_eq!(
        kms(&s, KEY_ARN).unwrap(&v1, &wrap_binding(1)).await.err(),
        Some(WrapError::KeyMismatch)
    );
    assert_eq!(s.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn bad_credentials_are_denied() {
    let s = server().await;
    let k = AwsKms::with_client(
        client(),
        &format!("{}/", s.uri()),
        "us-east-1",
        KEY_ARN,
        WrapKeyId::new("aws-dev", 1).unwrap(),
        AwsCredentials::new("AKIDOTHER".into(), SECRET_KEY.into(), Some(SESSION.into())).unwrap(),
    )
    .unwrap();
    let sealed = seal_version(&binding(1), &SecretBytes::new(b"x".to_vec())).unwrap();
    assert_eq!(
        k.wrap(sealed.dek(), &wrap_binding(1)).await.err(),
        Some(WrapError::Denied)
    );
}

#[test]
fn credentials_never_appear_in_debug_and_config_is_checked() {
    let k = AwsKms::new(
        "us-east-1",
        KEY_ARN,
        WrapKeyId::new("aws-dev", 1).unwrap(),
        creds(),
    )
    .unwrap();
    let d = format!("{k:?}");
    assert!(d.contains("https://kms.us-east-1.api.aws/") && d.contains(KEY_ARN));
    assert!(!d.contains(SECRET_KEY) && !d.contains(SESSION) && !d.contains(ACCESS_KEY));
    let key = || WrapKeyId::new("aws-dev", 1).unwrap();
    assert!(AwsKms::new("US East", KEY_ARN, key(), creds()).is_err());
    assert!(AwsKms::new("us-east-1", "", key(), creds()).is_err());
    let c = client;
    assert!(
        AwsKms::with_client(
            c(),
            "https://u:p@kms.example/",
            "us-east-1",
            KEY_ARN,
            key(),
            creds()
        )
        .is_err()
    );
    assert!(
        AwsKms::with_client(
            c(),
            "https://kms.example/path",
            "us-east-1",
            KEY_ARN,
            key(),
            creds()
        )
        .is_err()
    );
    assert!(AwsCredentials::new(String::new(), "s".into(), None).is_err());
    assert!(AwsCredentials::new("a".into(), "s\n".into(), None).is_err());
}
