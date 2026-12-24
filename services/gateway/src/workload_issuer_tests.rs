use aws_lc_rs::signature::UnparsedPublicKey;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt as _;

use super::*;

/// A new P-256 key: its private and public PEM.
fn key_pem() -> (Zeroizing<String>, String) {
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    (Zeroizing::new(pair.serialize_pem()), pair.public_key_pem())
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// An issuer with a new key at `https://gateway.example`.
pub(crate) fn issuer() -> Issuer {
    Issuer::from_settings(
        Some(key_pem().0),
        None,
        Some(&url("https://gateway.example")),
    )
    .unwrap()
    .unwrap()
}

async fn read(issuer: &Arc<Issuer>, path: &str) -> (StatusCode, Value) {
    let r = router(issuer.clone())
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = r.status();
    let body = axum::body::to_bytes(r.into_body(), 64 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

pub(crate) fn part(token: &str, n: usize) -> Value {
    let raw = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(n).unwrap())
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test]
async fn a_token_is_checked_with_the_files_its_issuer_serves() {
    let issuer = Arc::new(issuer());
    let token = issuer
        .token(
            "org_7Hq2Lm",
            "sec_9Zk4",
            "https://iam.googleapis.com/x",
            1_000,
        )
        .unwrap();
    let claims = part(&token, 1);
    assert_eq!(
        claims,
        json!({
            "iss": "https://gateway.example/v1/workload/org_7Hq2Lm", "sub": "sec_9Zk4",
            "aud": "https://iam.googleapis.com/x", "iat": 1_000, "exp": 1_300,
        })
    );

    // As Google does: the metadata under the issuer's address, then the key the token names.
    let path = |u: &str| url(u).path().to_owned();
    let iss = claims["iss"].as_str().unwrap();
    let (_, about) = read(
        &issuer,
        &format!("{}/.well-known/openid-configuration", path(iss)),
    )
    .await;
    assert_eq!(about["issuer"], iss);
    let (_, jwks) = read(&issuer, &path(about["jwks_uri"].as_str().unwrap())).await;
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(part(&token, 0)["kid"], keys[0]["kid"]);
    assert!(keys[0].get("d").is_none(), "no private part is served");
    let mut point = vec![4];
    for c in ["x", "y"] {
        point.extend(
            URL_SAFE_NO_PAD
                .decode(keys[0][c].as_str().unwrap())
                .unwrap(),
        );
    }
    let (signed, signature) = token.rsplit_once('.').unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();
}

#[tokio::test]
async fn an_address_that_is_no_workspace_has_no_issuer() {
    let issuer = Arc::new(issuer());
    for id in ["sec_9Zk4", "org_", "org_a.b", "org_a%2Fb"] {
        for file in [".well-known/openid-configuration", "jwks.json"] {
            let (status, _) = read(&issuer, &format!("/v1/workload/{id}/{file}")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{id}");
        }
    }
    for (workspace, subject, audience) in [
        ("org_a/b", "sec_1", "x"),
        ("org_a", "", "x"),
        ("org_a", "sec_1", ""),
    ] {
        assert!(issuer.token(workspace, subject, audience, 0).is_err());
    }
}

#[tokio::test]
async fn a_key_being_replaced_is_listed_with_the_new_one() {
    let (old, old_public) = key_pem();
    let (new, new_public) = key_pem();
    let at = url("https://gateway.example/");
    let make = |key: &Zeroizing<String>, other: &str| {
        Arc::new(
            Issuer::from_settings(Some(key.clone()), Some(other), Some(&at))
                .unwrap()
                .unwrap(),
        )
    };
    let ids = async |i: &Arc<Issuer>| {
        let (_, jwks) = read(i, "/v1/workload/org_a/jwks.json").await;
        let mut ids: Vec<String> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };
    // Its own key named again is listed once.
    let before = make(&old, &format!("{new_public}\n{old_public}"));
    let after = make(&new, &old_public);
    assert_eq!(ids(&before).await.len(), 2);
    assert_eq!(ids(&before).await, ids(&after).await);
    assert_ne!(before.kid, after.kid);
}

#[test]
fn a_wrong_setting_stops_the_start_and_no_key_means_no_issuer() {
    let (key, public) = key_pem();
    let https = url("https://gateway.example");
    let make = |key: Option<&str>, other: Option<&str>, at: Option<&Url>| {
        Issuer::from_settings(key.map(|k| Zeroizing::new(k.to_owned())), other, at)
            .map(|i| i.is_some())
    };
    assert_eq!(make(None, None, None), Ok(false));
    assert_eq!(make(Some(&key), None, Some(&https)), Ok(true));
    let one_line = key.replace('\n', "\\n");
    assert_eq!(make(Some(&one_line), None, Some(&https)), Ok(true));
    assert_eq!(make(Some(&key), None, None), Err(BadIssuer::PublicUrl));
    assert_eq!(
        make(Some(&key), None, Some(&url("http://gateway.example"))),
        Err(BadIssuer::PublicUrl)
    );
    let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    for bad in ["nonsense", public.as_str(), &p384.serialize_pem()] {
        assert_eq!(make(Some(bad), None, Some(&https)), Err(BadIssuer::Key));
    }
    // A private key put among the public ones is refused, never listed.
    for bad in ["nonsense", key.as_str(), &p384.public_key_pem()] {
        assert_eq!(
            make(Some(&key), Some(bad), Some(&https)),
            Err(BadIssuer::OtherKeys)
        );
    }
}
