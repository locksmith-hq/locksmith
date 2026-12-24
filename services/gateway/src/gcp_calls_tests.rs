use super::*;

fn binding() -> GcpBinding {
    GcpBinding {
        secret_id: Uuid::from_u128(3),
        provider: "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith"
            .into(),
        service_account: Some("reports@acme-prod.iam.gserviceaccount.com".into()),
        vend: false,
        workspace: "org_1".into(),
        subject: "sec_1".into(),
    }
}

#[test]
fn a_binding_names_one_provider_and_a_service_account() {
    assert_eq!(binding().validate(), Ok(()));
    let direct = GcpBinding {
        service_account: None,
        ..binding()
    };
    assert_eq!(direct.validate(), Ok(()));
    for provider in [
        "",
        "projects/acme/locations/global/workloadIdentityPools/agents/providers/locksmith",
        "projects/123/locations/global/workloadIdentityPools/agents",
        "projects/123/locations/eu/workloadIdentityPools/agents/providers/locksmith",
        "projects/123/locations/global/workloadIdentityPools/a?b/providers/locksmith",
        "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/a/providers/b",
    ] {
        let b = GcpBinding {
            provider: provider.into(),
            ..binding()
        };
        assert_eq!(b.validate(), Err("gcp_binding.provider"), "{provider}");
    }
    for account in [
        "",
        "reports",
        "me@example.com",
        "@acme.iam.gserviceaccount.com",
        "a/b@acme.iam.gserviceaccount.com",
        "a:b@acme.iam.gserviceaccount.com",
    ] {
        let b = GcpBinding {
            service_account: Some(account.into()),
            ..binding()
        };
        assert_eq!(
            b.validate(),
            Err("gcp_binding.service_account"),
            "{account}"
        );
    }
    for (workspace, subject, field) in [
        ("", "sec_1", "gcp_binding.workspace"),
        ("org_1", "", "gcp_binding.subject"),
    ] {
        let b = GcpBinding {
            vend: false,
            workspace: workspace.into(),
            subject: subject.into(),
            ..binding()
        };
        assert_eq!(b.validate(), Err(field));
    }
}

fn why(method: &str, url: &str) -> Option<Refusal> {
    refused(
        &method.parse().unwrap(),
        &Url::parse(url).unwrap(),
        &HeaderMap::new(),
    )
}

#[test]
fn a_token_goes_only_to_google_s_apis() {
    for url in [
        "https://storage.googleapis.com/storage/v1/b/x/o",
        "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances",
        "https://europe-west1-aiplatform.googleapis.com/v1/projects/p",
        "https://my-bucket.storage.googleapis.com/report.csv",
        "https://acme-sts.storage.googleapis.com/report.csv",
        "https://storage-office.p.googleapis.com/storage/v1/b/x/o",
        // Words of the refused names where they mean something else.
        "https://firestore.googleapis.com/v1/projects/p/keys",
        "https://storage.googleapis.com/b/batch/keys",
        "https://batch.googleapis.com/v1/projects/p/locations/l/jobs",
    ] {
        assert_eq!(why("GET", url), None, "{url}");
        assert_eq!(why("POST", url), None, "{url}");
    }
    for url in [
        "http://storage.googleapis.com/",
        "https://storage.googleapis.com:8443/",
        "https://googleapis.com/",
        "https://storage.googleapis.com.example.com/",
        "https://notgoogleapis.com/",
        "https://example.com/storage.googleapis.com",
        "https://storage.googleapis.com@example.com/",
    ] {
        assert_eq!(why("GET", url), Some(Refusal::Address), "{url}");
    }
}

#[test]
fn a_call_that_answers_a_credential_is_refused() {
    let account = "projects/p/serviceAccounts/a@p.iam.gserviceaccount.com";
    for (method, url) in [
        (
            "POST",
            format!("https://iamcredentials.googleapis.com/v1/{account}:generateAccessToken"),
        ),
        (
            "POST",
            "https://iamcredentials.mtls.googleapis.com/v1/x".into(),
        ),
        ("POST", "https://sts.googleapis.com/v1/token".into()),
        (
            "POST",
            "https://us-east1-sts.googleapis.com/v1/token".into(),
        ),
        (
            "POST",
            "https://sts.us-east1.rep.googleapis.com/v1/token".into(),
        ),
        // A private endpoint's address in the customer's own network.
        (
            "POST",
            format!("https://iamcredentials-office.p.googleapis.com/v1/{account}:signBlob"),
        ),
        (
            "POST",
            format!("https://www.googleapis.com/v1/{account}:generateIdToken"),
        ),
        ("GET", "https://oauth2.googleapis.com/tokeninfo".into()),
        (
            "GET",
            "https://apikeys.googleapis.com/v2/projects/p/locations/global/keys/k/keyString".into(),
        ),
        (
            "POST",
            format!("https://iam.googleapis.com/v1/{account}/keys"),
        ),
        (
            "POST",
            format!("https://iam.googleapis.com/v1/{account}/%6Beys"),
        ),
        (
            "POST",
            format!("https://IAM.googleapis.com/v1/{account}/keys:upload"),
        ),
        (
            "POST",
            format!("https://iam.googleapis.com/v1/{account}:signJwt"),
        ),
        (
            "POST",
            format!("https://iam.googleapis.com/v1/{account}%3AsignBlob"),
        ),
        (
            "POST",
            "https://storage.googleapis.com/storage/v1/projects/p/hmacKeys".into(),
        ),
        (
            "POST",
            "https://www.googleapis.com/storage/v1/projects/p/hmacKeys".into(),
        ),
        (
            "POST",
            "https://storage.googleapis.com/?Action=CreateAccessKey&UserName=a".into(),
        ),
    ] {
        assert_eq!(
            why(method, &url),
            Some(Refusal::Credential),
            "{method} {url}"
        );
    }
    // Reading which keys there are answers none of them.
    let list = format!("https://iam.googleapis.com/v1/{account}/keys");
    assert_eq!(why("GET", &list), None);
}

#[test]
fn a_call_that_hides_others_is_refused() {
    for url in [
        "https://www.googleapis.com/batch/drive/v3",
        "https://storage.googleapis.com/batch/storage/v1",
        "https://compute.googleapis.com/%62atch",
        "https://compute.googleapis.com//batch/compute/v1",
    ] {
        assert_eq!(why("POST", url), Some(Refusal::Batch), "{url}");
    }
    // The same methods by their RPC names.
    for url in [
        "https://iam.googleapis.com/$rpc/google.iam.admin.v1.IAM/SignJwt",
        "https://iam.googleapis.com/%24rpc/google.iam.admin.v1.IAM/SignBlob",
        "https://iam.googleapis.com/google.iam.admin.v1.IAM/SignJwt",
        "https://storage.googleapis.com/$rpc/google.storage.v2.Storage/DeleteBucket",
    ] {
        assert_eq!(why("POST", url), Some(Refusal::Rpc), "{url}");
    }
    let mut headers = HeaderMap::new();
    headers.insert("x-http-method-override", "DELETE".parse().unwrap());
    let url = Url::parse("https://storage.googleapis.com/storage/v1/b/x").unwrap();
    assert_eq!(refused(&Method::GET, &url, &headers), Some(Refusal::Method));
}
