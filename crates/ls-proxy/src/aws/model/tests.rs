use super::*;

fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn call(
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (Option<String>, String) {
    let c = resolve(
        service,
        "us-east-1",
        method,
        path,
        query,
        &h(headers),
        body.as_bytes(),
    );
    (c.action, c.resource)
}

fn some(a: &str, r: &str) -> (Option<String>, String) {
    (Some(a.to_owned()), r.to_owned())
}

const FORM: (&str, &str) = (
    "Content-Type",
    "application/x-www-form-urlencoded; charset=utf-8",
);

#[test]
fn a_call_is_signed_for_the_service_and_region_of_an_aws_address_only() {
    let scope = |h: &str| signing_scope(h);
    let is = |h: &str, service: &str, region: &str| {
        assert_eq!(scope(h), Some((service.into(), region.into())), "{h}");
    };
    is("dynamodb.eu-west-1.amazonaws.com", "dynamodb", "eu-west-1");
    is("api.ecr.us-west-2.amazonaws.com", "ecr", "us-west-2");
    is(
        "monitoring.ap-southeast-2.amazonaws.com",
        "monitoring",
        "ap-southeast-2",
    );
    is(
        "bedrock-runtime.us-east-1.amazonaws.com",
        "bedrock",
        "us-east-1",
    );
    is("sqs.us-gov-west-1.amazonaws.com", "sqs", "us-gov-west-1");
    is(
        "dynamodb.cn-north-1.amazonaws.com.cn",
        "dynamodb",
        "cn-north-1",
    );
    is("s3.eu-west-1.amazonaws.com", "s3", "eu-west-1");
    is("app-bucket.s3.eu-west-1.amazonaws.com", "s3", "eu-west-1");
    is("app-bucket.s3.amazonaws.com", "s3", "us-east-1");
    is("iam.amazonaws.com", "iam", "us-east-1");
    is("sts.amazonaws.com", "sts", "us-east-1");
    for refused in [
        "example.com",
        "amazonaws.com",
        "dynamodb.us-east-1.amazonaws.com.evil.example",
        "dynamodb.us-east-1.evilamazonaws.com",
        // Machines, load balancers, APIs and databases that customers run.
        "ec2-203-0-113-7.compute-1.amazonaws.com",
        "ec2-203-0-113-7.eu-west-1.compute.amazonaws.com",
        "mine-1234.us-east-1.elb.amazonaws.com",
        "abc123.execute-api.us-east-1.amazonaws.com",
        "my-cache.abc123.us-east-1.cache.amazonaws.com",
        "my-table.dynamodb.us-east-1.amazonaws.com",
        // The wrong partition's suffix, an unknown global name, and no service.
        "dynamodb.cn-north-1.amazonaws.com",
        "dynamodb.us-east-1.amazonaws.com.cn",
        "compute-1.amazonaws.com",
        ".us-east-1.amazonaws.com",
    ] {
        assert_eq!(scope(refused), None, "{refused}");
    }
}

#[test]
fn s3_rest_xml() {
    let host = [("Host", "127.0.0.1:9000")];
    assert_eq!(
        call(
            "s3",
            "GET",
            "/app-bucket",
            "list-type=2&prefix=&delimiter=%2F",
            &host,
            ""
        ),
        some("s3:ListBucket", "arn:aws:s3:::app-bucket")
    );
    assert_eq!(
        call("s3", "GET", "/", "", &host, ""),
        some("s3:ListAllMyBuckets", "*")
    );
    assert_eq!(
        call(
            "s3",
            "PUT",
            "/app-bucket/dir/my%20file.txt",
            "",
            &host,
            "data"
        ),
        some("s3:PutObject", "arn:aws:s3:::app-bucket/dir/my file.txt")
    );
    assert_eq!(
        call("s3", "DELETE", "/app-bucket/x", "", &host, ""),
        some("s3:DeleteObject", "arn:aws:s3:::app-bucket/x")
    );
    assert_eq!(
        call("s3", "HEAD", "/app-bucket/x", "", &host, ""),
        some("s3:GetObject", "arn:aws:s3:::app-bucket/x")
    );
    assert_eq!(
        call("s3", "HEAD", "/app-bucket", "", &host, ""),
        some("s3:ListBucket", "arn:aws:s3:::app-bucket")
    );
    assert_eq!(
        call("s3", "GET", "/app-bucket", "location", &host, ""),
        some("s3:GetBucketLocation", "arn:aws:s3:::app-bucket")
    );
    assert_eq!(
        call("s3", "GET", "/app-bucket/k", "acl", &host, ""),
        some("s3:GetObjectAcl", "arn:aws:s3:::app-bucket/k")
    );
    assert_eq!(
        call("s3", "POST", "/app-bucket/k", "uploads", &host, ""),
        some("s3:PutObject", "arn:aws:s3:::app-bucket/k")
    );
    assert_eq!(
        call(
            "s3",
            "PUT",
            "/app-bucket/k",
            "partNumber=1&uploadId=abc",
            &host,
            ""
        ),
        some("s3:PutObject", "arn:aws:s3:::app-bucket/k")
    );
    assert_eq!(
        call("s3", "GET", "/app-bucket/k", "uploadId=abc", &host, ""),
        some("s3:ListMultipartUploadParts", "arn:aws:s3:::app-bucket/k")
    );
    assert_eq!(
        call("s3", "POST", "/app-bucket", "delete", &host, "<Delete/>"),
        some("s3:DeleteObject", "arn:aws:s3:::app-bucket/*")
    );
    assert_eq!(
        call("s3", "GET", "/app-bucket", "lifecycle", &host, ""),
        some("s3:GetLifecycleConfiguration", "arn:aws:s3:::app-bucket")
    );
    // Virtual-hosted style.
    let vhost = [("host", "app-bucket.s3.us-east-1.amazonaws.com")];
    assert_eq!(
        call("s3", "GET", "/a/b", "", &vhost, ""),
        some("s3:GetObject", "arn:aws:s3:::app-bucket/a/b")
    );
    assert_eq!(
        call("s3", "GET", "/", "list-type=2", &vhost, ""),
        some("s3:ListBucket", "arn:aws:s3:::app-bucket")
    );
    // Methods with no operation are unknown.
    assert_eq!(
        call("s3", "PATCH", "/b/k", "", &host, ""),
        (None, "*".to_owned())
    );
}

#[test]
fn s3_copy_needs_header() {
    let hs = [("x-amz-copy-source", "/src/k")];
    assert_eq!(
        call("s3", "PUT", "/dst/k", "", &hs, ""),
        some("s3:PutObject", "arn:aws:s3:::dst/k")
    );
}

#[test]
fn s3_identical_routes_share_an_action() {
    let s3 = &table().services["s3"];
    let mut routes: BTreeMap<(&str, &str, &Vec<String>), BTreeSet<String>> = BTreeMap::new();
    for (op, rest) in &s3.ops {
        let rest = rest.as_ref().expect("s3 is rest");
        routes
            .entry((&rest.m, &rest.u, &rest.h))
            .or_default()
            .insert(iam_action("s3", s3, op));
    }
    for (route, actions) in routes {
        assert_eq!(actions.len(), 1, "{route:?} -> {actions:?}");
    }
}

#[test]
fn dynamodb_json() {
    let hs = [
        ("X-Amz-Target", "DynamoDB_20120810.GetItem"),
        ("Content-Type", "application/x-amz-json-1.0"),
    ];
    let body = r#"{"TableName":"users","Key":{"id":{"S":"1"}}}"#;
    assert_eq!(
        call("dynamodb", "POST", "/", "", &hs, body),
        some(
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:*:table/users"
        )
    );
    let bad = [("X-Amz-Target", "Other_20120810.GetItem")];
    assert_eq!(call("dynamodb", "POST", "/", "", &bad, body).0, None);
    let unknown = [("X-Amz-Target", "DynamoDB_20120810.Explode")];
    assert_eq!(call("dynamodb", "POST", "/", "", &unknown, body).0, None);
    // Action params are not how DynamoDB routes; ignored.
    assert_eq!(
        call("dynamodb", "POST", "/", "Action=GetItem", &[], "").0,
        None
    );
}

#[test]
fn sqs_query_and_json() {
    let body = "Action=SendMessage&Version=2012-11-05&QueueUrl=https%3A%2F%2Fsqs.us-east-1.amazonaws.com%2F123456789012%2Fjobs&MessageBody=hi";
    assert_eq!(
        call("sqs", "POST", "/", "", &[FORM], body),
        some("sqs:SendMessage", "arn:aws:sqs:us-east-1:123456789012:jobs")
    );
    let hs = [
        ("X-Amz-Target", "AmazonSQS.ReceiveMessage"),
        ("Content-Type", "application/x-amz-json-1.0"),
    ];
    let json = r#"{"QueueUrl":"https://sqs.us-east-1.amazonaws.com/123456789012/jobs"}"#;
    assert_eq!(
        call("sqs", "POST", "/", "", &hs, json),
        some(
            "sqs:ReceiveMessage",
            "arn:aws:sqs:us-east-1:123456789012:jobs"
        )
    );
    // Conflicting signals: unknown.
    let both = [("X-Amz-Target", "AmazonSQS.ReceiveMessage"), FORM];
    assert_eq!(
        call("sqs", "POST", "/", "", &both, "Action=DeleteQueue").0,
        None
    );
    // Conflicting Action values: unknown.
    assert_eq!(
        call(
            "sqs",
            "POST",
            "/",
            "Action=ListQueues",
            &[FORM],
            "Action=DeleteQueue"
        )
        .0,
        None
    );
}

#[test]
fn lambda_rest_json() {
    assert_eq!(
        call(
            "lambda",
            "POST",
            "/2015-03-31/functions/fn/invocations",
            "",
            &[],
            "{}"
        ),
        some(
            "lambda:InvokeFunction",
            "arn:aws:lambda:us-east-1:*:function:fn"
        )
    );
    assert_eq!(
        call("lambda", "GET", "/2015-03-31/functions/", "", &[], "")
            .0
            .as_deref(),
        Some("lambda:ListFunctions")
    );
    assert_eq!(
        call(
            "lambda",
            "GET",
            "/2015-03-31/functions/fn/configuration",
            "",
            &[],
            ""
        ),
        some(
            "lambda:GetFunctionConfiguration",
            "arn:aws:lambda:us-east-1:*:function:fn"
        )
    );
}

#[test]
fn ssm_sts_ec2_secrets() {
    let hs = [
        ("X-Amz-Target", "AmazonSSM.GetParameter"),
        ("Content-Type", "application/x-amz-json-1.1"),
    ];
    assert_eq!(
        call(
            "ssm",
            "POST",
            "/",
            "",
            &hs,
            r#"{"Name":"/app/db-host","WithDecryption":true}"#
        ),
        some(
            "ssm:GetParameter",
            "arn:aws:ssm:us-east-1:*:parameter/app/db-host"
        )
    );
    assert_eq!(
        call(
            "sts",
            "POST",
            "/",
            "",
            &[FORM],
            "Action=GetCallerIdentity&Version=2011-06-15"
        ),
        some("sts:GetCallerIdentity", "*")
    );
    assert_eq!(
        call(
            "ec2",
            "POST",
            "/",
            "",
            &[FORM],
            "Action=DescribeInstances&Version=2016-11-15"
        ),
        some("ec2:DescribeInstances", "*")
    );
    assert_eq!(
        call(
            "ec2",
            "GET",
            "/",
            "Action=TerminateInstances&InstanceId.1=i-1",
            &[],
            ""
        ),
        some("ec2:TerminateInstances", "*")
    );
    let sm = [
        ("X-Amz-Target", "secretsmanager.GetSecretValue"),
        ("Content-Type", "application/x-amz-json-1.1"),
    ];
    let arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf";
    assert_eq!(
        call(
            "secretsmanager",
            "POST",
            "/",
            "",
            &sm,
            &format!(r#"{{"SecretId":"{arn}"}}"#)
        ),
        some("secretsmanager:GetSecretValue", arn)
    );
    assert_eq!(
        call(
            "secretsmanager",
            "POST",
            "/",
            "",
            &sm,
            r#"{"SecretId":"db"}"#
        ),
        some("secretsmanager:GetSecretValue", "*")
    );
    assert_eq!(
        call("nosuch", "GET", "/", "", &[], ""),
        (None, "*".to_owned())
    );
}

#[test]
fn endpoint_hosts() {
    let e = |s, r, b| endpoint_host(s, r, b);
    assert_eq!(
        e("s3", "us-east-1", None).as_deref(),
        Some("s3.us-east-1.amazonaws.com")
    );
    assert_eq!(
        e("s3", "eu-west-1", Some("app-bucket")).as_deref(),
        Some("app-bucket.s3.eu-west-1.amazonaws.com")
    );
    assert_eq!(
        e("s3", "eu-west-1", Some("my.dotted.bucket")).as_deref(),
        Some("s3.eu-west-1.amazonaws.com")
    );
    assert_eq!(
        e("ecr", "us-west-2", None).as_deref(),
        Some("api.ecr.us-west-2.amazonaws.com")
    );
    assert_eq!(
        e("states", "us-east-1", None).as_deref(),
        Some("states.us-east-1.amazonaws.com")
    );
    assert_eq!(
        e("iam", "us-east-1", None).as_deref(),
        Some("iam.amazonaws.com")
    );
    assert_eq!(
        e("dynamodb", "cn-north-1", None).as_deref(),
        Some("dynamodb.cn-north-1.amazonaws.com.cn")
    );
    assert_eq!(e("nosuch", "us-east-1", None), None);
    assert_eq!(e("s3", "evil.com/x", None), None);
}

#[test]
fn hosts_to_buckets() {
    assert_eq!(s3_bucket_from_host("b.s3.amazonaws.com"), Some("b"));
    assert_eq!(
        s3_bucket_from_host("a.b.s3.us-east-1.amazonaws.com:443"),
        Some("a.b")
    );
    assert_eq!(
        s3_bucket_from_host("b.s3-us-west-2.amazonaws.com"),
        Some("b")
    );
    assert_eq!(s3_bucket_from_host("b.localhost:4566"), Some("b"));
    assert_eq!(s3_bucket_from_host("s3.us-east-1.amazonaws.com"), None);
    assert_eq!(s3_bucket_from_host("127.0.0.1:9000"), None);
}

#[test]
fn read_only_classification() {
    for a in [
        "s3:ListBucket",
        "dynamodb:Query",
        "dynamodb:Scan",
        "ec2:DescribeInstances",
        "sts:GetCallerIdentity",
        "dynamodb:BatchGetItem",
    ] {
        assert!(is_read_only(a), "{a}");
    }
    for a in [
        "s3:PutObject",
        "dynamodb:BatchWriteItem",
        "lambda:InvokeFunction",
        "nocolon",
    ] {
        assert!(!is_read_only(a), "{a}");
    }
    let p = read_only_patterns();
    assert!(p.contains(&"dynamodb:Query".to_owned()) && p.contains(&"s3:Get*".to_owned()));
    assert!(
        p.iter()
            .all(|x| x.ends_with('*') || x.ends_with(":Query") || x.ends_with(":Scan"))
    );
}
