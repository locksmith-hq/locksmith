//! The shared runtime against the in-memory provider: plans, policies, retries and imports.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use ls_providers::manifest::{Granularity, Manifest};
use ls_providers::runtime::{
    self, Action, Deletion, Existing, ImportOptions, OnExisting, Retry, SyncNames, SyncOptions,
};
use ls_providers::testing::{MemoryProvider, conformance};
use ls_providers::{Provider, ProviderError, Scope, SecretBytes};
use regex::Regex;

fn manifest(extra: &str) -> Arc<Manifest> {
    let src = format!(
        r#"
id = "memory"
name = "Memory"
category = "other"
egress = ["memory.invalid"]
adapter = "native"
[capabilities]
import = true
sync_out = true
delete = true
{extra}
[naming]
allowed = "^[A-Za-z_][A-Za-z0-9_]*$"
max_len = 20
[[auth]]
method = "api-key"
fields = [{{ name = "token", label = "Token", secret = true }}]
"#
    );
    Arc::new(Manifest::parse(&src).unwrap())
}

fn d(pairs: &[(&str, &str)]) -> Vec<(String, SecretBytes)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), SecretBytes::new(v.as_bytes().to_vec())))
        .collect()
}

async fn snapshot(
    p: &MemoryProvider,
) -> (Vec<ls_providers::RemoteKey>, BTreeMap<String, SecretBytes>) {
    let s = Scope::new();
    let keys = p.list(&s).await.unwrap();
    let vals = p
        .get(&s, &keys)
        .await
        .unwrap()
        .into_iter()
        .map(|i| (i.key.name.clone(), i.value))
        .collect();
    (keys, vals)
}

fn fast() -> Retry {
    Retry {
        attempts: 3,
        base: Duration::from_millis(1),
        max_wait: Duration::from_millis(5),
        deadline: None,
    }
}

#[tokio::test]
async fn memory_provider_passes_conformance() {
    conformance(&MemoryProvider::new(manifest("")), &Scope::new()).await;
}

#[tokio::test]
async fn create_then_unchanged_then_update() {
    let p = MemoryProvider::new(manifest(""));
    let m = p.manifest().clone();
    let opts = SyncOptions::default();
    let names = SyncNames::default();
    let want = d(&[("A", "1"), ("B", "2")]);

    let (keys, vals) = snapshot(&p).await;
    let plan = runtime::plan_sync(
        &m,
        &opts,
        &names,
        &want,
        &keys,
        Some(&vals),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(plan.count(Action::Create), 2);
    let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &BTreeSet::new(), fast())
        .await
        .unwrap();
    assert_eq!(r.created, 2);

    let (keys, vals) = snapshot(&p).await;
    let plan =
        runtime::plan_sync(&m, &opts, &names, &want, &keys, Some(&vals), &r.managed).unwrap();
    assert_eq!(plan.count(Action::Unchanged), 2);

    let want2 = d(&[("A", "1"), ("B", "changed")]);
    let plan =
        runtime::plan_sync(&m, &opts, &names, &want2, &keys, Some(&vals), &r.managed).unwrap();
    assert_eq!(
        (plan.count(Action::Unchanged), plan.count(Action::Update)),
        (1, 1)
    );
    let r2 = runtime::apply_sync(&p, &Scope::new(), &plan, &want2, &r.managed, fast())
        .await
        .unwrap();
    assert_eq!(p.value("B").as_deref(), Some("changed"));
    // What was written, for the audit trail: the two creates, then only the changed key.
    let written = |r: &runtime::Report| {
        r.written
            .iter()
            .map(|w| (w.remote.clone(), w.local.clone(), w.created))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        written(&r),
        vec![
            ("A".to_owned(), Some("A".to_owned()), true),
            ("B".to_owned(), Some("B".to_owned()), true)
        ]
    );
    assert_eq!(
        written(&r2),
        vec![("B".to_owned(), Some("B".to_owned()), false)]
    );
}

#[tokio::test]
async fn existing_keys_follow_the_policy() {
    let p = MemoryProvider::new(manifest(""));
    p.seed("A", "theirs");
    let m = p.manifest().clone();
    let names = SyncNames::default();
    let want = d(&[("A", "ours")]);
    let (keys, vals) = snapshot(&p).await;
    let none = BTreeSet::new();

    let skip = runtime::plan_sync(
        &m,
        &SyncOptions::default(),
        &names,
        &want,
        &keys,
        Some(&vals),
        &none,
    )
    .unwrap();
    assert_eq!(skip.steps[0].action, Action::SkipUnmanaged);

    let fail = SyncOptions {
        existing: Existing::Fail,
        ..SyncOptions::default()
    };
    let plan = runtime::plan_sync(&m, &fail, &names, &want, &keys, Some(&vals), &none).unwrap();
    assert!(plan.has_conflicts());
    assert_eq!(
        runtime::apply_sync(&p, &Scope::new(), &plan, &want, &none, fast())
            .await
            .unwrap_err(),
        ProviderError::Conflict
    );
    assert_eq!(p.value("A").as_deref(), Some("theirs"));

    let one = SyncOptions {
        take_over: ["A".to_owned()].into(),
        ..SyncOptions::default()
    };
    let plan = runtime::plan_sync(&m, &one, &names, &want, &keys, Some(&vals), &none).unwrap();
    assert_eq!(plan.steps[0].action, Action::Update);
    let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &none, fast())
        .await
        .unwrap();
    assert_eq!(p.value("A").as_deref(), Some("ours"));
    assert!(r.managed.contains("A"));
}

#[tokio::test]
async fn removed_keys_follow_the_deletion_policy_and_capability() {
    let managed: BTreeSet<String> = ["GONE".to_owned()].into();
    let names = SyncNames::default();
    for (extra, deletion, want) in [
        ("", Deletion::DeleteManaged, Action::Delete),
        ("", Deletion::Keep, Action::KeepRemoved),
    ] {
        let p = MemoryProvider::new(manifest(extra));
        p.seed("GONE", "x");
        p.seed("NOT_OURS", "y");
        let (keys, _) = snapshot(&p).await;
        let opts = SyncOptions {
            deletion,
            ..SyncOptions::default()
        };
        let plan =
            runtime::plan_sync(p.manifest(), &opts, &names, &[], &keys, None, &managed).unwrap();
        assert_eq!(plan.steps.len(), 1, "unmanaged NOT_OURS is never touched");
        assert_eq!(plan.steps[0].action, want);
    }
}

#[tokio::test]
async fn naming_prefix_case_and_limits() {
    let p = MemoryProvider::new(manifest(""));
    let opts = SyncOptions {
        prefix: "{env}_".into(),
        ..SyncOptions::default()
    };
    let names = SyncNames {
        env: "prod".into(),
        project: "web".into(),
    };
    let want = d(&[
        ("KEY", "1"),
        ("has-dash", "2"),
        ("A_VERY_LONG_KEY_NAME_HERE", "3"),
    ]);
    let plan = runtime::plan_sync(
        p.manifest(),
        &opts,
        &names,
        &want,
        &[],
        None,
        &BTreeSet::new(),
    )
    .unwrap();
    let got: Vec<(&str, Action)> = plan
        .steps
        .iter()
        .map(|s| (s.remote.as_str(), s.action))
        .collect();
    assert_eq!(
        got,
        [
            ("prod_KEY", Action::Create),
            ("has-dash", Action::SkipInvalidName),
            ("A_VERY_LONG_KEY_NAME_HERE", Action::SkipInvalidName)
        ]
    );
}

#[tokio::test]
async fn json_blob_puts_the_environment_in_one_entry() {
    let p = MemoryProvider::new(manifest(r#"granularity = ["per-key", "json-blob"]"#));
    let opts = SyncOptions {
        granularity: Granularity::JsonBlob,
        blob_name: Some("app_env".into()),
        ..SyncOptions::default()
    };
    let want = d(&[("A", "1"), ("B", "two")]);
    let plan = runtime::plan_sync(
        p.manifest(),
        &opts,
        &SyncNames::default(),
        &want,
        &[],
        None,
        &BTreeSet::new(),
    )
    .unwrap();
    runtime::apply_sync(&p, &Scope::new(), &plan, &want, &BTreeSet::new(), fast())
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&p.value("app_env").unwrap()).unwrap();
    assert_eq!(v, serde_json::json!({"A": "1", "B": "two"}));
}

#[tokio::test]
async fn transient_failures_are_retried_and_lasting_ones_reported() {
    let p = MemoryProvider::new(manifest(""));
    let want = d(&[("A", "1")]);
    let plan = runtime::plan_sync(
        p.manifest(),
        &SyncOptions::default(),
        &SyncNames::default(),
        &want,
        &[],
        None,
        &BTreeSet::new(),
    )
    .unwrap();

    p.fail_next(ProviderError::Transient, 2);
    let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &BTreeSet::new(), fast())
        .await
        .unwrap();
    assert_eq!(r.created, 1);

    p.fail_next(ProviderError::Auth, 1);
    let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &BTreeSet::new(), fast())
        .await
        .unwrap();
    assert_eq!(r.failed, [("A".to_owned(), ProviderError::Auth)]);
}

#[tokio::test]
async fn import_filters_strips_expands_and_respects_existing() {
    let p = MemoryProvider::new(manifest(""));
    p.seed("app_DB_URL", "postgres://x");
    p.seed("app_TOKEN", "new");
    p.seed("app_JSON", r#"{"USER":"u","PORT":5432}"#);
    p.seed("other_X", "no");
    p.seed("app_bad name", "z");
    let s = Scope::new();
    let keys = p.list(&s).await.unwrap();
    let items = p.get(&s, &keys).await.unwrap();
    let existing: BTreeMap<String, SecretBytes> =
        [("TOKEN".to_owned(), SecretBytes::new(b"old".to_vec()))].into();
    let opts = ImportOptions {
        filter: Some(Regex::new("^app_").unwrap()),
        strip_prefix: Some("app_".into()),
        expand_json: true,
        on_existing: OnExisting::Skip,
        local_rule: Some(Regex::new("^[A-Z_][A-Z0-9_]*$").unwrap()),
    };
    let plan = runtime::plan_import(items, &opts, &existing).unwrap();
    let got: BTreeMap<&str, Action> = plan
        .iter()
        .map(|i| (i.step.remote.as_str(), i.step.action))
        .collect();
    assert_eq!(
        got,
        BTreeMap::from([
            ("DB_URL", Action::Create),
            ("PORT", Action::Create),
            ("TOKEN", Action::SkipUnmanaged),
            ("USER", Action::Create),
            ("bad name", Action::SkipInvalidName),
        ])
    );
    assert!(
        plan.iter()
            .filter(|i| i.step.action == Action::Create)
            .all(|i| i.value.is_some())
    );
    assert!(
        plan.iter()
            .filter(|i| i.step.action != Action::Create)
            .all(|i| i.value.is_none())
    );
    let port = plan.iter().find(|i| i.step.remote == "PORT").unwrap();
    assert_eq!(port.value.as_ref().unwrap().expose(), b"5432");
}

#[tokio::test]
async fn write_only_provider_cannot_be_read() {
    let src = r#"
id = "write-only"
name = "Write only"
category = "ci"
egress = ["memory.invalid"]
adapter = "native"
[capabilities]
sync_out = true
write_only = true
[[auth]]
method = "api-key"
fields = [{ name = "token", label = "Token", secret = true }]
"#;
    let p = MemoryProvider::new(Arc::new(Manifest::parse(src).unwrap()));
    conformance(&p, &Scope::new()).await;
    assert!(matches!(
        p.get(&Scope::new(), &[]).await,
        Err(ProviderError::Unsupported)
    ));
}

#[tokio::test]
async fn two_keys_that_name_one_remote_entry_write_it_once() {
    let src = r#"
id = "upper"
name = "Upper"
category = "other"
egress = ["memory.invalid"]
adapter = "native"
[capabilities]
sync_out = true
delete = true
[naming]
case = "upper"
[[auth]]
method = "api-key"
"#;
    let m = Manifest::parse(src).unwrap();
    let want = d(&[("API_KEY", "1"), ("api_key", "2")]);
    let plan = runtime::plan_sync(
        &m,
        &SyncOptions::default(),
        &SyncNames::default(),
        &want,
        &[],
        None,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(plan.count(Action::Create), 1);
    assert_eq!(plan.count(Action::SkipDuplicate), 1);
    let dup = plan
        .steps
        .iter()
        .find(|s| s.action == Action::SkipDuplicate)
        .unwrap();
    assert_eq!(dup.local.as_deref(), Some("api_key"));
}

#[tokio::test]
async fn an_import_that_gives_one_key_twice_keeps_the_first() {
    let p = MemoryProvider::new(manifest(""));
    p.seed("APP_X", "prefixed");
    p.seed("X", "plain");
    let s = Scope::new();
    let keys = p.list(&s).await.unwrap();
    let items = p.get(&s, &keys).await.unwrap();
    let opts = ImportOptions {
        filter: None,
        strip_prefix: Some("APP_".into()),
        expand_json: false,
        on_existing: OnExisting::Skip,
        local_rule: None,
    };
    let plan = runtime::plan_import(items, &opts, &BTreeMap::new()).unwrap();
    let actions: Vec<Action> = plan.iter().map(|i| i.step.action).collect();
    assert_eq!(actions, [Action::Create, Action::SkipDuplicate]);
    assert!(plan[1].value.is_none());
}

#[tokio::test]
async fn a_run_out_of_time_writes_nothing_more_and_reports_the_rest() {
    let p = MemoryProvider::new(manifest(""));
    let m = p.manifest().clone();
    let want = d(&[("A", "1"), ("B", "2")]);
    let (keys, vals) = snapshot(&p).await;
    let plan = runtime::plan_sync(
        &m,
        &SyncOptions::default(),
        &SyncNames::default(),
        &want,
        &keys,
        Some(&vals),
        &BTreeSet::new(),
    )
    .unwrap();
    let late = Retry {
        deadline: Some(tokio::time::Instant::now()),
        ..fast()
    };
    let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &BTreeSet::new(), late)
        .await
        .unwrap();
    assert_eq!(r.created, 0);
    assert!(r.managed.is_empty());
    assert_eq!(
        r.failed,
        vec![
            ("A".to_owned(), ProviderError::Transient),
            ("B".to_owned(), ProviderError::Transient)
        ]
    );
    assert!(p.names().is_empty());
}

#[tokio::test]
async fn a_retry_never_waits_past_the_deadline() {
    let p = MemoryProvider::new(manifest(""));
    p.fail_next(
        ProviderError::RateLimited {
            retry_after: Some(Duration::from_secs(60)),
        },
        1,
    );
    let m = p.manifest().clone();
    let want = d(&[("A", "1")]);
    let plan = runtime::plan_sync(
        &m,
        &SyncOptions::default(),
        &SyncNames::default(),
        &want,
        &[],
        Some(&BTreeMap::new()),
        &BTreeSet::new(),
    )
    .unwrap();
    let r = runtime::apply_sync(
        &p,
        &Scope::new(),
        &plan,
        &want,
        &BTreeSet::new(),
        Retry {
            max_wait: Duration::from_secs(60),
            deadline: Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            ..fast()
        },
    )
    .await
    .unwrap();
    assert_eq!(r.failed.len(), 1);
    assert!(matches!(r.failed[0].1, ProviderError::RateLimited { .. }));
}

/// Azure Key Vault's naming: no `_`, and names in any case are one secret.
#[tokio::test]
async fn names_without_underscores_and_in_any_case() {
    let m = ls_providers::registry::find("azure-key-vault").unwrap();
    let opts = SyncOptions::default();
    let names = SyncNames::default();
    let desired = d(&[
        ("DATABASE_URL", "a"),
        ("DATABASE-URL", "b"),
        ("API_KEY", "c"),
        ("NEW_KEY", "d"),
        ("BAD.NAME", "e"),
    ]);
    // `database-url` was there before Locksmith; `Api-Key` is ours, kept there in another case.
    let remote = [
        ls_providers::RemoteKey::named("database-url"),
        ls_providers::RemoteKey::named("Api-Key"),
        ls_providers::RemoteKey::named("Old-Key"),
    ];
    let managed: BTreeSet<String> = ["API-KEY".to_owned(), "OLD-KEY".to_owned()].into();
    let values: BTreeMap<String, SecretBytes> = d(&[("Api-Key", "c")]).into_iter().collect();
    let plan = runtime::plan_sync(
        &m,
        &opts,
        &names,
        &desired,
        &remote,
        Some(&values),
        &managed,
    )
    .unwrap();
    let got: Vec<(&str, Action)> = plan
        .steps
        .iter()
        .map(|s| (s.remote.as_str(), s.action))
        .collect();
    assert_eq!(
        got,
        [
            ("database-url", Action::SkipUnmanaged),
            ("DATABASE-URL", Action::SkipDuplicate),
            ("Api-Key", Action::Unchanged),
            ("NEW-KEY", Action::Create),
            ("BAD.NAME", Action::SkipInvalidName),
            ("OLD-KEY", Action::Delete),
        ]
    );
}

/// The listing said the entry does not exist, and it does (someone made it since): it keeps its value, and the run
/// reports it. After a try that may have gone through, the entry can be the run's own, so it is written.
#[tokio::test]
async fn a_create_never_replaces_an_entry_the_listing_did_not_show() {
    let names = SyncNames::default();
    let none = BTreeSet::new();
    let want = d(&[("A", "ours")]);
    for (first_try_lost, managed_before, value, created) in [
        (false, false, "theirs", 0),
        (true, false, "ours", 1),
        (false, true, "ours", 1),
    ] {
        let p = MemoryProvider::new(manifest(""));
        let managed: BTreeSet<String> = if managed_before {
            ["A".to_owned()].into()
        } else {
            none.clone()
        };
        let plan = runtime::plan_sync(
            p.manifest(),
            &SyncOptions::default(),
            &names,
            &want,
            &[],
            None,
            &managed,
        )
        .unwrap();
        assert_eq!(plan.count(Action::Create), 1);
        p.seed("A", "theirs");
        if first_try_lost {
            p.fail_next(ProviderError::Transient, 1);
        }
        let r = runtime::apply_sync(&p, &Scope::new(), &plan, &want, &managed, fast())
            .await
            .unwrap();
        assert_eq!(p.value("A").as_deref(), Some(value));
        assert_eq!(r.created, created);
        assert_eq!(r.managed.contains("A"), created == 1);
        if created == 0 {
            assert_eq!(r.failed, [("A".to_owned(), ProviderError::Conflict)]);
        }
    }
}
