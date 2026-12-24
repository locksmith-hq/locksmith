use super::*;

fn key(agent: u128) -> SessionKey {
    SessionKey {
        org_id: Uuid::from_u128(1),
        agent_id: Uuid::from_u128(agent),
        secret_id: Uuid::from_u128(3),
        version: 1,
        by_role: true,
        role_arn: "arn:aws:iam::111122223333:role/r".into(),
        region: "us-east-1".into(),
        external_id: Some("sec_1".into()),
    }
}

fn creds() -> Arc<Credentials> {
    Arc::new(Credentials {
        access_key_id: "ASIAFAKE".into(),
        secret_access_key: zeroize::Zeroizing::new("fake".into()),
        session_token: None,
    })
}

#[test]
fn a_session_is_one_agents_and_is_dropped_before_it_ends() {
    let all = Sessions::default();
    all.put(key(1), creds(), 1000);
    assert!(all.get(&key(1), 1000 - MARGIN_SECS - 1).is_some());
    assert!(all.get(&key(2), 0).is_none(), "another agent's");
    let mut newer = key(1);
    newer.version = 2;
    assert!(all.get(&newer, 0).is_none(), "another version of the key");
    assert!(all.get(&key(1), 1000 - MARGIN_SECS).is_none());
    assert!(
        all.0.lock().unwrap().is_empty(),
        "forgotten, not only skipped"
    );
}

#[test]
fn the_sessions_kept_have_a_limit() {
    let all = Sessions::default();
    for agent in 0..=MAX_SESSIONS as u128 {
        all.put(key(agent), creds(), i64::MAX);
    }
    assert!(all.0.lock().unwrap().len() <= MAX_SESSIONS);
    assert!(all.get(&key(MAX_SESSIONS as u128), 0).is_some());
}
