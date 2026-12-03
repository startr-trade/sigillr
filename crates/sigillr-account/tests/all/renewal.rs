//! FEAT-034: the op outbox flushed to a real registry (the account half of
//! `op_outbox_flush_commits_in_order_and_retries`, R-1). Needs PostgreSQL (`make test-pg`).
//! Unix only: the one test makes the registry's ref directory read-only with Unix permissions.
#![cfg(unix)]

mod support;

use sigillr_account::renewal::{RENEW_2FA, flush_op_outbox};
use sigillr_account::{SignUp, register_published};
use sigillr_model::{OpRecord, UserId, Value};
use sigillr_private::NewOutboxRow;
use support::Env;
use time::Duration;
use uuid::Uuid;

/// The identity's operations at the registry's head.
fn ops(env: &Env, user: &UserId) -> Vec<OpRecord> {
    let reader = env.deps.registry.reader();
    let snap = reader.snapshot(reader.head().unwrap()).unwrap();
    snap.identity(user).unwrap().expect("identity").ops
}

fn generations(ops: &[OpRecord]) -> Vec<u64> {
    ops.iter()
        .filter(|o| o.op == RENEW_2FA)
        .map(|o| match o.detail.get("generation") {
            Some(Value::UInt(g)) => *g,
            other => panic!("generation {other:?}"),
        })
        .collect()
}

/// Makes the registry's ref directory read-only (or writable again): commits fail while it is.
fn registry_writable(env: &Env, writable: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = env.tr.config().path.join("refs/heads");
    let mode = if writable { 0o755 } else { 0o555 };
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn op_outbox_flush_commits_in_order_and_retries() {
    let env = Env::new().await;
    let done = register_published(
        &env.deps,
        env.checked("s1").await,
        SignUp {
            user_id: "renewer-1".into(),
            pseudonym: None,
            notice: Some(sigillr_account::NoticeAck::of(
                &sigillr_account::notice::CURRENT,
            )),
        },
    )
    .await
    .expect("registered");
    let user = done.user_id;
    let outbox = env.deps.private.op_outbox();
    let now = env.deps.clock.now();
    let rows: Vec<NewOutboxRow> = [2u32, 3]
        .iter()
        .enumerate()
        .map(|(i, g)| NewOutboxRow {
            id: Uuid::new_v4(),
            user_id: user.clone(),
            kind: RENEW_2FA.as_str().to_owned(),
            payload: serde_json::json!({"authorised_by": "sha256:k", "generation": g, "ack": null}),
            created_at: now + Duration::seconds(i as i64),
        })
        .collect();
    // Queued newest first: the flush still goes by queue order.
    outbox.insert(&rows[1]).await.unwrap();
    outbox.insert(&rows[0]).await.unwrap();

    // The registry is down: nothing is committed, the first row counts an attempt and the
    // second is not tried, so the order is kept.
    let head = env.deps.registry.head();
    registry_writable(&env, false);
    let n = flush_op_outbox(&env.deps, Some(&user)).await;
    registry_writable(&env, true);
    assert_eq!(n.unwrap(), 0);
    assert_eq!(env.deps.registry.head(), head);
    let pending = outbox.pending(Some(&user), 10).await.unwrap();
    assert_eq!(
        pending
            .iter()
            .map(|r| (r.id, r.attempts))
            .collect::<Vec<_>>(),
        vec![(rows[0].id, 1), (rows[1].id, 0)]
    );

    // Back up: both commit, in order, and a second flush finds nothing to do.
    assert_eq!(flush_op_outbox(&env.deps, None).await.unwrap(), 2);
    assert_eq!(generations(&ops(&env, &user)), vec![2, 3]);
    assert!(outbox.pending(None, 10).await.unwrap().is_empty());
    assert_eq!(flush_op_outbox(&env.deps, None).await.unwrap(), 0);
    assert_eq!(generations(&ops(&env, &user)), vec![2, 3]);
    let op = ops(&env, &user).into_iter().last().unwrap();
    assert_eq!(op.op, RENEW_2FA);
    let keys: Vec<&str> = op.detail.iter().map(|(k, _)| k).collect();
    assert_eq!(keys, vec!["authorised_by", "generation"]);
}
