//! FEAT-048 R-3: appeals, their decisions, purge and audit over a real private store. Needs
//! PostgreSQL, as `make test-pg` does.

mod support;

use std::sync::Arc;

use sigillr_account::moderation::{
    self, AppealOutcome, ModerationConfig, ModerationDeps, ModerationError,
};
use sigillr_model::names::Field;
use sigillr_model::{Actor, MemoryAuditSink, Subject};
use sigillr_private::AppealStatus;
use support::Env;
use uuid::Uuid;

/// A user_id the rules refuse for one appealable rule only: a phone number.
const REFUSED: &str = "555-123-4567";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn appeal_status_needs_token() {
    let env = Env::new().await;
    let d = ModerationDeps::from(&env.deps);
    let (id, token) = moderation::file_appeal(&d, Field::UserId, REFUSED, Some("my handle"))
        .await
        .expect("appealed");
    assert_eq!(token.len(), 64, "32 bytes in hex: {token}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

    let v = moderation::appeal_status(&d, id, &token)
        .await
        .expect("read");
    assert_eq!(v.status, AppealStatus::Open);
    assert_eq!(v.decision_note, None);

    // Only the token's hash is stored.
    let row = d.private.moderation().appeal(id).await.unwrap().unwrap();
    assert_ne!(&row.token_hash[..], token.as_bytes());
    assert_eq!(row.value, REFUSED);

    // A wrong token, an empty one and an unknown id all read as not found.
    let mut wrong = token.clone();
    wrong.replace_range(0..1, if token.starts_with('0') { "1" } else { "0" });
    for (id, t) in [
        (id, wrong.as_str()),
        (id, ""),
        (Uuid::new_v4(), token.as_str()),
    ] {
        assert!(
            matches!(
                moderation::appeal_status(&d, id, t).await,
                Err(ModerationError::NotFound)
            ),
            "{t:?}"
        );
    }

    // After the decision, the token reads it.
    moderation::resolve_appeal(
        &d,
        id,
        AppealOutcome::Rejected,
        Some("too close to an address"),
    )
    .await
    .unwrap();
    let v = moderation::appeal_status(&d, id, &token).await.unwrap();
    assert_eq!(v.status, AppealStatus::Rejected);
    assert_eq!(v.decision_note.as_deref(), Some("too close to an address"));
    assert!(matches!(
        moderation::resolve_appeal(&d, id, AppealOutcome::Upheld, None).await,
        Err(ModerationError::Decided)
    ));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn purge_removes_decided_after_retention() {
    let env = Env::new().await;
    let d = ModerationDeps {
        cfg: ModerationConfig {
            report_retention_days: 90,
            appeal_retention_days: 30,
            allowance_days: 30,
        },
        ..ModerationDeps::from(&env.deps)
    };
    let (decided, token) = moderation::file_appeal(&d, Field::UserId, REFUSED, None)
        .await
        .unwrap();
    let (open, open_token) =
        moderation::file_appeal(&d, Field::Pseudonym, "call me on +44 20 7946 0958", None)
            .await
            .unwrap();
    moderation::resolve_appeal(&d, decided, AppealOutcome::Rejected, None)
        .await
        .unwrap();

    // Not yet audited: kept however old.
    env.clock.advance(time::Duration::days(400));
    let n = moderation::purge(&d).await.unwrap();
    assert_eq!(n.appeals, 0);

    // Audited, inside its retention: kept.
    env.clock.advance(time::Duration::days(-400));
    assert_eq!(moderation::audit_decisions(&env.deps).await.unwrap(), 1);
    env.clock.advance(time::Duration::days(30));
    assert_eq!(moderation::purge(&d).await.unwrap().appeals, 0);
    assert!(moderation::appeal_status(&d, decided, &token).await.is_ok());

    // Past it: gone, and its status reads as not found. The open appeal stays.
    env.clock.advance(time::Duration::days(1));
    assert_eq!(moderation::purge(&d).await.unwrap().appeals, 1);
    assert!(matches!(
        moderation::appeal_status(&d, decided, &token).await,
        Err(ModerationError::NotFound)
    ));
    let v = moderation::appeal_status(&d, open, &open_token)
        .await
        .unwrap();
    assert_eq!(v.status, AppealStatus::Open);
    // Idempotent.
    assert_eq!(moderation::purge(&d).await.unwrap().appeals, 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn moderation_decision_is_audited_once() {
    let mut env = Env::new().await;
    let sink = Arc::new(MemoryAuditSink::new());
    env.deps.audit = sink.clone();
    let d = ModerationDeps::from(&env.deps);
    let (id, _) = moderation::file_appeal(&d, Field::UserId, REFUSED, Some("a note"))
        .await
        .unwrap();
    assert_eq!(moderation::audit_decisions(&env.deps).await.unwrap(), 0);
    assert!(sink.events().is_empty(), "filing is not a decision");

    moderation::resolve_appeal(&d, id, AppealOutcome::Upheld, Some("a real handle"))
        .await
        .unwrap();
    assert!(
        sink.events().is_empty(),
        "the decision itself emits nothing"
    );
    assert_eq!(moderation::audit_decisions(&env.deps).await.unwrap(), 1);
    assert_eq!(moderation::audit_decisions(&env.deps).await.unwrap(), 0);

    let events = sink.events();
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert_eq!(e.kind, "moderation.appeal_resolved");
    assert_eq!(e.actor, Actor::Operator);
    assert_eq!(e.subjects, vec![Subject::Other("appeal", id.to_string())]);
    let shown = format!("{e:?}");
    for leak in [REFUSED, "a note", "a real handle"] {
        assert!(!shown.contains(leak), "the event holds {leak:?}: {shown}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn appeal_against_email_like_refusal_is_not_appealable() {
    // DEF-038 R-1.
    let env = Env::new().await;
    let d = ModerationDeps::from(&env.deps);
    for value in ["johnatgmail", "jane-at-example-dot-com"] {
        let r = moderation::file_appeal(&d, Field::UserId, value, None).await;
        assert!(
            matches!(
                r,
                Err(ModerationError::NotAppealable(
                    moderation::NotAppealable::RuleNeverOverridden
                ))
            ),
            "{value}: {r:?}"
        );
    }
}
