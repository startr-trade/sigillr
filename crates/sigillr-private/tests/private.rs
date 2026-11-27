//! The private store against PostgreSQL (FEAT-014): R-1 and the supporting tests.
//! Every test here needs PostgreSQL (`make test-pg`).

use std::path::Path;

use secrecy::SecretString;
use sigillr_model::{Fingerprint, UserId};
use sigillr_private::{NewGrant, PrivateConfig, PrivateError, PrivateStore, RevokeReason};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, user_id};
use sigillr_testkit::keys::{Alg, random_spki};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};

/// Now, truncated to the microsecond PostgreSQL stores.
fn now() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc();
    t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
        .expect("a valid nanosecond")
}

fn config(db: &TestDb) -> PrivateConfig {
    PrivateConfig::new(SecretString::from(db.url().to_owned()))
}

/// A connected and migrated store on the test database.
async fn store(db: &TestDb) -> PrivateStore {
    let s = PrivateStore::connect(config(db)).await.expect("connect");
    s.migrate().await.expect("migrate");
    s
}

fn key() -> Fingerprint {
    Fingerprint::of_spki(&random_spki(Alg::P256))
}

fn new_grant(user: &UserId, client: &str, login_key: Fingerprint, now: OffsetDateTime) -> NewGrant {
    NewGrant {
        user_id: user.clone(),
        client_id: client.to_owned(),
        scopes: vec!["openid".to_owned()],
        login_key,
        expires_at: now + Duration::days(30),
    }
}

/// Every regular file under `dir`, recursively.
fn files_under(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// R-1: grants, consents and token records never reach the registry repository.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grants_never_written_to_registry() {
    let db = TestDb::new();
    let store = store(&db).await;
    let reg = TempRegistry::new();
    let t = now();
    let users = register_n(reg.registry(), 5, t);

    let client = format!("client-{}", uuid::Uuid::new_v4());
    let grant = store
        .grants()
        .create(new_grant(&users[0], &client, key(), t), t)
        .await
        .expect("create");
    assert!(
        store
            .grants()
            .revoke(grant.id, RevokeReason::User, t)
            .await
            .expect("revoke")
    );

    let needles = [grant.id.to_string(), client.clone()];
    let mut files = Vec::new();
    files_under(reg.path(), &mut files);
    assert!(!files.is_empty(), "the registry has files");
    for file in &files {
        let bytes = std::fs::read(file).expect("read");
        for needle in &needles {
            assert!(
                !contains(&bytes, needle.as_bytes()),
                "{} contains {needle}",
                file.display()
            );
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Migrations are additive and safe to run twice; `check_migrated` names what is pending.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn migrations_run_twice() {
    let db = TestDb::new();
    let s = PrivateStore::connect(config(&db)).await.expect("connect");
    match s.check_migrated().await {
        Err(PrivateError::NotMigrated { pending }) => {
            assert_eq!(pending, PrivateStore::migration_versions());
            assert!(pending.contains(&1));
        }
        other => panic!("expected NotMigrated before migrate, got {other:?}"),
    }
    s.migrate().await.expect("first migrate");
    s.migrate().await.expect("second migrate");
    s.check_migrated().await.expect("migrated");

    // The SQL itself is idempotent too: rerunning 0001 by hand changes nothing.
    let sql = include_str!("../migrations/0001_grants.sql");
    let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(db.url())
        .await
        .expect("connect");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET search_path = sigillr_private, pg_catalog; {sql}"
    )))
    .execute(&mut conn)
    .await
    .expect("0001 runs twice");

    // A second connect on a migrated database (CREATE SCHEMA IF NOT EXISTS) is fine.
    let again = PrivateStore::connect(config(&db)).await.expect("reconnect");
    again.check_migrated().await.expect("still migrated");
}

/// `revoke_for_key` ends every live grant made with the key, and only those.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_for_key_ends_every_live_grant() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (a, b) = (key(), key());
    let (u1, u2) = (user_id(1), user_id(2));
    let g1 = s
        .grants()
        .create(new_grant(&u1, "client-a", a, t), t)
        .await
        .expect("g1");
    let g2 = s
        .grants()
        .create(new_grant(&u1, "client-b", a, t), t)
        .await
        .expect("g2");
    let g3 = s
        .grants()
        .create(new_grant(&u2, "client-a", a, t), t)
        .await
        .expect("g3");
    let other = s
        .grants()
        .create(new_grant(&u2, "client-b", b, t), t)
        .await
        .expect("other");
    // An already ended grant with the key is not ended again.
    let old = s
        .grants()
        .create(new_grant(&u1, "client-c", a, t), t)
        .await
        .expect("old");
    s.grants()
        .revoke(old.id, RevokeReason::User, t)
        .await
        .expect("revoke old");

    let later = t + Duration::minutes(1);
    let mut ended: Vec<_> = s
        .grants()
        .revoke_for_key(&a, RevokeReason::KeyRevoked, later)
        .await
        .expect("revoke_for_key")
        .into_iter()
        .map(|g| g.id)
        .collect();
    ended.sort();
    let mut want = vec![g1.id, g2.id, g3.id];
    want.sort();
    assert_eq!(ended, want);

    for id in want {
        let g = s.grants().get(id).await.expect("get").expect("exists");
        assert_eq!(g.revoked, Some((later, RevokeReason::KeyRevoked)));
        assert!(!g.is_live(later));
    }
    let other = s
        .grants()
        .get(other.id)
        .await
        .expect("get")
        .expect("exists");
    assert!(
        other.is_live(later),
        "a grant made with another key stays live"
    );
    let old = s.grants().get(old.id).await.expect("get").expect("exists");
    assert_eq!(old.revoked, Some((t, RevokeReason::User)));

    // A second call finds nothing left to end.
    assert!(
        s.grants()
            .revoke_for_key(&a, RevokeReason::KeyRevoked, later)
            .await
            .expect("again")
            .is_empty()
    );
}

/// A new login to the same client supersedes the earlier grant (Q-8).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn create_supersedes_the_earlier_grant() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let u = user_id(1);
    let first = s
        .grants()
        .create(new_grant(&u, "client-a", key(), t), t)
        .await
        .expect("first");
    let t2 = t + Duration::seconds(5);
    let second = s
        .grants()
        .create(new_grant(&u, "client-a", key(), t2), t2)
        .await
        .expect("second");
    let first = s
        .grants()
        .get(first.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(first.revoked, Some((t2, RevokeReason::Superseded)));
    let live = s
        .grants()
        .find_live(&u, "client-a", t2)
        .await
        .expect("find_live")
        .expect("one live");
    assert_eq!(live, second);
    let all = s.grants().list_for_user(&u).await.expect("list");
    assert_eq!(
        all.iter().map(|g| g.id).collect::<Vec<_>>(),
        vec![second.id, first.id]
    );
}
