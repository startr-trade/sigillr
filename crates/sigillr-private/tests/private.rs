//! The private store against PostgreSQL (FEAT-014): R-1 and the supporting tests.
//! Every test here needs PostgreSQL (`make test-pg`).

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use secrecy::SecretString;
use sigillr_model::{Fingerprint, UserId};
use sigillr_private::{
    Grant, HeadEvent, NewGrant, PrivateConfig, PrivateError, PrivateStore, RefreshPolicy,
    RefreshRefusal, RevokeReason, RotateOutcome, TokenHash,
};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request, user_id};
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
        resource: None,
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

    // 1. A grant for a fresh client, a token rotated twice, then revoked.
    let client = format!("client-{}", uuid::Uuid::new_v4());
    let grant = store
        .grants()
        .create(new_grant(&users[0], &client, key(), t), t)
        .await
        .expect("create");
    let mut tokens = vec![
        store
            .refresh_tokens()
            .issue(grant.id, t)
            .await
            .expect("issue"),
    ];
    for i in 1..=2 {
        let at = t + Duration::minutes(i);
        let (next, _) = rotated(
            store
                .refresh_tokens()
                .rotate(tokens.last().expect("a token").expose(), &POLICY, at)
                .await
                .expect("rotate"),
        );
        tokens.push(next);
    }
    assert!(
        store
            .grants()
            .revoke(grant.id, RevokeReason::User, t + Duration::minutes(3))
            .await
            .expect("revoke")
    );
    // The registry keeps working while the private store holds data.
    reg.registry()
        .register(register_request(6, t), t)
        .expect("register after the grant");

    let mut needles = vec![
        grant.id.to_string(),
        grant.id.as_uuid().simple().to_string(),
        client,
    ];
    for tok in &tokens {
        let plain = tok.expose();
        needles.push(plain.to_owned());
        needles.push(plain.strip_prefix("srt_").expect("prefix").to_owned());
        let h = TokenHash::of(plain);
        needles.push(h.as_bytes().iter().map(|b| format!("{b:02x}")).collect());
        needles.push(STANDARD.encode(h.as_bytes()));
        needles.push(URL_SAFE_NO_PAD.encode(h.as_bytes()));
    }
    let mut raw_hashes: Vec<Vec<u8>> = tokens
        .iter()
        .map(|t| TokenHash::of(t.expose()).as_bytes().to_vec())
        .collect();
    raw_hashes.push(grant.id.as_uuid().as_bytes().to_vec());

    let check = |what: &str, bytes: &[u8]| {
        for needle in &needles {
            assert!(
                !contains(bytes, needle.as_bytes()),
                "{what} contains {needle}"
            );
        }
        for h in &raw_hashes {
            assert!(
                !contains(bytes, h),
                "{what} contains a raw hash or grant id"
            );
        }
    };

    // 2a. Every object in the object database, loose and packed, decompressed.
    let repo = gix::open(reg.path()).expect("open the registry repository");
    let mut objects = 0;
    for id in repo.objects.iter().expect("iterate objects") {
        let id = id.expect("an object id");
        let obj = repo.find_object(id).expect("read an object");
        check(&format!("object {id}"), &obj.data);
        objects += 1;
    }
    assert!(objects > 5, "the registry has objects ({objects})");

    // 2b. Every file under the repository directory.
    let mut files = Vec::new();
    files_under(reg.path(), &mut files);
    assert!(!files.is_empty(), "the registry has files");
    for file in &files {
        let bytes = std::fs::read(file).expect("read");
        check(&file.display().to_string(), &bytes);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Migrations are additive and safe to run twice; `check_migrated` names what is pending.
#[tokio::test]
async fn connect_lazy_makes_no_connection() {
    // Nothing listens on port 1: a connecting constructor would fail.
    let cfg = PrivateConfig::new(SecretString::from(
        "postgres://u:p@127.0.0.1:1/none".to_owned(),
    ));
    let s = PrivateStore::connect_lazy(cfg).expect("lazy connect makes no connection");
    assert!(
        s.check_migrated().await.is_err(),
        "first use finds it unreachable"
    );
}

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

const POLICY: RefreshPolicy = RefreshPolicy {
    idle: Duration::days(7),
};

/// A raw connection to the test database, on the private schema.
async fn raw(db: &TestDb) -> sqlx::PgConnection {
    let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(db.url())
        .await
        .expect("connect");
    sqlx::raw_sql("SET search_path = sigillr_private, pg_catalog")
        .execute(&mut conn)
        .await
        .expect("search_path");
    conn
}

async fn token_count(conn: &mut sqlx::PgConnection, g: &Grant) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE grant_id = $1")
        .bind(g.id.as_uuid())
        .fetch_one(conn)
        .await
        .expect("count")
}

fn rotated(o: RotateOutcome) -> (sigillr_private::RefreshToken, Grant) {
    match o {
        RotateOutcome::Rotated { token, grant } => (token, grant),
        other => panic!("expected Rotated, got {other:?}"),
    }
}

/// Every column of every refresh_tokens row is free of the plaintexts issued.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_token_rows_hold_only_hashes() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let mut plains = Vec::new();
    for i in 1..=3 {
        let g = s
            .grants()
            .create(new_grant(&user_id(i), "client-a", key(), t), t)
            .await
            .expect("create");
        let first = s.refresh_tokens().issue(g.id, t).await.expect("issue");
        plains.push(first.expose().to_owned());
        let (next, _) = rotated(
            s.refresh_tokens()
                .rotate(first.expose(), &POLICY, t + Duration::seconds(1))
                .await
                .expect("rotate"),
        );
        plains.push(next.expose().to_owned());
    }
    let mut conn = raw(&db).await;
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT r::text, r.hash FROM refresh_tokens r")
            .fetch_all(&mut conn)
            .await
            .expect("rows");
    assert_eq!(rows.len(), plains.len(), "one row per issued token");
    let mut hashes: Vec<Vec<u8>> = plains
        .iter()
        .map(|p| TokenHash::of(p).as_bytes().to_vec())
        .collect();
    hashes.sort();
    let mut stored: Vec<Vec<u8>> = rows.iter().map(|(_, h)| h.clone()).collect();
    stored.sort();
    assert_eq!(
        stored, hashes,
        "the stored keys are the SHA-256 of the tokens"
    );
    for (text, _) in &rows {
        for p in &plains {
            let secret = p.strip_prefix("srt_").expect("prefix");
            assert!(
                !text.contains(secret) && !text.contains("srt_"),
                "a row holds a token: {text}"
            );
        }
    }
}

/// A used token presented again revokes the grant and every token it has.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rotate_detects_reuse_and_revokes_grant() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let g = s
        .grants()
        .create(new_grant(&user_id(1), "client-a", key(), t), t)
        .await
        .expect("create");
    let t0 = s.refresh_tokens().issue(g.id, t).await.expect("issue");
    let t1_at = t + Duration::minutes(1);
    let (t1, after) = rotated(
        s.refresh_tokens()
            .rotate(t0.expose(), &POLICY, t1_at)
            .await
            .expect("rotate"),
    );
    assert_eq!(after.last_used_at, t1_at);
    assert!(after.is_live(t1_at));
    let mut conn = raw(&db).await;
    assert_eq!(
        token_count(&mut conn, &g).await,
        2,
        "the used token is kept"
    );

    let reuse_at = t + Duration::minutes(2);
    match s
        .refresh_tokens()
        .rotate(t0.expose(), &POLICY, reuse_at)
        .await
        .expect("reuse")
    {
        RotateOutcome::Reused { grant } => {
            assert_eq!(grant.id, g.id);
            assert_eq!(grant.revoked, Some((reuse_at, RevokeReason::TokenReuse)));
        }
        other => panic!("expected Reused, got {other:?}"),
    }
    assert_eq!(
        token_count(&mut conn, &g).await,
        0,
        "every token is deleted"
    );
    // The successor dies with the grant.
    assert!(matches!(
        s.refresh_tokens()
            .rotate(t1.expose(), &POLICY, reuse_at)
            .await
            .expect("rotate successor"),
        RotateOutcome::Unknown
    ));
    let stored = s.grants().get(g.id).await.expect("get").expect("exists");
    assert_eq!(stored.revoked, Some((reuse_at, RevokeReason::TokenReuse)));
    assert!(matches!(
        s.refresh_tokens()
            .rotate("srt_not-a-token", &POLICY, reuse_at)
            .await
            .expect("unknown"),
        RotateOutcome::Unknown
    ));
    // No token for an ended grant.
    assert!(matches!(
        s.refresh_tokens().issue(g.id, reuse_at).await,
        Err(PrivateError::Conflict(_))
    ));
}

/// An expired grant is refused; an idle one is refused and revoked.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rotate_refuses_idle_and_expired() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();

    let mut short = new_grant(&user_id(1), "client-a", key(), t);
    short.expires_at = t + Duration::hours(1);
    let short = s.grants().create(short, t).await.expect("short");
    let tok = s.refresh_tokens().issue(short.id, t).await.expect("issue");
    let late = t + Duration::hours(2);
    match s
        .refresh_tokens()
        .rotate(tok.expose(), &POLICY, late)
        .await
        .expect("rotate")
    {
        RotateOutcome::Refused { grant, why } => {
            assert_eq!(why, RefreshRefusal::Expired);
            assert_eq!(grant.id, short.id);
            assert_eq!(grant.revoked, None, "expiry does not revoke");
        }
        other => panic!("expected Refused(Expired), got {other:?}"),
    }

    let idle = s
        .grants()
        .create(new_grant(&user_id(2), "client-a", key(), t), t)
        .await
        .expect("idle");
    let tok = s.refresh_tokens().issue(idle.id, t).await.expect("issue");
    // Just inside the idle limit, it rotates.
    let inside = t + POLICY.idle - Duration::seconds(1);
    let (tok, _) = rotated(
        s.refresh_tokens()
            .rotate(tok.expose(), &POLICY, inside)
            .await
            .expect("rotate inside"),
    );
    let idle_at = inside + POLICY.idle;
    match s
        .refresh_tokens()
        .rotate(tok.expose(), &POLICY, idle_at)
        .await
        .expect("rotate idle")
    {
        RotateOutcome::Refused { grant, why } => {
            assert_eq!(why, RefreshRefusal::Idle);
            assert_eq!(grant.revoked, Some((idle_at, RevokeReason::Idle)));
        }
        other => panic!("expected Refused(Idle), got {other:?}"),
    }
    let mut conn = raw(&db).await;
    assert_eq!(token_count(&mut conn, &idle).await, 0);
}

/// A second `try_advisory_lock` on the same name is `None` until the guard drops.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn advisory_lock_excludes_second_holder() {
    let db = TestDb::new();
    let s = store(&db).await;
    let other = PrivateStore::connect(config(&db))
        .await
        .expect("second pool");

    let held = s
        .try_advisory_lock("job:test")
        .await
        .expect("try")
        .expect("free at first");
    assert_eq!(held.name(), "job:test");
    assert!(
        s.try_advisory_lock("job:test")
            .await
            .expect("try")
            .is_none()
    );
    assert!(
        other
            .try_advisory_lock("job:test")
            .await
            .expect("try")
            .is_none(),
        "held across pools (cluster-wide)"
    );
    let unrelated = other
        .try_advisory_lock("job:other")
        .await
        .expect("try")
        .expect("another name is free");

    // Dropping the guard unlocks (in the background).
    drop(held);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let again = loop {
        if let Some(g) = other.try_advisory_lock("job:test").await.expect("try") {
            break g;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "not unlocked after drop"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    // `release` unlocks at once.
    again.release().await.expect("release");
    let g = s
        .try_advisory_lock("job:test")
        .await
        .expect("try")
        .expect("free after release");
    g.release().await.expect("release");
    unrelated.release().await.expect("release");

    // with_advisory_lock holds the lock while f runs, and unlocks after.
    let inside = s
        .with_advisory_lock("job:with", || async {
            other
                .try_advisory_lock("job:with")
                .await
                .expect("try")
                .is_none()
        })
        .await
        .expect("with");
    assert!(inside, "held while f runs");
    assert!(
        other
            .try_advisory_lock("job:with")
            .await
            .expect("try")
            .is_some(),
        "free after f"
    );
}

/// `grant_of` finds the token's grant without using the token or touching the grant.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grant_of_reads_without_rotating() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let g = s
        .grants()
        .create(new_grant(&user_id(1), "client-a", key(), t), t)
        .await
        .expect("create");
    let tok = s.refresh_tokens().issue(g.id, t).await.expect("issue");
    for _ in 0..2 {
        let found = s
            .refresh_tokens()
            .grant_of(tok.expose())
            .await
            .expect("grant_of")
            .expect("found");
        assert_eq!(found, g, "unchanged by the lookup");
    }
    assert!(
        s.refresh_tokens()
            .grant_of("srt_unknown")
            .await
            .expect("grant_of")
            .is_none()
    );
    // The token is still unused: it rotates.
    let later = t + Duration::minutes(1);
    let (next, _) = rotated(
        s.refresh_tokens()
            .rotate(tok.expose(), &POLICY, later)
            .await
            .expect("rotate"),
    );
    let found = s
        .refresh_tokens()
        .grant_of(next.expose())
        .await
        .expect("grant_of")
        .expect("found");
    assert_eq!(found.last_used_at, later);
}

/// After `delete_user`, no table with a `user_id` column holds a row of the user, and the
/// user's tokens are gone; other users are untouched.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn delete_user_leaves_nothing() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (gone, kept) = (user_id(1), user_id(2));
    let mut gone_grants = Vec::new();
    for client in ["client-a", "client-b", "client-c"] {
        let g = s
            .grants()
            .create(new_grant(&gone, client, key(), t), t)
            .await
            .expect("create");
        s.refresh_tokens().issue(g.id, t).await.expect("issue");
        gone_grants.push(g);
    }
    // One ended grant too.
    s.grants()
        .revoke(gone_grants[2].id, RevokeReason::User, t)
        .await
        .expect("revoke");
    let other = s
        .grants()
        .create(new_grant(&kept, "client-a", key(), t), t)
        .await
        .expect("other");
    s.refresh_tokens().issue(other.id, t).await.expect("issue");

    // The three grants, and the logout queued when one was revoked (FEAT-028's outbox).
    assert_eq!(s.delete_user(&gone).await.expect("delete_user"), 4);

    let mut conn = raw(&db).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.columns \
         WHERE table_schema = 'sigillr_private' AND column_name = 'user_id'",
    )
    .fetch_all(&mut conn)
    .await
    .expect("tables");
    assert!(tables.contains(&"grants".to_owned()), "{tables:?}");
    for table in &tables {
        let sql = format!("SELECT count(*) FROM \"{table}\" WHERE user_id = $1");
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(gone.as_str())
            .fetch_one(&mut conn)
            .await
            .expect("count");
        assert_eq!(n, 0, "{table} still holds rows of the deleted user");
    }
    for g in &gone_grants {
        assert_eq!(token_count(&mut conn, g).await, 0);
    }
    assert_eq!(token_count(&mut conn, &other).await, 1);
    assert!(s.grants().get(other.id).await.expect("get").is_some());
    assert_eq!(s.delete_user(&gone).await.expect("again"), 0);
}

/// `purge` deletes grants ended longer ago than the retention, and nothing else.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn purge_deletes_grants_ended_past_retention() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let keep = sigillr_private::DEFAULT_KEEP_ENDED_GRANTS;
    let revoked_old = s
        .grants()
        .create(new_grant(&user_id(1), "client-a", key(), t), t)
        .await
        .expect("create");
    s.grants()
        .revoke(revoked_old.id, RevokeReason::User, t)
        .await
        .expect("revoke");
    let revoked_new = s
        .grants()
        .create(new_grant(&user_id(1), "client-b", key(), t), t)
        .await
        .expect("create");
    s.grants()
        .revoke(revoked_new.id, RevokeReason::User, t + keep)
        .await
        .expect("revoke");
    let mut short = new_grant(&user_id(2), "client-a", key(), t);
    short.expires_at = t + Duration::hours(1);
    let expired_old = s.grants().create(short, t).await.expect("create");
    s.refresh_tokens()
        .issue(expired_old.id, t)
        .await
        .expect("issue");
    let mut long = new_grant(&user_id(2), "client-b", key(), t);
    long.expires_at = t + keep + Duration::days(10);
    let live = s.grants().create(long, t).await.expect("create");

    let at = t + keep + Duration::days(1);
    assert_eq!(s.purge(at).await.expect("purge"), 2);
    assert!(s.grants().get(revoked_old.id).await.expect("get").is_none());
    assert!(s.grants().get(expired_old.id).await.expect("get").is_none());
    assert!(s.grants().get(revoked_new.id).await.expect("get").is_some());
    assert!(s.grants().get(live.id).await.expect("get").is_some());
    let mut conn = raw(&db).await;
    assert_eq!(
        token_count(&mut conn, &expired_old).await,
        0,
        "tokens cascade"
    );
}

/// The backup rehearsal of `docs/guide/backup-and-restore.md`: `pg_dump` the private schema,
/// `pg_restore` it into an empty database, and the grants compare equal.
#[tokio::test]
#[ignore = "needs PostgreSQL and pg_dump: make test-pg"]
async fn private_store_restore_round_trip() {
    use std::process::Command;

    let src = TestDb::new();
    let s = store(&src).await;
    let t = now();
    let user = user_id(1);
    let g1 = s
        .grants()
        .create(new_grant(&user, "client-a", key(), t), t)
        .await
        .expect("g1");
    let g2 = s
        .grants()
        .create(new_grant(&user, "client-b", key(), t), t)
        .await
        .expect("g2");

    let dir = tempfile::tempdir().expect("tempdir");
    let dump = dir.path().join("private.dump");
    let out = Command::new("pg_dump")
        .args(["--schema=sigillr_private", "--format=custom", "--no-owner"])
        .arg(format!("--file={}", dump.display()))
        .arg(format!("--dbname={}", src.url()))
        .output()
        .expect("run pg_dump");
    assert!(
        out.status.success(),
        "pg_dump: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dst = TestDb::new();
    let out = Command::new("pg_restore")
        .args(["--no-owner", "--exit-on-error"])
        .arg(format!("--dbname={}", dst.url()))
        .arg(&dump)
        .output()
        .expect("run pg_restore");
    assert!(
        out.status.success(),
        "pg_restore: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let restored = PrivateStore::connect(config(&dst)).await.expect("connect");
    restored
        .check_migrated()
        .await
        .expect("restored is migrated");
    for g in [&g1, &g2] {
        let got = restored.grants().get(g.id).await.expect("get");
        assert_eq!(got.as_ref(), Some(g), "grant {} restored equal", g.id);
    }
}

/// A commit id made of one repeated hex digit (DEF-008's tests need ids, not commits).
fn commit(d: char) -> sigillr_model::CommitId {
    std::iter::repeat_n(d, 40)
        .collect::<String>()
        .parse()
        .expect("a commit id")
}

const ORIGIN: &str = "https://sigillr.test";

/// The first record, its compare-and-set advance, and the pending event (DEF-008 R-1, R-5).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn registry_head_first_advance_and_cas() {
    let db = TestDb::new();
    let s = store(&db).await;
    let heads = s.registry_head();
    assert!(heads.get().await.expect("get").is_none());
    let (c1, c2, c3) = (commit('1'), commit('2'), commit('3'));

    heads
        .record_first(ORIGIN, c1, Some(HeadEvent::Initialised))
        .await
        .expect("first record");
    let r = heads.get().await.expect("get").expect("a record");
    assert_eq!(r.origin, ORIGIN);
    assert_eq!(r.head, c1);
    assert_eq!(r.pending, Some(HeadEvent::Initialised));

    // a second first record is refused and changes nothing
    match heads.record_first(ORIGIN, c2, None).await {
        Err(PrivateError::Conflict(m)) => {
            assert_eq!(m, format!("registry head already recorded: {c1}"))
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    heads.advance(c1, c2).await.expect("advance");
    // a stale expectation is refused
    match heads.advance(c1, c3).await {
        Err(PrivateError::Conflict(m)) => assert_eq!(m, format!("recorded head is not {c1}")),
        other => panic!("expected Conflict, got {other:?}"),
    }
    let r = heads.get().await.expect("get").expect("a record");
    assert_eq!(r.head, c2);
    assert_eq!(r.pending, Some(HeadEvent::Initialised));
    heads.clear_pending().await.expect("clear");
    assert_eq!(
        heads.get().await.expect("get").expect("a record").pending,
        None
    );
    assert!(heads.restores().await.expect("restores").is_empty());

    // a corrupt pending value is refused when read
    sqlx::query("UPDATE sigillr_private.registry_head SET pending = 'restored'")
        .execute(
            &mut <sqlx::PgConnection as sqlx::Connection>::connect(db.url())
                .await
                .expect("connect"),
        )
        .await
        .expect("corrupt the row");
    assert!(matches!(heads.get().await, Err(PrivateError::Corrupt(_))));
}

/// Only a restore from the recorded head moves the record back, and it is kept (DEF-008 R-3).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn registry_head_restore_needs_matching_from() {
    let db = TestDb::new();
    let s = store(&db).await;
    let heads = s.registry_head();
    let (c1, c2, c3, n) = (commit('1'), commit('2'), commit('3'), commit('a'));
    let at = now();

    // nothing recorded: nothing to restore
    assert!(matches!(
        heads.restore(c3, c1, n, at).await,
        Err(PrivateError::Conflict(_))
    ));
    heads.record_first(ORIGIN, c3, None).await.expect("record");
    match heads.restore(c2, c1, n, at).await {
        Err(PrivateError::Conflict(m)) => assert_eq!(m, format!("recorded head is not {c2}")),
        other => panic!("expected Conflict, got {other:?}"),
    }
    assert_eq!(heads.get().await.expect("get").expect("a record").head, c3);
    assert!(heads.restores().await.expect("restores").is_empty());

    heads.restore(c3, c1, n, at).await.expect("restore");
    let r = heads.get().await.expect("get").expect("a record");
    assert_eq!(r.head, n);
    assert_eq!(r.pending, Some(HeadEvent::Restored { from: c3, to: c1 }));
    assert_eq!(
        heads.restores().await.expect("restores"),
        vec![(c3, c1, n, at)]
    );
    heads.clear_pending().await.expect("clear");
    assert_eq!(
        heads.get().await.expect("get").expect("a record").pending,
        None
    );

    // adopt --from on an empty store: the first record is the notice, and the restore is kept
    let db2 = TestDb::new();
    let s2 = store(&db2).await;
    let heads2 = s2.registry_head();
    heads2
        .adopt_restored(ORIGIN, c2, c1, n, at)
        .await
        .expect("adopt restored");
    let r = heads2.get().await.expect("get").expect("a record");
    assert_eq!(r.head, n);
    assert_eq!(r.pending, Some(HeadEvent::Restored { from: c2, to: c1 }));
    assert_eq!(
        heads2.restores().await.expect("restores"),
        vec![(c2, c1, n, at)]
    );
    assert!(matches!(
        heads2.adopt_restored(ORIGIN, c2, c1, n, at).await,
        Err(PrivateError::Conflict(_))
    ));
    assert_eq!(heads2.restores().await.expect("restores").len(), 1);
}

/// The record has no `user_id`: deleting a user's private data leaves it (DEF-008).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn delete_user_leaves_registry_head() {
    let db = TestDb::new();
    let s = store(&db).await;
    let c1 = commit('1');
    s.registry_head()
        .record_first(ORIGIN, c1, Some(HeadEvent::Adopted))
        .await
        .expect("record");
    s.delete_user(&user_id(7)).await.expect("delete_user");
    let r = s.registry_head().get().await.expect("get").expect("kept");
    assert_eq!(r.head, c1);
    assert_eq!(r.pending, Some(HeadEvent::Adopted));
}

/// FTR-009 merge note on FEAT-028: a relying party's own logout queues no back-channel notice
/// (the client asked, so it already knows).
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rp_logout_queues_no_backchannel_notice() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let user = user_id(7);
    s.grants()
        .create(new_grant(&user, "client-a", key(), t), t)
        .await
        .expect("grant");
    let ended = s
        .grants()
        .revoke_for_client(&user, "client-a", RevokeReason::RpLogout, t)
        .await
        .expect("revoke");
    assert_eq!(ended.len(), 1);
    let mut conn = raw(&db).await;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM logout_outbox WHERE user_id = $1")
        .bind(user.as_str())
        .fetch_one(&mut conn)
        .await
        .expect("count");
    assert_eq!(n, 0, "rp_logout tells no one");
}

/// sqlx's own bookkeeping, recorded before the move to tokio-postgres: one line per migration
/// (`version`, `description`, SHA-384 hex), which the in-house runner must keep writing.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn sqlx_bookkeeping_matches_fixture() {
    let db = TestDb::new();
    let _store = store(&db).await;
    let mut conn = raw(&db).await;
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT version, description, encode(checksum, 'hex') \
         FROM sigillr_private._sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut conn)
    .await
    .expect("bookkeeping");
    let got: String = rows
        .iter()
        .map(|(v, d, c)| format!("{v}\t{d}\t{c}\n"))
        .collect();
    let want = include_str!("fixtures/sqlx_migrations.tsv");
    assert_eq!(got, want, "sqlx's _sqlx_migrations rows match the fixture");
}
