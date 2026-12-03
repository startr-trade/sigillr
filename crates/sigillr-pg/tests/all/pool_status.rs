//! `sigillr_pg::status` against PostgreSQL (MNT-008 R-6).

use std::time::Duration;

use secrecy::SecretString;
use sigillr_pg::{PoolOptions, SearchPath};
use sigillr_testkit::pg::TestDb;

/// A pool of size 1 with its connection held and a second `get` pending reports one waiter and
/// nothing available.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pool_status_counts_waiting() {
    let db = TestDb::new();
    let pool = sigillr_pg::pool(
        &SecretString::from(db.url().to_owned()),
        &db.tls(),
        PoolOptions {
            name: "index",
            max_size: 1,
            search_path: SearchPath::Startup("pg_catalog"),
        },
    )
    .expect("a pool");
    let held = sigillr_pg::first_connection(&pool)
        .await
        .expect("the one connection");
    let before = sigillr_pg::status(&pool);
    assert_eq!(before.max_size, 1);
    assert_eq!(before.size, 1);
    assert_eq!(before.available, 0);
    assert_eq!(before.waiting, 0);

    let waiter = {
        let pool = pool.clone();
        tokio::spawn(async move { pool.get().await.map(drop) })
    };
    let mut seen = None;
    for _ in 0..200 {
        let s = sigillr_pg::status(&pool);
        if s.waiting == 1 {
            seen = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let s = seen.expect("the second get is counted as waiting");
    assert_eq!(s.available, 0);
    assert_eq!(s.size, 1);

    drop(held);
    waiter
        .await
        .expect("the waiter ends")
        .expect("it gets the released connection");
    assert_eq!(sigillr_pg::status(&pool).waiting, 0);
}
