//! `TestDb`: one database per test, gone after `Drop` (FEAT-012 T1).

use sigillr_testkit::pg::TestDb;
use sqlx::Connection;
use sqlx::postgres::PgConnection;

async fn exists(conn: &mut PgConnection, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
        .bind(name)
        .fetch_one(conn)
        .await
        .expect("query pg_database")
}

#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn test_db_gives_each_test_its_own_database() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        // Made and dropped inside a runtime, as the async PostgreSQL tests do.
        let watcher = TestDb::new();
        let a = TestDb::new();
        let b = TestDb::new();
        assert_ne!(a.name(), b.name());

        let mut ca = PgConnection::connect(a.url()).await.expect("connect to a");
        sqlx::raw_sql("CREATE TABLE only_in_a (x int)")
            .execute(&mut ca)
            .await
            .expect("create table in a");
        let mut cb = PgConnection::connect(b.url()).await.expect("connect to b");
        let seen: Option<String> = sqlx::query_scalar("SELECT to_regclass('only_in_a')::text")
            .fetch_one(&mut cb)
            .await
            .expect("query b");
        assert_eq!(seen, None, "b must not see a's table");

        let mut cw = PgConnection::connect(watcher.url()).await.expect("connect");
        let a_name = a.name().to_string();
        assert!(exists(&mut cw, &a_name).await);
        // a's connection is still open: Drop forces it closed.
        drop(a);
        assert!(!exists(&mut cw, &a_name).await, "a's database is dropped");
        drop(ca);
        cb.close().await.ok();
        cw.close().await.ok();
    });
}
