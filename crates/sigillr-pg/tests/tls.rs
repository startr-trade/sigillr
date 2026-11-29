//! `sigillr-pg` against PostgreSQL servers (MNT-004 R-1, R-2).

use secrecy::SecretString;
use sigillr_pg::{DbTls, PoolOptions, SearchPath};

/// `pool()` makes no connection: against a port that refuses, it still returns a pool.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn pool_is_lazy() {
    let url = SecretString::from("postgres://sigillr:pw@127.0.0.1:1/sigillr".to_owned());
    let pool = sigillr_pg::pool(
        &url,
        &DbTls::Off,
        PoolOptions {
            name: "index",
            max_size: 4,
            search_path: SearchPath::AfterConnect("SET search_path = sigillr_index, pg_catalog"),
        },
    )
    .expect("a pool, with no connection made");
    let status = pool.status();
    assert_eq!(status.size, 0, "no connection was opened");
    assert_eq!(status.max_size, 4);
}
