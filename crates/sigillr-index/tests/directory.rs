//! The directory projection against PostgreSQL (FEAT-047 T4, R-1): incremental applies and a
//! rebuild from the registry give identical directory tables and lists. Run with
//! `make test-pg`.

use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig, IndexError};
use sigillr_model::{IdentityStatus, Kind, Pseudonym, UserId};
use sigillr_store::{Committed, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("a time")
}

async fn index_on(db: &TestDb) -> Index {
    Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect")
}

fn edit(
    reg: &Registry,
    id: &UserId,
    pseudonym: Option<&str>,
    tags: &[&str],
    status: IdentityStatus,
) -> Committed {
    let pseudonym = pseudonym.map(|p| Pseudonym::from_registry(p).expect("pseudonym"));
    let tags: Vec<String> = tags.iter().map(|t| (*t).to_owned()).collect();
    reg.commit(id, now(), move |e| {
        let mut r = e.identity().expect("identity").clone();
        r.pseudonym = pseudonym;
        r.tags = tags;
        r.status = status;
        e.put_identity(r)
    })
    .expect("commit")
}

/// Every row of the three directory tables, sorted.
async fn tables(db: &TestDb) -> Vec<String> {
    let c = db.client().await;
    let mut out = Vec::new();
    for (table, sql) in [
        (
            "identity_tags",
            "SELECT tag || ' ' || user_id FROM sigillr_index.identity_tags ORDER BY 1",
        ),
        (
            "tag_counts",
            "SELECT tag || ' ' || n FROM sigillr_index.tag_counts ORDER BY 1",
        ),
        (
            "search_terms",
            "SELECT term || ' ' || user_id FROM sigillr_index.search_terms ORDER BY 1",
        ),
    ] {
        for row in c.query(sql, &[]).await.expect(table) {
            out.push(format!("{table}: {}", row.get::<_, String>(0)));
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn directory_rebuild_matches() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");

    // Five identities, tags and pseudonyms set at registration; one organisation.
    let specs: [(&str, &[&str]); 5] = [
        ("José Núñez", &["Rust", "geo:IN"]),
        ("Ada Lovelace", &["rust", "Open Source"]),
        ("Grace Hopper", &["COBOL", "rust"]),
        ("Jo Jo", &["c#", "lang:en"]),
        ("Acme Labs", &["rust"]),
    ];
    let mut ids = Vec::new();
    for (i, (pseudonym, tags)) in specs.iter().enumerate() {
        let mut req = register_request(i + 1, now());
        req.pseudonym = Some(Pseudonym::from_registry(pseudonym).expect("pseudonym"));
        req.tags = tags.iter().map(|t| (*t).to_owned()).collect();
        if i == 4 {
            req.kind = Kind::Organisation;
        }
        ids.push(req.user_id.clone());
        let c = reg.register(req, now()).expect("register");
        ix.apply(reg.reader(), c.commit).await.expect("apply");
    }

    // Changes after registration: new tags, a disabled identity, a pseudonym blanked.
    let c = edit(
        reg,
        &ids[1],
        Some("Ada Lovelace"),
        &["Open Source", "maths"],
        IdentityStatus::Active,
    );
    ix.apply(reg.reader(), c.commit).await.expect("apply tags");
    let c = edit(
        reg,
        &ids[2],
        Some("Grace Hopper"),
        &["COBOL", "rust"],
        IdentityStatus::Disabled,
    );
    ix.apply(reg.reader(), c.commit)
        .await
        .expect("apply disable");
    let c = edit(reg, &ids[3], None, &[], IdentityStatus::Active);
    ix.apply(reg.reader(), c.commit)
        .await
        .expect("apply retire");

    // What the incremental applies give.
    let rows = tables(&db).await;
    let rust = ix
        .directory_by_tag("RUST", None, None, 50)
        .await
        .expect("rust");
    assert_eq!(rust.commit, reg.head());
    let rust_ids: Vec<&UserId> = rust.items.iter().map(|e| &e.user_id).collect();
    assert_eq!(
        rust_ids,
        vec![&ids[0], &ids[4]],
        "active carriers, by user_id"
    );
    assert_eq!(rust.next, None);
    assert_eq!(rust.items[0].tags, vec!["Rust", "geo:IN"], "stored tags");
    assert_eq!(rust.items[0].pseudonym.as_deref(), Some("José Núñez"));
    let orgs = ix
        .directory_by_tag("rust", Some(Kind::Organisation), None, 50)
        .await
        .expect("orgs");
    assert_eq!(orgs.items.len(), 1);
    assert_eq!(orgs.items[0].user_id, ids[4]);
    // Paging: a full page names its last id.
    let p1 = ix
        .directory_by_tag("rust", None, None, 1)
        .await
        .expect("p1");
    assert_eq!(p1.next.as_ref(), Some(&ids[0]));
    let p2 = ix
        .directory_by_tag("rust", None, p1.next.as_ref(), 1)
        .await
        .expect("p2");
    assert_eq!(p2.items[0].user_id, ids[4]);
    // Old and blanked tags are gone; the new one is there.
    assert!(
        ix.directory_by_tag("c#", None, None, 50)
            .await
            .expect("c#")
            .items
            .is_empty()
    );
    let open = ix
        .directory_by_tag("open source", None, None, 50)
        .await
        .expect("open-source");
    assert_eq!(open.items.len(), 1);
    let found = ix
        .directory_search("jose nu", None, None, 50)
        .await
        .expect("search");
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].user_id, ids[0]);
    assert!(
        ix.directory_search("grace", None, None, 50)
            .await
            .expect("disabled")
            .items
            .is_empty()
    );
    assert!(matches!(
        ix.directory_search("a b", None, None, 50).await,
        Err(IndexError::QueryTooShort)
    ));
    let (top, commit) = ix.directory_top_tags(10).await.expect("top");
    assert_eq!(commit, reg.head());
    assert_eq!(top[0], ("rust".to_owned(), 2));
    assert!(!top.iter().any(|(t, _)| t == "cobol" || t == "c#"));
    assert!(top.contains(&("geo:in".to_owned(), 1)));

    let before = (
        rust.clone(),
        ix.directory_search("ada", None, None, 50)
            .await
            .expect("ada"),
        ix.directory_top_tags(200).await.expect("top"),
    );

    // A rebuild from empty gives identical tables and lists.
    db.client()
        .await
        .batch_execute(
            "DROP SCHEMA IF EXISTS sigillr_index CASCADE; DROP SCHEMA IF EXISTS sigillr_index_next CASCADE",
        )
        .await
        .expect("drop schemas");
    assert!(matches!(ix.state().await, Err(IndexError::Empty)));
    ix.rebuild(reg.reader(), reg.head()).await.expect("rebuild");
    assert_eq!(tables(&db).await, rows);
    let after = (
        ix.directory_by_tag("rust", None, None, 50)
            .await
            .expect("rust"),
        ix.directory_search("ada", None, None, 50)
            .await
            .expect("ada"),
        ix.directory_top_tags(200).await.expect("top"),
    );
    assert_eq!(after, before);
}
