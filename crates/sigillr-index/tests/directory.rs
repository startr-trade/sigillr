//! The directory projection against PostgreSQL (FEAT-047 T4, R-1): incremental applies and a
//! rebuild from the registry give identical directory tables and lists. Run with
//! `make test-pg`.

use secrecy::SecretString;
use sigillr_index::{Entry, Index, IndexConfig, IndexError, Page};
use sigillr_model::{
    Bound, By, IdentityStatus, KeyRecord, KeyStatus, Kind, Mapping, OpKind, Pseudonym, UserId,
};
use sigillr_store::{Committed, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::keys::{Alg, new_key};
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
        .directory_by_tag("RUST", None, None, 50, None)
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
        .directory_by_tag("rust", Some(Kind::Organisation), None, 50, None)
        .await
        .expect("orgs");
    assert_eq!(orgs.items.len(), 1);
    assert_eq!(orgs.items[0].user_id, ids[4]);
    // Paging: a full page names its last id.
    let p1 = ix
        .directory_by_tag("rust", None, None, 1, None)
        .await
        .expect("p1");
    assert_eq!(p1.next.as_ref(), Some(&ids[0]));
    let p2 = ix
        .directory_by_tag("rust", None, p1.next.as_ref(), 1, None)
        .await
        .expect("p2");
    assert_eq!(p2.items[0].user_id, ids[4]);
    // Old and blanked tags are gone; the new one is there.
    assert!(
        ix.directory_by_tag("c#", None, None, 50, None)
            .await
            .expect("c#")
            .items
            .is_empty()
    );
    let open = ix
        .directory_by_tag("open source", None, None, 50, None)
        .await
        .expect("open-source");
    assert_eq!(open.items.len(), 1);
    let found = ix
        .directory_search("jose nu", None, None, 50, None)
        .await
        .expect("search");
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].user_id, ids[0]);
    assert!(
        ix.directory_search("grace", None, None, 50, None)
            .await
            .expect("disabled")
            .items
            .is_empty()
    );
    assert!(matches!(
        ix.directory_search("a b", None, None, 50, None).await,
        Err(IndexError::QueryTooShort)
    ));
    let (top, commit) = ix.directory_top_tags(10, None).await.expect("top");
    assert_eq!(commit, reg.head());
    assert_eq!(top[0], ("rust".to_owned(), 2));
    assert!(!top.iter().any(|(t, _)| t == "cobol" || t == "c#"));
    assert!(top.contains(&("geo:in".to_owned(), 1)));

    let before = (
        rust.clone(),
        ix.directory_search("ada", None, None, 50, None)
            .await
            .expect("ada"),
        ix.directory_top_tags(200, None).await.expect("top"),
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
        ix.directory_by_tag("rust", None, None, 50, None)
            .await
            .expect("rust"),
        ix.directory_search("ada", None, None, 50, None)
            .await
            .expect("ada"),
        ix.directory_top_tags(200, None).await.expect("top"),
    );
    assert_eq!(after, before);
}

/// FTR-031: the registry of the probation tests. The cutoff is `now() - 7 days`; identities
/// 1 to 5 were created 8 days before `now()`, exactly 7 days before, now, one day before (with
/// a second bound key) and 6 days before. Tags: 1 to 4 carry `rust`, 5 carries `fresh`;
/// pseudonyms are `Probe <n>`.
struct Probation {
    tr: TempRegistry,
    db: TestDb,
    ix: Index,
    cutoff: OffsetDateTime,
}

fn uid(n: usize) -> UserId {
    sigillr_testkit::fixtures::user_id(n)
}

async fn probation_fixture() -> Probation {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let cutoff = now() - time::Duration::days(7);
    let created = [
        now() - time::Duration::days(8),
        cutoff,
        now(),
        now() - time::Duration::days(1),
        now() - time::Duration::days(6),
    ];
    let reg = tr.registry();
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    for (i, at) in created.into_iter().enumerate() {
        let mut req = register_request(i + 1, at);
        req.pseudonym = Some(Pseudonym::from_registry(&format!("Probe {}", i + 1)).expect("name"));
        req.tags = vec![if i == 4 { "fresh" } else { "rust" }.to_owned()];
        let c = reg.register(req, at).expect("register");
        ix.apply(reg.reader(), c.commit).await.expect("apply");
    }
    // The fourth identity binds a second key (a second self-signed key is cheap).
    let key = new_key(Alg::P256, created[3]);
    let fp = key.fingerprint;
    let at = created[3];
    let c = reg
        .commit(&uid(4), at, move |ed| {
            let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
            ed.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: key.subkeys,
            })
        })
        .expect("bind a second key");
    ix.apply(reg.reader(), c.commit).await.expect("apply");
    Probation { tr, db, ix, cutoff }
}

fn ids(page: &Page<Entry>) -> Vec<UserId> {
    page.items.iter().map(|e| e.user_id.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_hides_new_identity_from_directory() {
    let f = probation_fixture().await;
    let all = [uid(1), uid(2), uid(3), uid(4)];
    // No cutoff: every active identity.
    let page =
        f.ix.directory_by_tag("rust", None, None, 50, None)
            .await
            .expect("tag");
    assert_eq!(ids(&page), all);
    let page =
        f.ix.directory_search("probe", None, None, 50, None)
            .await
            .expect("search");
    assert_eq!(page.items.len(), 5);
    // With the cutoff: only the two created at or before it, by tag and by search.
    let cut = Some(f.cutoff);
    let page =
        f.ix.directory_by_tag("rust", None, None, 50, cut)
            .await
            .expect("tag");
    assert_eq!(ids(&page), [uid(1), uid(2)]);
    let page =
        f.ix.directory_search("probe", None, None, 50, cut)
            .await
            .expect("search");
    assert_eq!(ids(&page), [uid(1), uid(2)]);
    // Paging across hidden identities returns the listed ones in order with a correct `next`.
    let p1 =
        f.ix.directory_by_tag("rust", None, None, 1, cut)
            .await
            .expect("p1");
    assert_eq!((ids(&p1), p1.next.clone()), (vec![uid(1)], Some(uid(1))));
    let p2 =
        f.ix.directory_by_tag("rust", None, p1.next.as_ref(), 1, cut)
            .await
            .expect("p2");
    assert_eq!((ids(&p2), p2.next.clone()), (vec![uid(2)], Some(uid(2))));
    let p3 =
        f.ix.directory_by_tag("rust", None, p2.next.as_ref(), 1, cut)
            .await
            .expect("p3");
    assert_eq!((ids(&p3), p3.next), (vec![], None));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_lists_at_the_cutoff_exactly() {
    let f = probation_fixture().await;
    // Identity 2 was created exactly at the cutoff: listed; one second earlier: not.
    let at =
        f.ix.directory_by_tag("rust", None, None, 50, Some(f.cutoff))
            .await
            .expect("at");
    assert!(ids(&at).contains(&uid(2)));
    let before =
        f.ix.directory_by_tag(
            "rust",
            None,
            None,
            50,
            Some(f.cutoff - time::Duration::seconds(1)),
        )
        .await
        .expect("before");
    assert_eq!(ids(&before), [uid(1)]);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_second_key_does_not_list() {
    let f = probation_fixture().await;
    // Identity 4 is a day old with two unrevoked keys: still out of both listings.
    let cut = Some(f.cutoff);
    let tag =
        f.ix.directory_by_tag("rust", None, None, 50, cut)
            .await
            .expect("tag");
    let search =
        f.ix.directory_search("probe", None, None, 50, cut)
            .await
            .expect("search");
    assert!(!ids(&tag).contains(&uid(4)));
    assert!(!ids(&search).contains(&uid(4)));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_tag_counts_include_listed_identities_only() {
    let f = probation_fixture().await;
    let (top, _) = f.ix.directory_top_tags(10, None).await.expect("top");
    assert_eq!(top, [("rust".to_owned(), 4), ("fresh".to_owned(), 1)]);
    // `fresh` is carried only by an identity under probation: absent; `rust` counts two.
    let (top, _) =
        f.ix.directory_top_tags(10, Some(f.cutoff))
            .await
            .expect("top");
    assert_eq!(top, [("rust".to_owned(), 2)]);
}

// FTR-035: combined tags, facets and the country counts.

/// The tags of fixture identity `n` (1 to 24): `rust` 1-5 and 24; `chess` 3-6 and 24; `music`
/// 3-7; `go` 1-2 and 24; `geo:de` 1-14; `geo:fr` 15-24; `lang:de` 1-11. Identity 24 was created
/// now (under probation), the others 8 days before.
fn combo_tags(n: usize) -> Vec<String> {
    let mut t: Vec<&str> = Vec::new();
    let mut add = |tag: &'static str, on: bool| {
        if on {
            t.push(tag);
        }
    };
    add("rust", (1..=5).contains(&n) || n == 24);
    add("chess", (3..=6).contains(&n) || n == 24);
    add("music", (3..=7).contains(&n));
    add("go", (1..=2).contains(&n) || n == 24);
    add("geo:de", (1..=14).contains(&n));
    add("geo:fr", (15..=24).contains(&n));
    add("lang:de", (1..=11).contains(&n));
    t.into_iter().map(str::to_owned).collect()
}

struct Combo {
    tr: TempRegistry,
    db: TestDb,
    ix: Index,
    cutoff: OffsetDateTime,
}

async fn combo_fixture() -> Combo {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let cutoff = now() - time::Duration::days(7);
    let reg = tr.registry();
    for n in 1..=24 {
        let at = if n == 24 {
            now()
        } else {
            now() - time::Duration::days(8)
        };
        let mut req = register_request(n, at);
        req.tags = combo_tags(n);
        reg.register(req, at).expect("register");
    }
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    Combo { tr, db, ix, cutoff }
}

fn tags(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| (*s).to_owned()).collect()
}

fn nums(page: &Page<Entry>) -> Vec<usize> {
    page.items
        .iter()
        .map(|e| e.user_id.as_str()[4..].parse().expect("a number"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn by_tags_intersects_up_to_three_tags() {
    let f = combo_fixture().await;
    let cut = Some(f.cutoff);
    let one =
        f.ix.directory_by_tags(&tags(&["rust"]), None, None, 50, cut)
            .await
            .expect("one");
    assert_eq!(
        (nums(&one.page), one.suppressed),
        (vec![1, 2, 3, 4, 5], false)
    );
    let two =
        f.ix.directory_by_tags(&tags(&["rust", "chess"]), None, None, 50, cut)
            .await
            .expect("two");
    assert_eq!((nums(&two.page), two.suppressed), (vec![3, 4, 5], false));
    let three =
        f.ix.directory_by_tags(&tags(&["rust", "chess", "music"]), None, None, 50, cut)
            .await
            .expect("three");
    assert_eq!(
        (nums(&three.page), three.suppressed),
        (vec![3, 4, 5], false)
    );
    // The order the tags are given in does not matter, and a cursor continues the list.
    let p1 =
        f.ix.directory_by_tags(&tags(&["chess", "rust"]), None, None, 2, cut)
            .await
            .expect("p1");
    assert_eq!(
        (nums(&p1.page), p1.page.next.clone()),
        (vec![3, 4], Some(uid(4)))
    );
    let p2 =
        f.ix.directory_by_tags(
            &tags(&["chess", "rust"]),
            None,
            p1.page.next.as_ref(),
            2,
            cut,
        )
        .await
        .expect("p2");
    assert_eq!((nums(&p2.page), p2.page.next), (vec![5], None));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn facets_count_the_narrower_list() {
    let f = combo_fixture().await;
    let cut = Some(f.cutoff);
    let fx =
        f.ix.directory_facets(&tags(&["rust"]), cut, 50_000)
            .await
            .expect("facets");
    assert_eq!(fx.total, Some(5));
    assert!(!fx.too_broad);
    let got: Vec<(&str, u64)> = fx
        .facets
        .iter()
        .map(|x| (x.tag.as_str(), x.count))
        .collect();
    assert_eq!(got, [("chess", 3), ("music", 3)]);
    for facet in &fx.facets {
        let list =
            f.ix.directory_by_tags(&tags(&["rust", &facet.tag]), None, None, 100, cut)
                .await
                .expect("narrower");
        assert_eq!(list.page.items.len() as u64, facet.count, "{}", facet.tag);
    }
    let de =
        f.ix.directory_facets(&tags(&["geo:de"]), cut, 50_000)
            .await
            .expect("de");
    let got: Vec<(&str, u64)> = de
        .facets
        .iter()
        .map(|x| (x.tag.as_str(), x.count))
        .collect();
    // A place tag in the selection lifts the line to 10, so only `lang:de` (11) remains.
    assert_eq!(got, [("lang:de", 11)]);
    assert_eq!(de.total, Some(14));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn facets_leave_out_counts_below_the_threshold() {
    let f = combo_fixture().await;
    let cut = Some(f.cutoff);
    // `go` (2 listed) and the place tags (5 of 10 needed) are absent from `rust`'s facets.
    let rust =
        f.ix.directory_facets(&tags(&["rust"]), cut, 50_000)
            .await
            .expect("rust");
    for absent in ["go", "geo:de", "lang:de"] {
        assert!(rust.facets.iter().all(|x| x.tag != absent), "{absent}");
    }
    // Under a place tag the interests still need 3 and `lang:de` needs 10.
    let chess =
        f.ix.directory_facets(&tags(&["chess"]), cut, 50_000)
            .await
            .expect("chess");
    assert!(
        chess
            .facets
            .iter()
            .all(|x| x.tag != "geo:de" && x.tag != "lang:de")
    );
    // A selection under its threshold has no total; three tags offer no facets.
    let small =
        f.ix.directory_facets(&tags(&["rust", "go"]), cut, 50_000)
            .await
            .expect("small");
    assert_eq!(small.total, None);
    let three =
        f.ix.directory_facets(&tags(&["rust", "chess", "music"]), cut, 50_000)
            .await
            .expect("three");
    assert_eq!((three.facets.len(), three.total), (0, Some(3)));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn facets_respect_the_probation_cutoff() {
    let f = combo_fixture().await;
    let all =
        f.ix.directory_facets(&tags(&["rust"]), None, 50_000)
            .await
            .expect("all");
    let got: Vec<(&str, u64)> = all
        .facets
        .iter()
        .map(|x| (x.tag.as_str(), x.count))
        .collect();
    assert_eq!(got, [("chess", 4), ("go", 3), ("music", 3)]);
    assert_eq!(all.total, Some(6));
    let cut =
        f.ix.directory_facets(&tags(&["rust"]), Some(f.cutoff), 50_000)
            .await
            .expect("cut");
    let got: Vec<(&str, u64)> = cut
        .facets
        .iter()
        .map(|x| (x.tag.as_str(), x.count))
        .collect();
    assert_eq!(got, [("chess", 3), ("music", 3)]);
    assert_eq!(cut.total, Some(5));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn combination_over_the_scan_limit_offers_no_facets() {
    let f = combo_fixture().await;
    let cut = Some(f.cutoff);
    // `rust` holds 6 identities in the counts: a limit of 5 refuses, a limit of 6 counts.
    let broad =
        f.ix.directory_facets(&tags(&["rust", "geo:de"]), cut, 5)
            .await
            .expect("broad");
    assert_eq!(
        (broad.too_broad, broad.facets.len(), broad.total),
        (true, 0, None)
    );
    let ok =
        f.ix.directory_facets(&tags(&["rust"]), cut, 6)
            .await
            .expect("ok");
    assert!(!ok.too_broad);
    assert_eq!(ok.facets.len(), 2);
    // Listing the combination is not refused.
    let list =
        f.ix.directory_by_tags(&tags(&["rust", "geo:de"]), None, None, 50, cut)
            .await
            .expect("list");
    assert!(list.suppressed);
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn country_counts_read_geo_tags_and_apply_the_threshold() {
    let f = combo_fixture().await;
    // Listed: `geo:de` has 14, `geo:fr` has 9 listed (10 with the young identity); `lang:de`
    // is not a country.
    let (cut, _) =
        f.ix.directory_country_counts(Some(f.cutoff))
            .await
            .expect("cut");
    let got: Vec<(&str, u64)> = cut.iter().map(|c| (c.code.as_str(), c.count)).collect();
    assert_eq!(got, [("DE", 14)]);
    let (all, _) = f.ix.directory_country_counts(None).await.expect("all");
    let got: Vec<(&str, u64)> = all.iter().map(|c| (c.code.as_str(), c.count)).collect();
    assert_eq!(got, [("DE", 14), ("FR", 10)]);
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn combination_below_the_threshold_lists_no_rows() {
    let f = combo_fixture().await;
    let cut = Some(f.cutoff);
    // Two interests held by 2 listed identities: withheld; with the young identity there are 3.
    let rg = tags(&["rust", "go"]);
    let low =
        f.ix.directory_by_tags(&rg, None, None, 50, cut)
            .await
            .expect("low");
    assert_eq!((low.page.items.len(), low.suppressed), (0, true));
    let up =
        f.ix.directory_by_tags(&rg, None, None, 50, None)
            .await
            .expect("up");
    assert_eq!((nums(&up.page), up.suppressed), (vec![1, 2, 24], false));
    // With a place tag the line is 10: 5 identities are withheld, 11 are listed.
    let place =
        f.ix.directory_by_tags(&tags(&["rust", "geo:de"]), None, None, 50, cut)
            .await
            .expect("place");
    assert_eq!((place.page.items.len(), place.suppressed), (0, true));
    let both =
        f.ix.directory_by_tags(&tags(&["geo:de", "lang:de"]), None, None, 50, cut)
            .await
            .expect("both");
    assert_eq!((both.page.items.len(), both.suppressed), (11, false));
    // A tag nobody carries is an empty combination, and the commit is still returned.
    let none =
        f.ix.directory_by_tags(&tags(&["rust", "nobody"]), None, None, 50, cut)
            .await
            .expect("none");
    assert!(none.page.items.is_empty());
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn counts_respect_the_probation_cutoff() {
    let f = combo_fixture().await;
    let rc = tags(&["rust", "chess"]);
    let all =
        f.ix.directory_by_tags(&rc, None, None, 50, None)
            .await
            .expect("all");
    assert_eq!(nums(&all.page), [3, 4, 5, 24]);
    let cut =
        f.ix.directory_by_tags(&rc, None, None, 50, Some(f.cutoff))
            .await
            .expect("cut");
    assert_eq!(nums(&cut.page), [3, 4, 5]);
    let (c_all, _) = f.ix.directory_country_counts(None).await.expect("c_all");
    let (c_cut, _) =
        f.ix.directory_country_counts(Some(f.cutoff))
            .await
            .expect("c_cut");
    assert_eq!((c_all.len(), c_cut.len()), (2, 1));
    let _ = (&f.tr, &f.db);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn facet_statement_is_cut_off_at_the_timeout() {
    let f = combo_fixture().await;
    // Another session holds `identity_tags` exclusively, so the counting statement waits and the
    // time limit cancels it.
    let holder = f.db.client().await;
    holder
        .batch_execute("BEGIN; LOCK TABLE sigillr_index.identity_tags IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let started = std::time::Instant::now();
    let r =
        f.ix.directory_facets_within(&tags(&["rust"]), None, 50_000, 300)
            .await;
    assert!(matches!(r, Err(IndexError::Unavailable(_))), "{r:?}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    holder.batch_execute("ROLLBACK").await.expect("unlock");
    let _ = (&f.tr, &f.db);
}
