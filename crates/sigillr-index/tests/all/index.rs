//! The index against PostgreSQL (FEAT-012 R-1, R-2). Run with `make test-pg`.

use secrecy::SecretString;
use sigillr_index::{BuildOptions, Index, IndexConfig, IndexError};
use sigillr_model::{By, CommitId, Fingerprint, Issuer, KeyStatus, UserId};
use sigillr_store::Registry;
use sigillr_telemetry::{Metrics, Progress};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_request, user_id};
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

/// The fingerprint of `id`'s first key at the registry's head.
fn first_key(reg: &Registry, id: &UserId) -> Fingerprint {
    reg.reader()
        .snapshot(reg.head())
        .expect("snapshot")
        .identity(id)
        .expect("read identity")
        .expect("identity exists")
        .keys[0]
        .fingerprint
}

async fn drop_live_schema(db: &TestDb) {
    db.client()
        .await
        .batch_execute(
            "DROP SCHEMA IF EXISTS sigillr_index CASCADE; DROP SCHEMA IF EXISTS sigillr_index_next CASCADE",
        )
        .await
        .expect("drop schemas");
}

/// R-1: an index followed commit by commit and one rebuilt from empty answer identically.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rebuild_from_empty_gives_identical_answers() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure at root");

    let mut ids = Vec::new();
    for i in 1..=200 {
        let req = register_request(i, now());
        ids.push(req.user_id.clone());
        let c = reg.register(req, now()).expect("register");
        ix.apply(reader, c.commit).await.expect("apply register");
    }
    let fps: Vec<Fingerprint> = ids.iter().map(|id| first_key(reg, id)).collect();
    let later = now() + time::Duration::hours(1);
    for (id, fp) in ids.iter().zip(&fps).step_by(200 / 30).take(30) {
        let c = reg
            .revoke_key(id, fp, By::User, "user", None, later)
            .expect("revoke");
        ix.apply(reader, c.commit).await.expect("apply revoke");
    }
    let a = ix.dump().await.expect("dump A");
    assert_eq!(a.commit, reg.head());
    assert_eq!(a.identities.len(), 200);
    assert_eq!(a.keys.len(), 200);
    let revoked = a
        .keys
        .iter()
        .filter(|(_, k)| k.status == KeyStatus::Revoked)
        .count();
    assert_eq!(revoked, 30);
    let mut answers_a = Vec::new();
    for fp in &fps {
        answers_a.push(ix.key(fp).await.expect("key A"));
    }
    let mut identities_a = Vec::new();
    for id in &ids {
        identities_a.push(ix.identity(id).await.expect("identity A"));
    }

    drop_live_schema(&db).await;
    assert!(matches!(ix.state().await, Err(IndexError::Empty)));
    let report = ix.rebuild(reader, reg.head()).await.expect("rebuild");
    assert_eq!((report.identities, report.keys), (200, 200));
    let b = ix.dump().await.expect("dump B");
    assert_eq!(a, b, "record for record, including the commit");

    for (fp, before) in fps.iter().zip(&answers_a) {
        assert_eq!(&ix.key(fp).await.expect("key B"), before, "key {fp}");
    }
    for (id, before) in ids.iter().zip(&identities_a) {
        assert_eq!(
            &ix.identity(id).await.expect("identity B"),
            before,
            "identity {id}"
        );
    }
    // 20 unknown fingerprints and user_ids: absent, with the commit.
    for i in 0..20 {
        let fp: Fingerprint = format!("sha256:{i:064x}").parse().expect("fingerprint");
        assert_eq!(ix.key(&fp).await.expect("key"), (None, reg.head()));
        let id = user_id(10_000 + i);
        assert_eq!(
            ix.identity(&id).await.expect("identity"),
            (None, reg.head())
        );
    }
}

/// R-2: the index follows the registry's head, revocations included.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn index_follows_registry_head() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure");

    // 1-2: register; apply; the binding is there at head.
    let req = register_request(1, now());
    let alice = req.user_id.clone();
    let c = reg.register(req, now()).expect("register");
    ix.apply(reader, c.commit).await.expect("apply");
    let state = ix.state().await.expect("state");
    assert_eq!(state.commit, reg.head());
    assert_eq!(ix.applied(), Some(reg.head()));
    let fp = first_key(reg, &alice);
    let (answer, commit) = ix.key(&fp).await.expect("key");
    let answer = answer.expect("bound");
    assert_eq!(answer.identity.record.user_id, alice);
    assert_eq!(answer.key.status, KeyStatus::Active);
    assert_eq!((answer.commit, commit), (reg.head(), reg.head()));

    // 3: revoke; apply; revoked at the newer commit.
    let c2 = reg
        .revoke_key(&alice, &fp, By::User, "user", None, now())
        .expect("revoke");
    ix.apply(reader, c2.commit).await.expect("apply revoke");
    let (answer, commit) = ix.key(&fp).await.expect("key");
    let answer = answer.expect("still bound");
    assert_eq!(answer.key.status, KeyStatus::Revoked);
    assert_ne!(commit, c.commit);
    assert_eq!(commit, c2.commit);

    // 4: three commits behind; catch_up ends at head.
    for i in 2..=4 {
        reg.register(register_request(i, now()), now())
            .expect("register");
    }
    assert_eq!(ix.state().await.expect("state").commit, c2.commit);
    let state = ix.catch_up(reader, reg.head()).await.expect("catch up");
    assert_eq!(state.commit, reg.head());
    let (found, _) = ix.identity(&user_id(4)).await.expect("identity");
    assert_eq!(found.expect("registered").keys.len(), 1);

    // 5: only an active key with a CA issuer is a CA key; revoking it removes it.
    assert!(ix.active_ca_keys().await.expect("ca keys").is_empty());
    let mut req = register_request(5, now());
    req.key.issuer = Issuer::Ca {
        dn: "CN=Example CA,O=Example".to_owned(),
    };
    let (bob, ca_fp) = (req.user_id.clone(), req.key.fingerprint);
    let c5 = reg.register(req, now()).expect("register CA-issued");
    ix.apply(reader, c5.commit).await.expect("apply");
    assert_eq!(
        ix.active_ca_keys().await.expect("ca keys"),
        vec![(bob.clone(), ca_fp)]
    );
    let c6 = reg
        .revoke_key(&bob, &ca_fp, By::User, "user", None, now())
        .expect("revoke");
    ix.apply(reader, c6.commit).await.expect("apply revoke");
    assert!(ix.active_ca_keys().await.expect("ca keys").is_empty());
}

/// FEAT-024: a finished build sets both rebuild gauges; a failed one leaves them alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rebuild_sets_rebuild_gauges() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    // (duration, last success) as exported now; a gauge never set reads 0.
    let gauges = || -> (f64, f64) {
        provider.force_flush().expect("flush");
        let rm = exporter
            .get_finished_metrics()
            .expect("metrics")
            .pop()
            .expect("one export");
        let value = |name: &str| {
            rm.scope_metrics()
                .flat_map(|s| s.metrics())
                .find(|m| m.name() == name)
                .map_or(0.0, |m| match m.data() {
                    AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                        g.data_points().next().map_or(0.0, |p| p.value())
                    }
                    _ => 0.0,
                })
        };
        (
            value("sigillr.index.rebuild.duration"),
            value("sigillr.index.rebuild.last_success"),
        )
    };

    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db)
        .await
        .with_metrics(Metrics::new(&provider.meter("sigillr")));
    assert_eq!(gauges().1, 0.0, "nothing before a build");
    let c = reg
        .register(register_request(1, now()), now())
        .expect("register");
    ix.rebuild(reader, c.commit).await.expect("rebuild");
    let after = gauges();
    assert!(
        after.0 > 0.0 && after.1 > 1.0e9,
        "both gauges set: {after:?}"
    );

    // A failed build (a commit the registry does not have) records nothing new.
    let bogus: CommitId = "0123456789abcdef0123456789abcdef01234567"
        .parse()
        .expect("a commit id");
    assert!(ix.rebuild(reader, bogus).await.is_err());
    assert_eq!(gauges(), after, "gauges untouched after a failed rebuild");
}

/// `ensure` catches up a schema prepared by the migration job and swaps it in.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ensure_swaps_prepared_schema() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    reg.register(register_request(1, now()), now())
        .expect("register");
    let prepared_at = reg.head();
    let report = ix.prepare(reader, prepared_at).await.expect("prepare");
    assert_eq!(report.identities, 1);
    // Preparing twice is safe.
    ix.prepare(reader, prepared_at)
        .await
        .expect("prepare again");
    assert!(
        matches!(ix.state().await, Err(IndexError::Empty)),
        "prepare does not swap"
    );

    reg.register(register_request(2, now()), now())
        .expect("register");
    let state = ix.ensure(reader, reg.head()).await.expect("ensure");
    assert_eq!(state.commit, reg.head());
    assert_eq!(state.built_from, prepared_at, "the prepared build was used");
    let dump = ix.dump().await.expect("dump");
    assert_eq!(dump.identities.len(), 2);
}

/// `state` names the commit after a rebuild; a schema from other migrations is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rebuild_records_state_and_schema_hash() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    assert!(matches!(ix.state().await, Err(IndexError::Empty)));
    reg.register(register_request(1, now()), now())
        .expect("register");
    ix.rebuild(reg.reader(), reg.head()).await.expect("rebuild");
    let state = ix.state().await.expect("state");
    assert_eq!((state.commit, state.built_from), (reg.head(), reg.head()));

    db.client()
        .await
        .batch_execute("UPDATE sigillr_index.index_meta SET schema_hash = 'other'")
        .await
        .expect("update");
    assert!(matches!(
        ix.state().await,
        Err(IndexError::SchemaMismatch { .. })
    ));
    // ensure rebuilds a schema it was not built for.
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    assert!(ix.state().await.is_ok());
}

/// DEF-007 R-1: an object whose content does not match its name is never indexed. C's key
/// record blob K is overwritten with the file of B's key record (a valid `KeyRecord`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn index_refuses_substituted_registry_object() {
    use sigillr_store::{Reader, StoreError, layout};
    use sigillr_testkit::tamper;

    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let (a, b) = (register_request(1, now()), register_request(2, now()));
    let b_id = b.user_id.clone();
    reg.register(a, now()).expect("register A");
    let c1 = reg.register(b, now()).expect("register B").commit;
    ix.rebuild(reader, c1).await.expect("rebuild at C1");
    let before = ix.dump().await.expect("dump at C1");
    assert_eq!(before.commit, c1);

    let c = register_request(3, now());
    let c_id = c.user_id.clone();
    let c2 = reg.register(c, now()).expect("register C").commit;
    let fp_c = first_key(reg, &c_id);
    let fp_b = first_key(reg, &b_id);
    let k = tamper::blob_at(tr.path(), c2, &layout::key_file(&c_id, &fp_c));
    let kb = tamper::blob_at(tr.path(), c2, &layout::key_file(&b_id, &fp_b));
    tamper::substitute(tr.path(), &k, &kb);
    let mismatch = |e: IndexError| match e {
        IndexError::Store(StoreError::ObjectMismatch { id }) => assert_eq!(id, k.to_string()),
        other => panic!("expected ObjectMismatch naming {k}, got {other:?}"),
    };

    // (1) the apply is refused, naming K, and nothing of C is indexed
    mismatch(ix.apply(reader, c2).await.expect_err("apply refused"));
    assert_eq!(ix.state().await.expect("state").commit, c1);
    let after = ix.dump().await.expect("dump");
    assert!(
        after.identities.iter().all(|i| i.record.user_id != c_id),
        "C indexed"
    );
    assert!(
        after.keys.iter().all(|(owner, _)| *owner != c_id),
        "a key indexed under C"
    );
    assert_eq!(after.keys, before.keys);

    // (2) the reader is now not verified: the next apply reads nothing
    match ix.apply(reader, c2).await.expect_err("apply refused again") {
        IndexError::Store(StoreError::NotVerified { fault }) => {
            assert_eq!(fault, sigillr_store::Fault::ObjectMismatch(k))
        }
        other => panic!("expected NotVerified, got {other:?}"),
    }

    // (3) a fresh reader (a new integrity) still refuses K on a rebuild; the live schema stays
    let fresh = Reader::open(tr.path(), reader.trusted()).expect("fresh reader");
    mismatch(ix.rebuild(&fresh, c2).await.expect_err("rebuild refused"));
    assert_eq!(ix.state().await.expect("state").commit, c1);
    assert_eq!(ix.dump().await.expect("dump").keys, before.keys);

    // (4) and so does a prepare
    let fresh2 = Reader::open(tr.path(), reader.trusted()).expect("fresh reader");
    mismatch(ix.prepare(&fresh2, c2).await.expect_err("prepare refused"));
}

/// Registers two identities on a fresh registry and indexes the second commit: (c1, c2).
async fn indexed_at_second(reg: &Registry, ix: &Index) -> (CommitId, CommitId) {
    let c1 = reg
        .register(register_request(1, now()), now())
        .expect("register 1")
        .commit;
    let c2 = reg
        .register(register_request(2, now()), now())
        .expect("register 2")
        .commit;
    ix.ensure(reg.reader(), c2).await.expect("ensure at c2");
    (c1, c2)
}

/// A reader of `reg`'s repository with no floor and a fresh integrity.
fn bare_reader(reg: &Registry) -> sigillr_store::Reader {
    sigillr_store::Reader::open(reg.reader().path(), reg.reader().trusted()).expect("reader")
}

/// DEF-008 R-2: applying a head behind the index's commit is refused; nothing is rebuilt.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn apply_refuses_head_behind_index_commit() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let (c1, c2) = indexed_at_second(reg, &ix).await;
    let reader = bare_reader(reg);
    match ix.apply(&reader, c1).await {
        Err(IndexError::Store(sigillr_store::StoreError::RolledBack { recorded, head })) => {
            assert_eq!((recorded, head), (c2, c1))
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(ix.state().await.expect("state").commit, c2);
    assert_eq!(
        reader.integrity().not_verified(),
        Some(sigillr_store::Fault::RolledBack {
            recorded: c2,
            head: c1
        })
    );
}

/// DEF-008 R-2: a full rebuild at a head behind the live index's commit is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rebuild_refuses_head_behind_live_commit() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let (c1, c2) = indexed_at_second(reg, &ix).await;
    let reader = bare_reader(reg);
    match ix.rebuild(&reader, c1).await {
        Err(IndexError::Store(sigillr_store::StoreError::RolledBack { recorded, head })) => {
            assert_eq!((recorded, head), (c2, c1))
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(ix.state().await.expect("state").commit, c2);
    // a rebuild at the index's own commit, or a descendant, is fine
    let fresh = bare_reader(reg);
    ix.rebuild(&fresh, c2).await.expect("rebuild at c2");
    assert_eq!(ix.floor().await.expect("floor"), Some(c2));
}

/// DEF-008 R-3: `discard` drops the live and the next schema; the floor is gone with them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn discard_drops_both_schemas() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    assert_eq!(ix.floor().await.expect("floor"), None);
    let (_c1, c2) = indexed_at_second(reg, &ix).await;
    ix.prepare(reg.reader(), c2).await.expect("prepare next");
    let before = ix.status().await.expect("status");
    assert!(before.live_hash.is_some() && before.next_hash.is_some());
    assert_eq!(ix.floor().await.expect("floor"), Some(c2));
    let mut rx = ix.watch_applied();
    assert_eq!(*rx.borrow_and_update(), Some(c2));

    ix.discard().await.expect("discard");
    let after = ix.status().await.expect("status");
    assert_eq!((after.live_hash, after.next_hash), (None, None));
    assert_eq!(ix.floor().await.expect("floor"), None);
    assert_eq!(ix.applied(), None);
    assert!(rx.has_changed().expect("sender alive"));
}

/// DEF-027 R-7: one statement answers every candidate form, as a key and as a subkey: a key's
/// own fingerprint before any subkey, and the candidates in their order within each; a miss
/// returns the index's commit. Each answer equals `key`'s or `key_by_subkey`'s.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_by_any_answers_every_form_in_one_statement() {
    use sigillr_index::KeyMatch;
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let (a_id, b_id) = (user_id(1), user_id(2));
    reg.register(register_request(1, now()), now())
        .expect("register a");
    reg.register(register_request(2, now()), now())
        .expect("register b");
    let a = first_key(reg, &a_id);
    let b = first_key(reg, &b_id);
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let fp = |seed: &str| -> Fingerprint {
        format!(
            "sha256:{}",
            hex(&sigillr_model::id::sha256(seed.as_bytes()))
        )
        .parse()
        .expect("fingerprint")
    };
    let (s, x, y) = (fp("subkey of b"), fp("x"), fp("y"));
    // B lists subkey S: the alias row the projection writes for a listed subkey.
    db.client()
        .await
        .execute(
            "INSERT INTO sigillr_index.key_alias (fingerprint, primary_fingerprint) VALUES ($1, $2)",
            &[&s.to_string(), &b.to_string()],
        )
        .await
        .expect("alias");
    let head = reg.head();

    let (found, commit) = ix.key_by_any(&[x, a]).await.expect("[x, A]");
    let (answer, how) = found.expect("A found");
    assert_eq!(
        (answer.key.fingerprint, how, commit),
        (a, KeyMatch::Primary, head)
    );
    assert_eq!(Some(answer), ix.key(&a).await.expect("key A").0);

    let (found, _) = ix.key_by_any(&[s, a]).await.expect("[S, A]");
    let (answer, how) = found.expect("A found before the subkey");
    assert_eq!((answer.key.fingerprint, how), (a, KeyMatch::Primary));

    let (found, _) = ix.key_by_any(&[x, s]).await.expect("[x, S]");
    let (answer, how) = found.expect("B found by its subkey");
    assert_eq!((answer.key.fingerprint, how), (b, KeyMatch::Subkey));
    assert_eq!(
        Some(answer),
        ix.key_by_subkey(&s).await.expect("subkey S").0
    );

    let (found, commit) = ix.key_by_any(&[x, y]).await.expect("[x, y]");
    assert!(found.is_none());
    assert_eq!(commit, head);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// DEF-027 R-8: a start with a live index built from this release's migrations applies the
/// commits since the index's commit and does not rebuild it: the state's commit moves to the new
/// head while `built_from` and `built_at` stay those of the first build.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ensure_on_current_index_applies_without_rebuild() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    reg.register(register_request(1, now()), now())
        .expect("register");
    let c1 = reg.head();
    let first = index_on(&db).await;
    let built = first.ensure(reg.reader(), c1).await.expect("first ensure");
    assert_eq!((built.commit, built.built_from), (c1, c1));
    drop(first);

    reg.register(register_request(2, now()), now())
        .expect("register");
    let c2 = reg.head();
    assert_ne!(c1, c2);
    // A restart: a new process's index on the same database.
    let restarted = index_on(&db).await;
    let state = restarted.ensure(reg.reader(), c2).await.expect("ensure");
    assert_eq!(state.commit, c2);
    assert_eq!(state.built_from, c1, "the index was rebuilt");
    assert_eq!(state.built_at, built.built_at, "the index was rebuilt");
    assert!(
        restarted
            .key(&first_key(reg, &user_id(2)))
            .await
            .expect("key")
            .0
            .is_some(),
        "the commit since the index's commit was not applied"
    );
}

/// FEAT-044 R-2 (supporting): the NIP-05 key is returned while the name is on, a key is set
/// and the identity is `active` or `disabling`; never when off, keyless, `disabled` or
/// `retired`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn index_nip05_only_while_enabled() {
    use sigillr_model::{IdentityStatus, Mapping, OpKind};
    const HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure");
    let req = register_request(1, now());
    let alice = req.user_id.clone();
    let c = reg.register(req, now()).expect("register");
    ix.apply(reader, c.commit).await.expect("apply");

    // Sets the identity's flag, key and status in one commit, then brings the index to it.
    let ix = &ix;
    let set = |on: bool, key: Option<&str>, status: IdentityStatus| {
        let key = key.map(str::to_owned);
        let alice = alice.clone();
        async move {
            let c = reg
                .commit(&alice, now(), move |e| {
                    let mut r = e.identity().cloned().expect("identity");
                    r.nip05 = on;
                    r.nip05_pubkey = key;
                    r.status = status;
                    e.put_identity(r)?;
                    e.push_op(
                        OpKind::new_static("nip05_set"),
                        By::User,
                        None,
                        Mapping::new(),
                    )?;
                    Ok(())
                })
                .expect("commit");
            ix.apply(reader, c.commit).await.expect("apply");
            c.commit
        }
    };

    // Off by default.
    let (key, commit) = ix.nip05_pubkey(&alice).await.expect("query");
    assert_eq!((key, commit), (None, reg.head()));
    // On with a key, active and disabling.
    let c = set(true, Some(HEX), IdentityStatus::Active).await;
    assert_eq!(
        ix.nip05_pubkey(&alice).await.expect("query"),
        (Some(HEX.to_owned()), c)
    );
    set(true, Some(HEX), IdentityStatus::Disabling).await;
    assert_eq!(
        ix.nip05_pubkey(&alice).await.expect("query").0.as_deref(),
        Some(HEX)
    );
    // On, but no key.
    set(true, None, IdentityStatus::Active).await;
    assert_eq!(ix.nip05_pubkey(&alice).await.expect("query").0, None);
    // Off with a key left in the record.
    set(false, Some(HEX), IdentityStatus::Active).await;
    assert_eq!(ix.nip05_pubkey(&alice).await.expect("query").0, None);
    // Disabled, then retired, with the flag and key still set.
    set(true, Some(HEX), IdentityStatus::Disabled).await;
    assert_eq!(ix.nip05_pubkey(&alice).await.expect("query").0, None);
    set(true, Some(HEX), IdentityStatus::Retired).await;
    assert_eq!(ix.nip05_pubkey(&alice).await.expect("query").0, None);
    // An unknown user: none, with the commit.
    let (key, commit) = ix.nip05_pubkey(&user_id(9)).await.expect("query");
    assert_eq!((key, commit), (None, reg.head()));
}

/// FTR-024 R-1: a build on four reader threads writes the same rows as a build on one, over
/// 2,500 identities of which some keys are revoked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn parallel_build_matches_serial_build() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let ids = sigillr_testkit::fixtures::register_n(reg, 2500, now());
    let later = now() + time::Duration::hours(1);
    for id in ids.iter().step_by(50) {
        let fp = first_key(reg, id);
        reg.revoke_key(id, &fp, By::User, "user", None, later)
            .expect("revoke");
    }
    let db = TestDb::new();
    let ix = index_on(&db).await;
    let build = |threads| BuildOptions {
        threads: Some(threads),
        ..BuildOptions::default()
    };
    let one = ix
        .rebuild_with(reader, reg.head(), build(1))
        .await
        .expect("one thread");
    let serial = ix.dump().await.expect("dump serial");
    let four = ix
        .rebuild_with(reader, reg.head(), build(4))
        .await
        .expect("four threads");
    let parallel = ix.dump().await.expect("dump parallel");
    assert_eq!(one.identities, 2500);
    assert_eq!((four.identities, four.keys), (one.identities, one.keys));
    assert_eq!(serial.identities.len(), 2500);
    assert_eq!(
        serial, parallel,
        "the rows do not depend on the thread count"
    );
}

/// FTR-024 R-2: a build whose final step is slow keeps beating, so the start file's count keeps
/// moving.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn silent_final_step_keeps_beating() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let tr = TempRegistry::new();
    let reg = tr.registry();
    sigillr_testkit::fixtures::register_n(reg, 500, now());
    let db = TestDb::new();
    let progress = Progress::new();
    let ix = index_on(&db).await.with_progress(progress.clone());

    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (progress, stop) = (progress.clone(), Arc::clone(&stop));
        tokio::spawn(async move {
            let (mut last, mut moved) = (progress.snapshot(), Instant::now());
            let mut longest = Duration::ZERO;
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let now = progress.snapshot();
                if now != last {
                    last = now;
                    moved = Instant::now();
                }
                // only the final step counts: every identity is written, nothing is left to count
                if now.total > 0 && now.done == now.total {
                    longest = longest.max(moved.elapsed());
                }
            }
            longest
        })
    };
    let opts = BuildOptions {
        threads: Some(2),
        pulse_every: Duration::from_millis(200),
        final_step_delay: Duration::from_secs(3),
    };
    let report = ix
        .rebuild_with(reg.reader(), reg.head(), opts)
        .await
        .expect("rebuild");
    stop.store(true, Ordering::Relaxed);
    let longest = sampler.await.expect("sampler");
    assert!(report.seconds >= 3.0, "the final step was slowed");
    assert!(
        longest < Duration::from_secs(1),
        "the count stood still for {longest:?}"
    );
}

/// FTR-024 R-5: the build's gauges end at the identities written, of the identities to write.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn build_reports_progress_gauges() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    let tr = TempRegistry::new();
    let reg = tr.registry();
    sigillr_testkit::fixtures::register_n(reg, 1200, now());
    let db = TestDb::new();
    let ix = index_on(&db)
        .await
        .with_metrics(Metrics::new(&provider.meter("sigillr")));
    ix.rebuild(reg.reader(), reg.head()).await.expect("rebuild");
    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let value = |name: &str| -> u64 {
        rm.scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .map_or(0, |m| match m.data() {
                AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                    g.data_points().last().map_or(0, |p| p.value())
                }
                _ => 0,
            })
    };
    assert_eq!(value("sigillr.index.build.identities_total"), 1200);
    assert_eq!(value("sigillr.index.build.identities_done"), 1200);
}

fn policy(at: OffsetDateTime) -> sigillr_model::LifecyclePolicy {
    sigillr_model::LifecyclePolicy {
        legacy_binding_until: at + time::Duration::days(395),
        binding_life_days: 395,
        confirm_window_days: 60,
        park_after_days: 365,
        written: at,
    }
}

/// FTR-022: keys carry their effective binding end (the policy's legacy date for a key without
/// its own), identities their latest validity end, and a parked identity leaves `identities`
/// and `keys` for `parked` and `parked_keys`, where its key and user_id are found.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn index_projects_parked_and_binding_columns() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let p = policy(now());
    reg.write_lifecycle_policy(&p, now())
        .expect("policy")
        .expect("written");
    reg.register(register_request(1, now()), now())
        .expect("register");
    let mut own = register_request(2, now());
    let own_end = now() + time::Duration::days(30);
    own.binding_until = Some(own_end);
    reg.register(own, now()).expect("register");
    let (alice, bob) = (user_id(1), user_id(2));
    let (fa, fb) = (first_key(reg, &alice), first_key(reg, &bob));
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure");

    let (a, _) = ix.key(&fa).await.expect("key");
    assert_eq!(
        a.expect("alice").key.binding_until,
        Some(p.legacy_binding_until)
    );
    let (b, _) = ix.key(&fb).await.expect("key");
    assert_eq!(b.expect("bob").key.binding_until, Some(own_end));
    // bob's validity ends first, so he is the first candidate
    let far = now() + time::Duration::days(365 * 50);
    assert_eq!(
        ix.park_candidates(far, 10).await.expect("candidates"),
        [bob.clone(), alice.clone()]
    );
    assert_eq!(
        ix.park_candidates(far, 1).await.expect("candidates"),
        std::slice::from_ref(&bob)
    );
    assert!(
        ix.park_candidates(now(), 10)
            .await
            .expect("candidates")
            .is_empty()
    );

    // park alice
    let later = now() + time::Duration::days(800);
    reg.commit(&alice, later, |e| {
        let id = e.identity().expect("identity").clone();
        let k = e.keys().next().expect("key").clone();
        e.park(sigillr_model::ParkedRecord {
            user_id: id.user_id,
            kind: id.kind,
            proofing: id.proofing,
            parked_at: later,
            no_valid_key_since: p.legacy_binding_until,
            parked_from: e.snapshot().commit,
            last_op: sigillr_model::OpSeq::FIRST,
            keys: vec![sigillr_model::ParkedKey {
                fingerprint: k.fingerprint,
                key_type: k.key_type,
                usage: k.usage,
                algorithm: k.algorithm,
                public_key: k.public_key.clone(),
                not_before: k.not_before,
                not_after: k.not_after,
                binding_until: Some(p.legacy_binding_until),
                issuer: k.issuer,
                status: sigillr_model::EffectiveKeyStatus::Lapsed,
                revoked: None,
            }],
        })
        .map(|_| ())
    })
    .expect("park");
    ix.apply(reader, reg.head()).await.expect("apply");
    assert!(ix.key(&fa).await.expect("key").0.is_none());
    assert!(ix.identity(&alice).await.expect("identity").0.is_none());
    let (pk, commit) = ix.parked_key(&fa).await.expect("parked key");
    let pk = pk.expect("found");
    assert_eq!(pk.user_id, alice);
    assert_eq!(pk.status, sigillr_model::EffectiveKeyStatus::Lapsed);
    assert_eq!(pk.parked_at, later);
    assert_eq!(pk.commit, commit);
    assert_eq!(commit, reg.head());
    let (pi, _) = ix.parked_identity(&alice).await.expect("parked identity");
    let pi = pi.expect("found");
    assert_eq!(pi.record.keys.len(), 1);
    assert_eq!(pi.record.last_op, sigillr_model::OpSeq::new(2));
    assert!(ix.parked_key(&fb).await.expect("parked key").0.is_none());
    assert_eq!(
        ix.park_candidates(far, 10).await.expect("candidates"),
        [bob]
    );

    // a rebuild from empty answers the same
    drop_live_schema(&db).await;
    let ix2 = index_on(&db).await;
    ix2.ensure(reader, reg.head()).await.expect("rebuild");
    assert_eq!(
        ix2.parked_identity(&alice)
            .await
            .expect("parked")
            .0
            .expect("found")
            .record,
        pi.record
    );
}

/// FTR-022: a commit that changes `.sigillr/lifecycle.yaml` makes the incremental apply refuse
/// with `PolicyChanged` (the stored binding ends would be stale), and `ensure` rebuilds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn policy_change_forces_rebuild() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    reg.register(register_request(1, now()), now())
        .expect("register");
    let fa = first_key(reg, &user_id(1));
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure");
    assert_eq!(
        ix.key(&fa)
            .await
            .expect("key")
            .0
            .expect("key")
            .key
            .binding_until,
        None
    );

    let p = policy(now());
    reg.write_lifecycle_policy(&p, now())
        .expect("policy")
        .expect("written");
    let err = ix.apply(reader, reg.head()).await.expect_err("refused");
    assert!(matches!(err, IndexError::PolicyChanged), "{err:?}");
    ix.ensure(reader, reg.head()).await.expect("rebuilt");
    assert_eq!(
        ix.key(&fa)
            .await
            .expect("key")
            .0
            .expect("key")
            .key
            .binding_until,
        Some(p.legacy_binding_until)
    );
}

/// FTR-030 R-1: a verified record's `proof` survives an apply and a full rebuild, and both give
/// equal `identities` rows.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn proof_round_trips_through_the_index() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let reader = reg.reader();
    let db = TestDb::new();
    let ix = index_on(&db).await;
    ix.ensure(reader, reg.head()).await.expect("ensure");
    // only an organisation carries a domain proof (FTR-030)
    let mut req = register_request(1, now());
    req.kind = sigillr_model::Kind::Organisation;
    let acme = req.user_id.clone();
    let c = reg.register(req, now()).expect("register");
    ix.apply(reader, c.commit).await.expect("apply register");
    reg.register(register_request(2, now()), now())
        .expect("register a second, self-asserted");
    let proof = sigillr_model::Proof {
        basis: sigillr_model::ProofBasis::Domain,
        basis_ref: "example.org".to_owned(),
        verified_at: now(),
        expires_at: now() + time::Duration::days(90),
    };
    let p = proof.clone();
    let c = reg
        .commit(&acme, now(), move |e| {
            let mut r = e.identity().expect("identity").clone();
            r.proofing = sigillr_model::Proofing::Verified;
            r.proof = Some(p);
            e.put_identity(r)
        })
        .expect("verify");
    ix.catch_up(reader, c.commit).await.expect("apply verify");
    let (found, _) = ix.identity(&acme).await.expect("identity");
    let found = found.expect("indexed");
    assert_eq!(found.identity.record.proof.as_ref(), Some(&proof));
    let (other, _) = ix.identity(&user_id(2)).await.expect("identity");
    assert_eq!(other.expect("indexed").identity.record.proof, None);
    let a = ix.dump().await.expect("dump A");

    drop_live_schema(&db).await;
    ix.rebuild(reader, reg.head()).await.expect("rebuild");
    let b = ix.dump().await.expect("dump B");
    assert_eq!(a, b, "record for record, the proof included");
    assert!(
        b.identities
            .iter()
            .any(|v| v.record.proof.as_ref() == Some(&proof))
    );
}

/// DEF-044 R-1: the lookup statements are prepared once per connection, so the server plans them
/// once rather than on every request (on the ARM cluster, planning was about four fifths of a
/// key lookup's database time). Each lookup runs twice on a pool of one connection; each
/// statement is then held prepared exactly once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_statements_are_prepared_once_per_connection() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    reg.register(register_request(1, now()), now())
        .expect("register");
    let head = reg.head();
    let mut cfg = IndexConfig::new(SecretString::from(db.url()), db.tls());
    cfg.max_connections = 1;
    let ix = Index::connect(cfg).await.expect("connect");
    ix.ensure(reg.reader(), head).await.expect("ensure");
    let id = user_id(1);
    let fp = first_key(reg, &id);
    for _ in 0..2 {
        assert!(ix.key(&fp).await.expect("key").0.is_some());
        assert!(ix.key_by_any(&[fp]).await.expect("key_by_any").0.is_some());
        ix.key_by_subkey(&fp).await.expect("key_by_subkey");
        assert!(ix.identity(&id).await.expect("identity").0.is_some());
        ix.memberships_of(&id).await.expect("memberships_of");
        ix.parked_key(&fp).await.expect("parked_key");
        ix.parked_identity(&id).await.expect("parked_identity");
    }
    let held = ix.prepared_statements().await.expect("prepared statements");
    for (lookup, marker) in [
        ("key", "LEFT JOIN keys k ON k.fingerprint = $1"),
        ("key_by_any", "unnest($1::text[]) WITH ORDINALITY"),
        (
            "key_by_subkey",
            "LEFT JOIN key_alias a ON a.fingerprint = $1",
        ),
        ("identity", "LEFT JOIN identities i ON i.user_id = $1"),
        ("memberships_of", "x.org_user_id, x.org_pseudonym"),
        (
            "parked_key",
            "LEFT JOIN parked_keys pk ON pk.fingerprint = $1",
        ),
        ("parked_identity", "LEFT JOIN parked p ON p.user_id = $1"),
    ] {
        let n = held.iter().filter(|s| s.contains(marker)).count();
        assert_eq!(n, 1, "{lookup} is prepared once on the connection: {n}");
    }
}
