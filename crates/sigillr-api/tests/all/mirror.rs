//! A mirror's lookups (FTR-002): the same answers as the online service for the same commit
//! (R-2), the `mirror` block with its staleness (R-3) and the instance it names (R-6).
//! `mirror_answers_match_online_for_same_commit` needs PostgreSQL: run with `make test-pg`.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::Value;
use sigillr_api::{ApiState, IndexSource, LookupSource, SnapshotSource, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, FixedClock, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind,
    Mapping, OpKind, Pseudonym, UserId,
};
use sigillr_store::{NewKey, Reader, Register, Registry};
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;
use tower::ServiceExt;

const UPSTREAM: &str = "https://upstream.test/registry.git";

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

/// The lookup API as a mirror serves it: over the registry `reader`, last synced `synced_at`,
/// with time from `clock`.
fn mirror_app(reader: &Reader, clock: Arc<FixedClock>, synced_at: OffsetDateTime) -> Router {
    router(ApiState::new(
        Arc::new(SnapshotSource::for_tests(
            reader.clone(),
            clock,
            UPSTREAM,
            synced_at,
        )),
        reader.clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    ))
}

async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, Value) {
    let r = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).expect("a JSON body"),
    )
}

fn register(reg: &Registry, id: &str, key: NewKey) -> Fingerprint {
    let fp = key.fingerprint;
    reg.register(
        Register {
            user_id: uid(id),
            kind: Kind::Person,
            pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
            tags: Vec::new(),
            key,
            notice_version: None,
            binding_until: None,
        },
        now(),
    )
    .expect("register");
    fp
}

/// Binds a second key (`key`) to `id`, as the bind op of the write path records it.
fn bind(reg: &Registry, id: &str, rec: KeyRecord) {
    let fp = rec.fingerprint;
    reg.commit(&uid(id), rec.bound.at, move |ed| {
        let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
        ed.put_key(KeyRecord {
            bound: Bound {
                at: rec.bound.at,
                op: seq,
            },
            ..rec
        })
    })
    .expect("bind");
}

/// An SSH signing key record; the registry does not parse the blob.
fn ssh_key(t: OffsetDateTime) -> KeyRecord {
    let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20mirror-answers-match-online-blob";
    KeyRecord {
        fingerprint: Fingerprint::of_ssh_blob(blob),
        key_type: KeyType::Ssh,
        usage: KeyUsage::Signing,
        algorithm: "ssh-ed25519".into(),
        public_key: "ssh-ed25519 AAAA".into(),
        not_before: t,
        not_after: None,
        issuer: Issuer::SelfSigned,
        status: KeyStatus::Active,
        bound: Bound {
            at: t,
            op: sigillr_model::OpSeq::FIRST,
        },
        binding_until: None,
        revoked: None,
        subkeys: Vec::new(),
    }
}

/// A pending recovery of `id` to the (unbound) key `new_key`, as the recovery flow records it.
fn pending_recovery(reg: &Registry, id: &str, new_key: Fingerprint) {
    let t = now();
    let rfc = |t: OffsetDateTime| {
        t.format(&time::format_description::well_known::Rfc3339)
            .expect("rfc3339")
    };
    let mut nk = Mapping::new();
    nk.insert("fingerprint", new_key.to_string());
    let mut detail = Mapping::new();
    detail.insert("state", "pending");
    detail.insert("recovery_id", "0123456789abcdef0123456789abcdef");
    detail.insert("new_key", sigillr_model::Value::Map(nk));
    detail.insert("authorised_by", "recovery_code");
    detail.insert("requested_at", rfc(t));
    detail.insert("effective_after", rfc(t + time::Duration::days(7)));
    reg.commit(&uid(id), t, move |ed| {
        ed.push_op(OpKind::new_static("recovery"), By::User, None, detail)
            .map(|_| ())
    })
    .expect("recovery");
}

/// An answer without what may differ between two reads of the same commit: when it was
/// checked, and the mirror block.
fn comparable(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.remove("checked_at");
        o.remove("mirror");
    }
    v
}

/// R-2: the same registry commit served by the index and by the mirror's snapshot gives equal
/// JSON for a key, an identity with a revoked key and a pending recovery, an identity with a
/// pending disable and a retired profile, an SSH key and two not-found answers, except the mirror block. No key here is CA-issued, the one stated
/// difference (a mirror answers its `ca_status` as `unknown`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn mirror_answers_match_online_for_same_commit() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    // FTR-022: the lifecycle policy gives every key without its own end the legacy one.
    reg.write_lifecycle_policy(
        &sigillr_model::LifecyclePolicy {
            legacy_binding_until: now() + time::Duration::days(395),
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: now(),
        },
        now(),
    )
    .expect("policy");
    let login = register(reg, "alice", new_key(Alg::P256, now()));
    let ssh = ssh_key(now());
    let ssh_fp = ssh.fingerprint;
    let ssh_text = ssh.public_key.clone();
    assert!(!ssh_text.is_empty());
    bind(reg, "alice", ssh);
    let second = new_key(Alg::P256, now());
    let second_fp = second.fingerprint;
    bind(
        reg,
        "alice",
        KeyRecord {
            fingerprint: second.fingerprint,
            key_type: second.key_type,
            usage: second.usage,
            algorithm: second.algorithm,
            public_key: second.public_key,
            not_before: second.not_before,
            not_after: second.not_after,
            issuer: second.issuer,
            subkeys: second.subkeys,
            ..ssh_key(now())
        },
    );
    reg.revoke_key(&uid("alice"), &second_fp, By::User, "user", None, now())
        .expect("revoke");
    pending_recovery(reg, "alice", new_key(Alg::P256, now()).fingerprint);
    let bob_key = register(reg, "bob", new_key(Alg::P256, now()));
    disabling_and_retired(reg, "bob", bob_key);
    // FTR-022: a key with its own binding end, and a parked identity.
    let carol_key = new_key(Alg::P256, now());
    let carol = carol_key.fingerprint;
    reg.register(
        Register {
            user_id: uid("carol"),
            kind: Kind::Person,
            pseudonym: None,
            tags: Vec::new(),
            key: carol_key,
            notice_version: None,
            binding_until: Some(now() + time::Duration::days(30)),
        },
        now(),
    )
    .expect("register carol");
    let dave = register(reg, "dave", new_key(Alg::P256, now()));
    park(reg, "dave");

    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let online = router(ApiState::new(
        Arc::new(IndexSource::new(
            ix,
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let mirror = mirror_app(reg.reader(), FixedClock::new(now()), now());

    let unknown = Fingerprint::of_spki(b"never registered");
    for path in [
        format!("/v1/keys/{login}"),
        format!("/v1/keys/{second_fp}"),
        format!("/v1/keys/ssh:{}", ssh_fp.hex()),
        "/v1/identities/alice".to_owned(),
        "/v1/identities/bob".to_owned(),
        format!("/v1/keys/{carol}"),
        format!("/v1/keys/{dave}"),
        "/v1/identities/dave".to_owned(),
        format!("/v1/keys/{unknown}"),
        "/v1/identities/nobody".to_owned(),
    ] {
        let (st_on, _, on) = get(&online, &path).await;
        let (st_mi, _, mi) = get(&mirror, &path).await;
        assert_eq!(st_on, st_mi, "{path}");
        if st_mi == StatusCode::OK {
            assert_eq!(mi["mirror"]["upstream"], UPSTREAM, "{path}");
        } else {
            assert!(mi.get("mirror").is_none(), "{path}: {mi}");
        }
        assert_eq!(comparable(on), comparable(mi), "{path}");
    }
    // FTR-005: the key's public_key is in both answers, from the same record.
    let ssh_path = format!("/v1/keys/ssh:{}", ssh_fp.hex());
    for app in [&online, &mirror] {
        let (_, _, k) = get(app, &ssh_path).await;
        assert_eq!(k["public_key"], ssh_text.as_str(), "{k}");
        let (_, _, i) = get(app, "/v1/identities/alice").await;
        let listed = i["keys"]
            .as_array()
            .and_then(|ks| ks.iter().find(|k| k["fingerprint"] == ssh_fp.to_string()))
            .map(|k| k["public_key"].clone());
        assert_eq!(listed, Some(Value::from(ssh_text.as_str())), "{i}");
    }
    let (_, _, alice) = get(&mirror, "/v1/identities/alice").await;
    assert!(alice["identity"]["pending_recovery"].is_object(), "{alice}");
    assert_eq!(alice["keys"].as_array().map(Vec::len), Some(3), "{alice}");
    let (_, _, c) = get(&mirror, &format!("/v1/keys/{carol}")).await;
    assert!(c["binding_until"].is_string(), "{c}");
    let (_, _, d) = get(&mirror, "/v1/identities/dave").await;
    assert_eq!(d["identity"]["status"], "parked", "{d}");
    let (_, _, bob) = get(&mirror, "/v1/identities/bob").await;
    assert!(bob["identity"]["pending_disable"].is_object(), "{bob}");
    assert_eq!(
        bob["identity"]["profile_state"]["state"], "retired",
        "{bob}"
    );
}

/// FTR-022 T17 (supporting R-6): a parked identity's key keeps its public key and its end date,
/// online and on a mirror, so a commit signed while the key was valid still verifies.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn parked_key_lookup_keeps_public_key() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let key = new_key(Alg::P256, now());
    let (text, not_after) = (key.public_key.clone(), key.not_after);
    assert!(!text.is_empty());
    let fp = register(reg, "dave", key);
    park(reg, "dave");

    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let online = IndexSource::new(ix, reg.reader().clone(), Duration::from_secs(2));
    let mirror = SnapshotSource::for_tests(
        reg.reader().clone(),
        FixedClock::new(now()),
        UPSTREAM,
        now(),
    );
    for (what, src) in [
        ("online", &online as &dyn LookupSource),
        ("mirror", &mirror as &dyn LookupSource),
    ] {
        let (answer, _) = src.parked_key(&fp).await.expect("parked key");
        let k = answer.expect("the parked key is found").key;
        assert_eq!(k.public_key, text, "{what}");
        assert_eq!(k.not_after, not_after, "{what}");
        assert_eq!(
            k.status,
            sigillr_model::EffectiveKeyStatus::Lapsed,
            "{what}"
        );
    }
    let (on, _) = online.parked_key(&fp).await.expect("online");
    let (mi, _) = mirror.parked_key(&fp).await.expect("mirror");
    assert_eq!(on.expect("online").key, mi.expect("mirror").key);
}

/// FEAT-036 and FEAT-039 on `id`: its profile retired (pseudonym and tags blanked, a `retire`
/// op), then a disable requested (status `disabling`, a `disable_requested` op).
fn disabling_and_retired(reg: &Registry, id: &str, key: Fingerprint) {
    let t = now();
    reg.commit(&uid(id), t, move |ed| {
        let mut r = ed.identity().cloned().expect("identity");
        r.pseudonym = None;
        r.tags.clear();
        ed.put_identity(r)?;
        ed.push_op(
            sigillr_index::profile::RETIRE,
            By::User,
            Some(key),
            Mapping::new(),
        )?;
        Ok(())
    })
    .expect("retire");
    reg.commit(&uid(id), t, move |ed| {
        let mut r = ed.identity().cloned().expect("identity");
        r.status = sigillr_model::IdentityStatus::Disabling;
        ed.put_identity(r)?;
        let detail = sigillr_index::disable::DisableRequested {
            effective_at: t + time::Duration::hours(48),
            notice: 1,
        }
        .to_detail();
        ed.push_op(
            sigillr_index::disable::DISABLE_REQUESTED,
            By::User,
            Some(key),
            detail,
        )?;
        Ok(())
    })
    .expect("disable requested");
}

/// R-3: a mirror answer carries the commit, the sync time and its staleness: within 24 h of
/// the last sync `stale: false` with no `Warning`; past it `stale: true`, `Warning: 110` and a
/// cache lifetime of at most 60 s. An error answer carries no mirror block.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_answer_carries_commit_sync_time_and_staleness() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let fp = register(reg, "alice", new_key(Alg::P256, now()));
    let synced = now() - time::Duration::hours(1);
    let clock = FixedClock::new(now());
    let app = mirror_app(reg.reader(), clock.clone(), synced);
    let head = reg.head().to_string();

    for path in [format!("/v1/keys/{fp}"), "/v1/identities/alice".to_owned()] {
        let (st, h, body) = get(&app, &path).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["registry_commit"], head, "{path}");
        assert_eq!(body["mirror"]["upstream"], UPSTREAM, "{path}");
        assert_eq!(
            body["mirror"]["synced_at"],
            synced
                .format(&time::format_description::well_known::Rfc3339)
                .expect("rfc3339"),
            "{path}"
        );
        assert_eq!(body["mirror"]["stale"], false, "{path}");
        assert_eq!(body["mirror"]["stale_after_seconds"], 86_400, "{path}");
        assert!(h.get(header::WARNING).is_none(), "{path}");
    }

    clock.advance(time::Duration::hours(24));
    for path in [format!("/v1/keys/{fp}"), "/v1/identities/alice".to_owned()] {
        let (st, h, body) = get(&app, &path).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["mirror"]["stale"], true, "{path}");
        assert_eq!(
            h.get(header::WARNING).and_then(|v| v.to_str().ok()),
            Some("110 - \"Response is stale\""),
            "{path}"
        );
        let cc = h
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let n: u32 = cc
            .strip_prefix("public, max-age=")
            .and_then(|n| n.parse().ok())
            .unwrap_or(u32::MAX);
        assert!(n <= 60, "{path}: {cc}");
        assert_eq!(body["cache_max_age"], n, "{path}");
    }

    let (st, _, body) = get(&app, "/v1/identities/nobody").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(body.get("mirror").is_none(), "{body}");
}

/// R-6: a mirror's answer names the instance whose registry it serves: the origin recorded in
/// the registry, which the sync compared with the pinned instance.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_answer_names_its_instance() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let fp = register(reg, "alice", new_key(Alg::P256, now()));
    let app = mirror_app(reg.reader(), FixedClock::new(now()), now());
    for path in [format!("/v1/keys/{fp}"), "/v1/identities/alice".to_owned()] {
        let (st, _, body) = get(&app, &path).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["instance"], TEST_ORIGIN, "{path}");
    }
}

/// FEAT-046 R-2: the same registry served by the index and by a mirror's snapshot gives the
/// same memberships in the lookups, active organisations only, at the same commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn mirror_memberships_match_online() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let alice = register(reg, "alice", new_key(Alg::P256, now()));
    register(reg, "bob", new_key(Alg::P256, now()));
    for org in ["acme", "gone"] {
        reg.register(
            Register {
                user_id: uid(org),
                kind: Kind::Organisation,
                pseudonym: if org == "acme" {
                    Some(Pseudonym::from_registry("Acme").expect("pseudonym"))
                } else {
                    None
                },
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register organisation");
        let at = now();
        reg.commit(&uid(org), at, move |e| {
            let mut r = e.identity().expect("organisation").clone();
            r.members = vec![uid("alice"), uid("bob")];
            r.admins = vec![uid("bob")];
            e.put_identity(r)?;
            for m in ["alice", "bob"] {
                let mut d = Mapping::new();
                d.insert("member", m);
                e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
            }
            Ok(())
        })
        .expect("members");
    }
    // One organisation is disabled: it reports nothing, online or on a mirror.
    reg.commit(&uid("gone"), now(), |e| {
        let mut r = e.identity().expect("gone").clone();
        r.status = sigillr_model::IdentityStatus::Disabled;
        e.put_identity(r)
    })
    .expect("disable");

    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let online = router(ApiState::new(
        Arc::new(IndexSource::new(
            ix,
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let mirror = mirror_app(reg.reader(), FixedClock::new(now()), now());

    for path in [
        format!("/v1/keys/{alice}"),
        "/v1/identities/alice".to_owned(),
        "/v1/identities/bob".to_owned(),
        "/v1/identities/acme".to_owned(),
    ] {
        let (st_on, _, on) = get(&online, &path).await;
        let (st_mi, _, mi) = get(&mirror, &path).await;
        assert_eq!((st_on, st_mi), (StatusCode::OK, StatusCode::OK), "{path}");
        assert_eq!(on["memberships"], mi["memberships"], "{path}");
        assert_eq!(on["registry_commit"], mi["registry_commit"], "{path}");
    }
    let (_, _, bob) = get(&mirror, "/v1/identities/bob").await;
    let m = bob["memberships"].as_array().expect("memberships");
    assert_eq!(m.len(), 1, "{bob}");
    assert_eq!(m[0]["org_user_id"], "acme");
    assert_eq!(m[0]["org_pseudonym"], "Acme");
    assert_eq!(m[0]["admin"], true);
    let (_, _, alice_id) = get(&online, "/v1/identities/alice").await;
    assert_eq!(alice_id["memberships"][0]["admin"], false);
    // The organisation routes are not lookups: a mirror does not serve them.
    let (st, _, body) = get(&mirror, "/v1/identities/bob/memberships").await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["code"], "not_served_by_a_mirror");
    let (st, _, body) = get(&mirror, "/v1/orgs/acme/members").await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(body["code"], "not_served_by_a_mirror");
}

/// FTR-022: parks `id` as the park job does, with its keys `lapsed`.
fn park(reg: &Registry, id: &str) {
    let t = now();
    reg.commit(&uid(id), t, move |ed| {
        let r = ed.identity().cloned().expect("identity");
        let keys = ed
            .keys()
            .map(|k| sigillr_model::ParkedKey {
                fingerprint: k.fingerprint,
                key_type: k.key_type,
                usage: k.usage,
                algorithm: k.algorithm.clone(),
                public_key: k.public_key.clone(),
                not_before: k.not_before,
                not_after: k.not_after,
                binding_until: k.binding_until,
                issuer: k.issuer.clone(),
                status: sigillr_model::EffectiveKeyStatus::Lapsed,
                revoked: None,
            })
            .collect();
        ed.park(sigillr_model::ParkedRecord {
            user_id: r.user_id,
            kind: r.kind,
            proofing: r.proofing,
            parked_at: t,
            no_valid_key_since: t,
            parked_from: ed.snapshot().commit,
            last_op: sigillr_model::OpSeq::FIRST,
            keys,
        })
        .map(|_| ())
    })
    .expect("park");
}

// ---- FTR-036: membership spans ----

/// Registers `acme` (an organisation) and `members` (persons), lists the members, then ends
/// alice's membership for cause, lists her again, has bob leave, carol removed with reason
/// `ended`, and dave's identity disabled while listed.
fn spans_registry(reg: &Registry) {
    let t = now();
    for (id, kind) in [
        ("acme", Kind::Organisation),
        ("alice", Kind::Person),
        ("bob", Kind::Person),
        ("carol", Kind::Person),
        ("dave", Kind::Person),
    ] {
        reg.register(
            Register {
                user_id: uid(id),
                kind,
                pseudonym: Some(Pseudonym::from_registry("Name").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, t),
                notice_version: None,
                binding_until: None,
            },
            t,
        )
        .expect("register");
    }
    let op = |kind: &'static str, m: &'static str, extra: &[(&'static str, String)]| {
        let mut d = Mapping::new();
        d.insert("member", m);
        for (k, v) in extra {
            d.insert(*k, v.as_str());
        }
        (kind, m, d)
    };
    let rfc = |t: OffsetDateTime| sigillr_model::format::rfc3339(t).expect("rfc3339");
    let steps = vec![
        op("member-add", "alice", &[]),
        op("member-add", "bob", &[]),
        op("member-add", "carol", &[]),
        op("member-add", "dave", &[]),
        op(
            "member-remove",
            "alice",
            &[
                ("reason", "for_cause".to_owned()),
                ("effective_from", rfc(t + time::Duration::seconds(2))),
            ],
        ),
        op("member-add", "alice", &[]),
        op("member-leave", "bob", &[]),
        op("member-remove", "carol", &[("reason", "ended".to_owned())]),
    ];
    for (n, (kind, m, d)) in steps.into_iter().enumerate() {
        let at = t + time::Duration::seconds(n as i64 + 1);
        reg.commit(&uid("acme"), at, move |e| {
            let mut r = e.identity().expect("acme").clone();
            if kind == "member-add" {
                r.members.push(uid(m));
                r.members.sort();
            } else {
                r.members.retain(|x| x.as_str() != m);
            }
            e.put_identity(r)?;
            e.push_op(OpKind::new_static(kind), By::User, None, d)?;
            Ok(())
        })
        .expect("op");
    }
    reg.commit(&uid("dave"), t + time::Duration::seconds(20), |e| {
        let mut r = e.identity().expect("dave").clone();
        r.status = sigillr_model::IdentityStatus::Disabled;
        e.put_identity(r)?;
        e.push_op(
            OpKind::new_static("disable_effective"),
            By::User,
            None,
            Mapping::new(),
        )?;
        Ok(())
    })
    .expect("disable");
}

/// FTR-036 R-3: the index and a mirror over the same commit give the same spans, reasons and
/// vouched-until times for every member, and refuse the same non-organisations.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn mirror_spans_match_index() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    spans_registry(reg);
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let index = IndexSource::new(ix.clone(), reg.reader().clone(), Duration::from_secs(2));
    let mirror = SnapshotSource::for_tests(
        reg.reader().clone(),
        Arc::new(sigillr_model::SystemClock),
        UPSTREAM,
        now(),
    );
    for who in ["alice", "bob", "carol", "dave", "nobody"] {
        let a = index
            .membership_spans(&uid("acme"), &uid(who))
            .await
            .expect("index");
        let b = mirror
            .membership_spans(&uid("acme"), &uid(who))
            .await
            .expect("mirror");
        assert_eq!(a, b, "{who}");
        assert!(a.is_some());
    }
    let alice = index
        .membership_spans(&uid("acme"), &uid("alice"))
        .await
        .expect("index")
        .expect("acme");
    assert!(alice.current.is_some());
    assert_eq!(
        alice.ended[0].reason,
        sigillr_model::RemovalReason::ForCause
    );
    assert!(alice.ended[0].vouched_until < alice.ended[0].to);
    let dave = mirror
        .membership_spans(&uid("acme"), &uid("dave"))
        .await
        .expect("mirror")
        .expect("acme");
    assert_eq!(dave.ended[0].how, sigillr_index::EndedHow::Ended);
    for (org, who) in [("alice", "bob"), ("nobody", "bob")] {
        assert_eq!(
            index
                .membership_spans(&uid(org), &uid(who))
                .await
                .expect("i"),
            None
        );
        assert_eq!(
            mirror
                .membership_spans(&uid(org), &uid(who))
                .await
                .expect("m"),
            None
        );
    }
}

/// FTR-036 R-5: a mirror answers the spans route (unlike the former-members list), with its
/// mirror block.
#[tokio::test]
async fn membership_spans_served_by_a_mirror() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    spans_registry(reg);
    let clock = FixedClock::new(now());
    let app = mirror_app(reg.reader(), clock, now());
    let (st, h, body) = get(&app, "/v1/orgs/acme/members/alice/spans").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        h["sigillr-registry-commit"],
        reg.head().to_string().as_str()
    );
    assert_eq!(body["mirror"]["upstream"], UPSTREAM);
    assert_eq!(body["instance"], TEST_ORIGIN);
    assert_eq!(body["spans"][0]["reason"], "for_cause");
    assert!(body["current"].is_object());
    let (st, _, body) = get(&app, "/v1/orgs/acme/former-members").await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
}
