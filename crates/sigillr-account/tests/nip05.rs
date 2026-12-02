//! Optional NIP-05 names (FEAT-044): the key parser, the local-part alphabet and the commit plan.
//!
//! The parser tests need nothing; the tests that commit run over a real registry, index and
//! private store and need PostgreSQL, as `make test-pg` does.

mod support;

use sigillr_account::nip05::{NIP05_SET, Nip05Error, parse_nostr_key, plan_set, set};
use sigillr_account::{LoggedIn, SignUp, register};
use sigillr_model::{Actor, MemoryAuditSink, Subject, UserId};
use support::{Env, NOW, chain};

/// The NIP-19 pair used while designing: the same 32 bytes as hex and as an npub.
const HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
const NPUB: &str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
/// The example of the current NIP-19 text.
const HEX2: &str = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
const NPUB2: &str = "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6";

/// R-1 (supporting): hex in either case and the npub give the same key; a changed character,
/// a wrong prefix or length, and an x off the curve are refused.
#[test]
fn parse_nostr_key_accepts_hex_and_npub_refuses_off_curve() {
    let k = parse_nostr_key(HEX).expect("hex");
    assert_eq!(k.hex(), HEX);
    assert_eq!(parse_nostr_key(NPUB).expect("npub"), k);
    assert_eq!(parse_nostr_key(&HEX.to_uppercase()).expect("upper hex"), k);
    assert_eq!(
        parse_nostr_key(&NPUB.to_uppercase()).expect("upper npub"),
        k
    );
    assert_eq!(parse_nostr_key(&format!(" {NPUB}\n")).expect("trimmed"), k);
    assert_eq!(parse_nostr_key(NPUB2).expect("npub2").hex(), HEX2);

    // One character changed: the checksum refuses it.
    let mut bad = NPUB.to_owned();
    bad.replace_range(10..11, if &NPUB[10..11] == "q" { "p" } else { "q" });
    assert!(matches!(parse_nostr_key(&bad), Err(Nip05Error::NotAKey)));
    // Mixed case.
    let mixed = format!("N{}", &NPUB[1..]);
    assert!(matches!(parse_nostr_key(&mixed), Err(Nip05Error::NotAKey)));
    // Another human-readable part, same data and a checksum of its own: still refused.
    assert!(matches!(
        parse_nostr_key(&NPUB.replacen("npub", "nsec", 1)),
        Err(Nip05Error::NotAKey)
    ));
    // A wrong data length: 63 and 65 hex characters, and an npub cut short.
    assert!(matches!(
        parse_nostr_key(&HEX[..63]),
        Err(Nip05Error::NotAKey)
    ));
    assert!(matches!(
        parse_nostr_key(&format!("{HEX}0")),
        Err(Nip05Error::NotAKey)
    ));
    assert!(matches!(
        parse_nostr_key(&NPUB[..NPUB.len() - 1]),
        Err(Nip05Error::NotAKey)
    ));
    assert!(matches!(parse_nostr_key(""), Err(Nip05Error::NotAKey)));
    assert!(matches!(
        parse_nostr_key(&"g".repeat(64)),
        Err(Nip05Error::NotAKey)
    ));
    // Not on secp256k1: an x above the field prime, and x = 5 (5^3 + 7 is not a square).
    assert!(matches!(
        parse_nostr_key(&"ff".repeat(32)),
        Err(Nip05Error::NotOnCurve)
    ));
    assert!(matches!(
        parse_nostr_key(&format!("{}05", "0".repeat(62))),
        Err(Nip05Error::NotOnCurve)
    ));
}

/// R-1 (supporting): every character a user_id may hold is in NIP-05's local-part alphabet
/// `a-z0-9-_.`, so every user_id is a valid name; fails if the user_id grammar ever widens.
#[test]
fn nip05_local_part_alphabet_matches_user_ids() {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c);
    for b in 0u8..=127 {
        let c = char::from(b);
        if UserId::from_registry(&format!("a{c}")).is_ok() {
            assert!(
                allowed(c),
                "user_id accepts {c:?}, outside NIP-05's alphabet"
            );
        }
        if UserId::from_registry(&format!("{c}a")).is_ok() {
            assert!(
                allowed(c),
                "user_id accepts {c:?} first, outside NIP-05's alphabet"
            );
        }
    }
    assert!(UserId::from_registry("alice").is_ok());
}

pub async fn signed_up(env: &Env, cert: &str, user_id: &str) -> LoggedIn {
    register(
        &env.deps,
        env.checked(cert).await,
        SignUp {
            user_id: user_id.to_owned(),
            pseudonym: None,
            notice: Some(sigillr_account::NoticeAck::of(
                &sigillr_account::notice::CURRENT,
            )),
        },
    )
    .await
    .expect("registered");
    // FTR-022: a sign-up is held provisional; publish it so the identity is bound and can log in.
    let fp = env.checked(cert).await.cert.fingerprint;
    sigillr_account::provisional::publish_with(&env.deps, &fp, false, || Ok(()))
        .await
        .expect("published");
    env.login
        .login(Some(&chain(cert)), None)
        .await
        .expect("login")
}

/// R-2 (supporting): turning the name off clears the key at head; the commit before keeps it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_turned_off_clears_key_at_head_keeps_history() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = &env.deps;
    let key = parse_nostr_key(HEX).expect("key");
    let login = who.key_fingerprint;
    let ops_head = |c| {
        d.reader
            .snapshot(c)
            .expect("snapshot")
            .identity(&who.user_id)
            .expect("read")
            .expect("identity")
    };
    let seen = ops_head(d.registry.head()).ops.last().map(|o| o.seq);
    let on = d
        .registry
        .commit(&who.user_id, NOW, move |e| {
            plan_set(e, seen, true, Some(&key), &login)
        })
        .expect("enabled");
    let dir = ops_head(on.commit);
    assert!(dir.identity.nip05);
    assert_eq!(dir.identity.nip05_pubkey.as_deref(), Some(HEX));
    let op = dir.ops.last().expect("op");
    assert_eq!(op.op, NIP05_SET);
    assert_eq!(op.key, Some(login));
    assert!(matches!(
        op.detail.get("enabled"),
        Some(sigillr_model::Value::Bool(true))
    ));
    assert!(!format!("{:?}", op.detail).contains(HEX), "key in the op");

    let seen = dir.ops.last().map(|o| o.seq);
    let off = d
        .registry
        .commit(&who.user_id, NOW, move |e| {
            plan_set(e, seen, false, None, &login)
        })
        .expect("disabled");
    assert_eq!(off.parent, on.commit);
    let head = ops_head(off.commit);
    assert!(!head.identity.nip05);
    assert_eq!(head.identity.nip05_pubkey, None);
    assert_eq!(
        ops_head(off.parent).identity.nip05_pubkey.as_deref(),
        Some(HEX),
        "history keeps the key"
    );
}

/// The ops head of `user` at the registry's head.
fn ops_head(env: &Env, user: &UserId) -> Option<sigillr_model::OpSeq> {
    env.deps
        .reader
        .snapshot(env.deps.registry.head())
        .expect("snapshot")
        .identity(user)
        .expect("read")
        .expect("identity")
        .ops
        .last()
        .map(|o| o.seq)
}

/// R-1 (write half): an identity that has not acknowledged the current notice gets `Notice`,
/// and nothing is committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_enable_without_ack_commits_nothing() {
    let env = Env::new().await;
    let alice = signed_up(&env, "s1", "alice").await;
    // bob is registered straight through the registry, with no acknowledgement op.
    let key = sigillr_testkit::keys::new_key(sigillr_testkit::keys::Alg::P256, NOW);
    let bob = LoggedIn {
        user_id: UserId::from_registry("bob").expect("user_id"),
        key_fingerprint: key.fingerprint,
        ..alice.clone()
    };
    env.deps
        .registry
        .register(
            sigillr_store::Register {
                user_id: bob.user_id.clone(),
                kind: sigillr_model::Kind::Person,
                pseudonym: None,
                tags: Vec::new(),
                key,
                notice_version: None,
                binding_until: None,
            },
            NOW,
        )
        .expect("register");
    let before = env.deps.registry.head();
    let seen = ops_head(&env, &bob.user_id);
    let key = parse_nostr_key(HEX).expect("key");
    let r = set(&env.deps, &bob, seen, true, Some(key), None).await;
    assert!(matches!(r, Err(Nip05Error::Notice(_))), "{r:?}");
    assert_eq!(env.deps.registry.head(), before, "something was committed");
    // With the acknowledgement, the same request commits.
    let ack = sigillr_account::NoticeAck::of(&sigillr_account::notice::CURRENT);
    let c = set(&env.deps, &bob, seen, true, Some(key), Some(&ack))
        .await
        .expect("set")
        .expect("a commit");
    assert_eq!(env.deps.registry.head(), c);
}

/// R-1 (write half): an edit between the page and the submission gives `Conflict`, with
/// nothing committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_set_conflict_on_stale_ops_head() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let key = parse_nostr_key(HEX).expect("key");
    let page_seen = ops_head(&env, &who.user_id);
    // Another tab turns it on meanwhile.
    set(&env.deps, &who, page_seen, true, Some(key), None)
        .await
        .expect("set")
        .expect("a commit");
    let head = env.deps.registry.head();
    let other = parse_nostr_key(HEX2).expect("key");
    let r = set(&env.deps, &who, page_seen, true, Some(other), None).await;
    assert!(matches!(r, Err(Nip05Error::Conflict)), "{r:?}");
    assert_eq!(env.deps.registry.head(), head, "something was committed");
}

/// R-1 (write half): setting the stored state again commits nothing and needs no
/// acknowledgement; turning on without a key is `KeyRequired`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_noop_when_unchanged() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let head = env.deps.registry.head();
    let seen = ops_head(&env, &who.user_id);
    // Off, and off again.
    assert_eq!(
        set(&env.deps, &who, seen, false, None, None)
            .await
            .expect("no change"),
        None
    );
    assert_eq!(env.deps.registry.head(), head);
    assert!(matches!(
        set(&env.deps, &who, seen, true, None, None).await,
        Err(Nip05Error::KeyRequired)
    ));
    let key = parse_nostr_key(HEX).expect("key");
    set(&env.deps, &who, seen, true, Some(key), None)
        .await
        .expect("set")
        .expect("a commit");
    let head = env.deps.registry.head();
    // On with the same key, from the npub form, even with a stale ops head: nothing.
    let same = parse_nostr_key(NPUB).expect("npub");
    assert_eq!(
        set(&env.deps, &who, seen, true, Some(same), None)
            .await
            .expect("no change"),
        None
    );
    assert_eq!(env.deps.registry.head(), head);
}

/// R-1 (write half): one `nip05.enabled` and one `nip05.disabled`, naming the user and the
/// commit, with no key text anywhere in the events.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_events_emit_audit() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let sink = std::sync::Arc::new(MemoryAuditSink::new());
    let d = sigillr_account::AccountDeps {
        audit: sink.clone(),
        ..env.deps.clone()
    };
    let key = parse_nostr_key(HEX).expect("key");
    let on = set(
        &d,
        &who,
        ops_head(&env, &who.user_id),
        true,
        Some(key),
        None,
    )
    .await
    .expect("set")
    .expect("a commit");
    let off = set(&d, &who, ops_head(&env, &who.user_id), false, None, None)
        .await
        .expect("set")
        .expect("a commit");
    let events = sink.events();
    let kinds: Vec<&str> = events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, ["nip05.enabled", "nip05.disabled"]);
    for (e, c) in events.iter().zip([on, off]) {
        assert_eq!(
            e.subjects,
            vec![Subject::User(who.user_id.clone()), Subject::Commit(c)]
        );
        assert_eq!(e.actor, Actor::User(who.user_id.clone()));
    }
    let dump = format!("{events:?}");
    assert!(!dump.contains(HEX), "key in the audit");
    assert!(!dump.contains(&NPUB[5..]), "key in the audit");
}
