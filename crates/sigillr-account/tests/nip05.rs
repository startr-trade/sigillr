//! Optional NIP-05 names (FEAT-044): the key parser, the local-part alphabet and the commit plan.
//!
//! The parser tests need nothing; the tests that commit run over a real registry, index and
//! private store and need PostgreSQL, as `make test-pg` does.

mod support;

use sigillr_account::nip05::{NIP05_SET, Nip05Error, parse_nostr_key, plan_set};
use sigillr_account::{LoggedIn, SignUp, register};
use sigillr_model::UserId;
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
