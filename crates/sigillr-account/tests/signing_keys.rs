//! SSH signing-key parsing, policy and signature checks (FEAT-041 T3, R-1).
//!
//! The ECDSA and RSA fixtures were made once with OpenSSH 10.2 (`ssh-keygen -t <type>` with a
//! comment `someone@example.org`, then `ssh-keygen -Y sign -n sigillr` over [`FIXTURE_MESSAGE`]);
//! the certificate with `ssh-keygen -s <ca> -I test -n alice`. No private key is kept.
//! `parsers_do_not_panic_on_arbitrary_input` is FEAT-041's fuzz check over `parse_ssh` and
//! `verify_ssh` (R-3, supporting).
//!
//! The challenge and bind tests (FEAT-041 T2, T5, T8) run over a real registry, index and
//! private store and need PostgreSQL, as `make test-pg` does.

mod support;

use proptest::prelude::*;
use sigillr_account::signing_keys::ssh::{NAMESPACE, parse_ssh, verify_ssh};
use sigillr_account::signing_keys::{KeyError, KeyPolicy};
use sigillr_model::Fingerprint;
use ssh_key::private::Ed25519Keypair;
use ssh_key::public::{KeyData, SkEd25519};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};

const POLICY: KeyPolicy = KeyPolicy {
    min_rsa_bits: 3072,
    max_key_bytes: 65536,
    max_sig_bytes: 8192,
};

const FIXTURE_MESSAGE: &str = "sigillr-bind-v1\nfixture\n";

const MESSAGE: &str = "sigillr-bind-v1\ninstance: https://sigillr.example\nuser: u-test\nkind: ssh\n\
id: 00000000-0000-4000-8000-000000000001\nnonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
issued: 2026-11-22T10:00:00Z\nexpires: 2026-11-22T10:10:00Z\n";

const P256_PUB: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBB/auyGyI8TVzZiTbMcnBBhYtIbez684EWrudc5GZosYQNRbkCK6/F291D1+AUZePQgJFhQrr47Z8TLtRHoFimc= someone@example.org";
const P256_SIG: &str = "\
-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE\n\
EEH9q7IbIjxNXNmJNsxycEGFi0ht7PrzgRau51zkZmixhA1FuQIrr8Xb3UPX4BRl49CAkW\n\
FCuvjtnxMu1EegWKZwAAAAdzaWdpbGxyAAAAAAAAAAZzaGE1MTIAAABjAAAAE2VjZHNhLX\n\
NoYTItbmlzdHAyNTYAAABIAAAAIEQ6lFU/tGkerLCas4jWNez+v11ELPJjlw+n7v5RueL6\n\
AAAAIGYg9JH8nMsGlfgzyZwX2FX5FPEjig9Adt55eICybTBn\n\
-----END SSH SIGNATURE-----\n";

const P384_PUB: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAVfhUTIfZ+JJknWcac47I/vTH1l//K2WFgz2OPL3ps8gWMWf/26Qu0iadutgOOWVQkwA2Nat8XXh9yubc8OLv780QLCSFpl2Kmu4cZzBEjBMvMxTJaUoA8b+G2pwsPkFQ== someone@example.org";
const P384_SIG: &str = "\
-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAIgAAAATZWNkc2Etc2hhMi1uaXN0cDM4NAAAAAhuaXN0cDM4NAAAAG\n\
EEBV+FRMh9n4kmSdZxpzjsj+9MfWX/8rZYWDPY48vemzyBYxZ//bpC7SJp262A45ZVCTAD\n\
Y1q3xdeH3K5tzw4u/vzRAsJIWmXYqa7hxnMESMEy8zFMlpSgDxv4banCw+QVAAAAB3NpZ2\n\
lsbHIAAAAAAAAABnNoYTUxMgAAAIUAAAATZWNkc2Etc2hhMi1uaXN0cDM4NAAAAGoAAAAx\n\
APkKWQ1SEKtAKllWDkxF9BcOb2uWwVqTaaHpm1lkcEiYKxe+UpV/+2Q5/fq9bMZbuQAAAD\n\
EAiJugGerpllbupdcngR2zIK9SECOXeX7Mospk+hKCd/B3RPmJYL1VdtVO1Nu51TpF\n\
-----END SSH SIGNATURE-----\n";

const P521_PUB: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACCoyvvK22ekFdw+05l0y5t8TwqHpOhghX0sDsQD7LPPUfK87lMT5e+lGtyl+dNOb7YErNjVP+ZxY1tFssJlg/a7AGm16KH+YZM+VOBpUCBNIIQkiXArzwufi7l4MmpbLbbAzDf4Tco98+E1WGMnn5LDJ1yJTw/vCLJD+U5UxrI4iZbKQ== someone@example.org";
const P521_SIG: &str = "\
-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAKwAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQAAAI\n\
UEAIKjK+8rbZ6QV3D7TmXTLm3xPCoek6GCFfSwOxAPss89R8rzuUxPl76Ua3KX5005vtgS\n\
s2NU/5nFjW0WywmWD9rsAabXoof5hkz5U4GlQIE0ghCSJcCvPC5+LuXgyalsttsDMN/hNy\n\
j3z4TVYYyefksMnXIlPD+8IskP5TlTGsjiJlspAAAAB3NpZ2lsbHIAAAAAAAAABnNoYTUx\n\
MgAAAKYAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAIsAAABCAT0Y+dGgFwgdrncmSI6iP1\n\
AZzWyFl0OjAgx2NqqjeHD0XIp3oLixlUUANUWnOm8pAjDVKip8fdq45imaTcJU9d0MAAAA\n\
QXbMKwaBocB0IDQ1EKQT3ueVaty/yh7/VSwxF55AJqybvfUOz1mch0eImI0w7d7UOK3o7G\n\
H1TepQ7XLWiWEt0/QR\n\
-----END SSH SIGNATURE-----\n";

const RSA3072_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCShjCukWgf8FGxSuxhCljB6ePxmFIOoiC1tVRKM088cSZLIxMN6ZGjn80QdFWZ4vjpgVcLGD4TPlo75Fyluv8rGQJUnwuDJfdCxfEO7ZRVwrfcrMr56rH2P+QAA6RezkgGotQl6cUZ92apFcDuexT2pzVtSahi05EvIrE6Bt8kuRh87O1XGREwMHy5w/DWvQHKdNm5z41sq2WtgV6PW5eqq+TbHSXF5YrJF1Aa9Wzkl+Q4KVpQ74iA4npOKIkHvQfQJG4v3ef87oMljxzXUEsWuUYGsiAeHdDqcMPjbiYaHTlWNQitfOTlO03MrdTt1eAt7iFGOnz7fzhov+qF6z2QxYnLdIhdKjsJUkVEPNSdPRgSf/+fFouENnNt5BJ9ul+Up9kGqHmh0O475R7ivz68wTWOQFx+CLvnq1/CLmbU+LMUof5i3hopgdOBausTQi4S7BOG0mYM/7dL1gmjJq2E8lig5B54s/1PSpCqOcPpYqKkQwx1PbUB0lFXphtnnfM= someone@example.org";
const RSA3072_SIG: &str = "\
-----BEGIN SSH SIGNATURE-----\n\
U1NIU0lHAAAAAQAAAZcAAAAHc3NoLXJzYQAAAAMBAAEAAAGBAJKGMK6RaB/wUbFK7GEKWM\n\
Hp4/GYUg6iILW1VEozTzxxJksjEw3pkaOfzRB0VZni+OmBVwsYPhM+WjvkXKW6/ysZAlSf\n\
C4Ml90LF8Q7tlFXCt9ysyvnqsfY/5AADpF7OSAai1CXpxRn3ZqkVwO57FPanNW1JqGLTkS\n\
8isToG3yS5GHzs7VcZETAwfLnD8Na9Acp02bnPjWyrZa2BXo9bl6qr5NsdJcXliskXUBr1\n\
bOSX5DgpWlDviIDiek4oiQe9B9Akbi/d5/zugyWPHNdQSxa5RgayIB4d0Opww+NuJhodOV\n\
Y1CK185OU7Tcyt1O3V4C3uIUY6fPt/OGi/6oXrPZDFict0iF0qOwlSRUQ81J09GBJ//58W\n\
i4Q2c23kEn26X5Sn2QaoeaHQ7jvlHuK/PrzBNY5AXH4Iu+erX8IuZtT4sxSh/mLeGimB04\n\
Fq6xNCLhLsE4bSZgz/t0vWCaMmrYTyWKDkHniz/U9KkKo5w+lioqRDDHU9tQHSUVemG2ed\n\
8wAAAAdzaWdpbGxyAAAAAAAAAAZzaGE1MTIAAAGUAAAADHJzYS1zaGEyLTUxMgAAAYAE1w\n\
roKJFW/EmmCFtRiKjKpH70meohpf5vjUQr3X8eJxzwhzKeVA3Bq/WfPs99GqoDgLFbvJ3t\n\
aIt6DbPR0vLFuQZG8d7MNSyzLKZPQc63i0sQoR3uoLc9aoFcgEBFX5YLQ5phvEBzyzukmP\n\
QyMTAI5KV2EfmRGkwIOz5vJYeL9yv4Ekvc6VdoIbjT9tHEvO19uS3J29c0PmzYJZ5qyqux\n\
lDOFCbYXluxtfpIdwnQnBA2fXxR+LEy4fdyGnZFF/PrCS5nLeK+iHDoUdDKXhobP1lDGF3\n\
V2rrYke7lzdAT8jfXUpLIGUe3yQihINUsY0/+kquPC9JhohWFwaR/oKDVDj0uuTrjU/3ks\n\
HaU6fxyxqPrsxJTq2aZBv0EYLt13H12lPzGGNC1BtbXVoniOyf2RGfopXZwVAO1yObd9ce\n\
SQfUXMtVUN/z9MO0mRzdOhMhGb3jeNt/Qe6gXEyrlikyyr/3936G4FkX7GeYzgEv6gAmIJ\n\
GS1z+iUV66w6WOMuHq4=\n\
-----END SSH SIGNATURE-----\n";

const RSA2048_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCs4JVJp8nelVmsVi7oXMvWvT1R4aYxd9T+9GLnHq1YTSk63WA3mmFEhwdrfYY6a1Gm4Fm7pg0t1uA+h59HOc6EeskVihCeEuxmenqRwbaxR1WDAG+FYoM70EaIiHe0z8VBzcYecHdHNfbbDHniaP471RNNDfveMe82xpArcs2J0N/LcF+YJhPGZIa2OIWQTYYe+fC9uIK7r57R3y37urspywcZ3mN+tzmqapur/8LunacWbr2uALsckzDIXUUO7WicnvZ6ShbKVkED+zf3VHcu5gun0ZxCeITHrybjNRNDQysSslpuWYfADvXLOaZ8pKIM1rklXyNJM92ah9sckrEL someone@example.org";

const CERT_LINE: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAICSJIfl1dDCUMoKctbshOp2K/0aFMzkn8VRlA/pdu4W2AAAAIDoR2xwTbx8jdtrrv7pZmeEPPJr6VacBx0WijZL1iLC2AAAAAAAAAAAAAAABAAAABHRlc3QAAAAJAAAABWFsaWNlAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAjK5hqCXlTNFfGDxN95qW9Vq4adG92BmnBcbukdfSTCAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECo1aWEOBc5ZtxLlWMudxdAijFrKh0FspShZgeKW1XFnfFTbSpT5hVKHxHZeJTYXHTYrnOzlfPuVOS/WRRZVlQB user.pub";

fn ed25519(seed: u8, comment: &str) -> PrivateKey {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
    key.set_comment(comment);
    key
}

fn sign(key: &PrivateKey, namespace: &str, msg: &str) -> String {
    key.sign(namespace, HashAlg::Sha512, msg.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem")
}

#[test]
fn ssh_signature_verifies() {
    let private = ed25519(7, "a@b.c");
    let line = private.public_key().to_openssh().expect("openssh");
    assert!(line.contains("a@b.c"));

    let key = parse_ssh(&line, &POLICY).expect("parse");
    assert_eq!(key.algorithm, "ssh-ed25519");
    assert_eq!(key.bits, None);
    assert!(
        !key.openssh.contains("a@b.c"),
        "comment must be stripped: {}",
        key.openssh
    );
    assert_eq!(key.openssh.split(' ').count(), 2);
    let blob = private.public_key().to_bytes().expect("blob");
    assert_eq!(key.fingerprint, Fingerprint::of_ssh_blob(&blob));

    verify_ssh(&key, MESSAGE, &sign(&private, NAMESPACE, MESSAGE)).expect("verifies");

    let other_bytes = sign(&private, NAMESPACE, "sigillr-bind-v1\nother\n");
    assert_eq!(
        verify_ssh(&key, MESSAGE, &other_bytes),
        Err(KeyError::SignatureInvalid)
    );
    let git_ns = sign(&private, "git", MESSAGE);
    assert_eq!(
        verify_ssh(&key, MESSAGE, &git_ns),
        Err(KeyError::WrongNamespace)
    );
    let by_other_key = sign(&ed25519(8, ""), NAMESPACE, MESSAGE);
    assert_eq!(
        verify_ssh(&key, MESSAGE, &by_other_key),
        Err(KeyError::KeyMismatch)
    );
    assert_eq!(
        verify_ssh(&key, MESSAGE, "not a signature"),
        Err(KeyError::Malformed)
    );
}

#[test]
fn ssh_ecdsa_and_rsa_accepted() {
    for (line, sig, alg, bits) in [
        (P256_PUB, P256_SIG, "ecdsa-sha2-nistp256", None),
        (P384_PUB, P384_SIG, "ecdsa-sha2-nistp384", None),
        (P521_PUB, P521_SIG, "ecdsa-sha2-nistp521", None),
        (RSA3072_PUB, RSA3072_SIG, "ssh-rsa", Some(3072)),
    ] {
        let key = parse_ssh(line, &POLICY).unwrap_or_else(|e| panic!("{alg}: {e:?}"));
        assert_eq!(key.algorithm, alg);
        assert_eq!(key.bits, bits);
        assert!(
            !key.openssh.contains("example.org"),
            "{alg}: comment must be stripped"
        );
        verify_ssh(&key, FIXTURE_MESSAGE, sig).unwrap_or_else(|e| panic!("{alg}: {e:?}"));
        assert_eq!(
            verify_ssh(&key, MESSAGE, sig),
            Err(KeyError::SignatureInvalid),
            "{alg}"
        );
    }
}

#[test]
fn ssh_rsa_below_floor_refused() {
    assert_eq!(
        parse_ssh(RSA2048_PUB, &POLICY),
        Err(KeyError::RsaTooSmall(2048))
    );
    let lower = KeyPolicy {
        min_rsa_bits: 2048,
        ..POLICY
    };
    assert_eq!(
        parse_ssh(RSA2048_PUB, &lower).expect("at the floor").bits,
        Some(2048)
    );
}

#[test]
fn ssh_sk_and_certificate_types_refused() {
    assert_eq!(
        parse_ssh(CERT_LINE, &POLICY),
        Err(KeyError::UnsupportedAlgorithm(
            "ssh-ed25519-cert-v01@openssh.com".into()
        ))
    );

    let private = ed25519(9, "");
    let ed = *private.public_key().key_data().ed25519().expect("ed25519");
    let sk = PublicKey::from(KeyData::SkEd25519(SkEd25519::new(ed, "ssh:")));
    let sk_line = sk.to_openssh().expect("openssh");
    assert_eq!(
        parse_ssh(&sk_line, &POLICY),
        Err(KeyError::UnsupportedAlgorithm(
            "sk-ssh-ed25519@openssh.com".into()
        ))
    );

    assert_eq!(
        parse_ssh("ssh-dss AAAAB3NzaC1kc3MAAAA=", &POLICY),
        Err(KeyError::UnsupportedAlgorithm("ssh-dss".into()))
    );
}

fn base64_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just('A'),
            Just('Q'),
            Just('z'),
            Just('/'),
            Just('+'),
            Just('='),
            Just('\n'),
            any::<char>()
        ],
        0..600,
    )
    .prop_map(|c| c.into_iter().collect())
}

proptest! {
    #[test]
    fn parsers_do_not_panic_on_arbitrary_input(
        raw in proptest::collection::vec(any::<u8>(), 0..2048),
        body in base64_text(),
        name in prop_oneof![
            Just("ssh-ed25519"), Just("ssh-rsa"), Just("ecdsa-sha2-nistp256"),
            Just("sk-ssh-ed25519@openssh.com"), Just("ssh-dss"), Just("x"),
        ],
    ) {
        let text = String::from_utf8_lossy(&raw);
        let _ = parse_ssh(&text, &POLICY);
        let _ = parse_ssh(&format!("{name} {body} c"), &POLICY);
        let _ = parse_ssh(&format!("{name} AAAA{body}"), &POLICY);

        let key = parse_ssh(P256_PUB, &POLICY).expect("fixture");
        let _ = verify_ssh(&key, &text, &text);
        let armored = format!("-----BEGIN SSH SIGNATURE-----\n{body}\n-----END SSH SIGNATURE-----\n");
        let _ = verify_ssh(&key, FIXTURE_MESSAGE, &armored);
        let _ = verify_ssh(&key, &text, P256_SIG);
    }
}

// ---- Challenges and binding (T2, T5, T8), over PostgreSQL ----

use std::sync::Arc;

use sigillr_account::signing_keys::SigningKind;
use sigillr_account::signing_keys::bind::{BindError, BoundKeyInput, bind, plan_bind};
use sigillr_account::signing_keys::challenge::{self, ChallengeError};
use sigillr_account::{AccountConfig, AccountDeps, LoggedIn, SignUp, register_published};
use sigillr_model::{IdentityStatus, MemoryAuditSink, OpKind};
use sigillr_store::{Precondition, StoreError};
use support::{Env, NOW, chain};

async fn signed_up(env: &Env, cert: &str, user_id: &str) -> LoggedIn {
    register_published(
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

/// `env.deps` with the signing-key settings changed by `f`.
fn deps_with(env: &Env, f: impl FnOnce(&mut AccountConfig)) -> AccountDeps {
    let mut cfg = (*env.deps.cfg).clone();
    cfg.signing_keys.instance = "https://sigillr.example".into();
    f(&mut cfg);
    AccountDeps {
        cfg: Arc::new(cfg),
        ..env.deps.clone()
    }
}

/// Issues a challenge to `who` and returns its id and the signature of `key` over it.
async fn signed_challenge(
    d: &AccountDeps,
    who: &LoggedIn,
    key: &PrivateKey,
) -> (uuid::Uuid, String) {
    let c = challenge::issue(d, &who.user_id, SigningKind::Ssh)
        .await
        .expect("issued");
    (c.id, sign(key, NAMESPACE, &c.message))
}

fn line(key: &PrivateKey) -> String {
    key.public_key().to_openssh().expect("openssh")
}

/// R-3: of many concurrent consumes of one challenge exactly one gets its message; the others
/// are told it was used.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn challenge_consume_is_atomic_under_concurrency() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = deps_with(&env, |_| {});
    let c = challenge::issue(&d, &who.user_id, SigningKind::Ssh)
        .await
        .expect("issued");
    assert!(c.message.starts_with(
        "sigillr-bind-v1\ninstance: https://sigillr.example\nuser: alice\nkind: ssh\n"
    ));
    assert!(c.message.contains(&format!("\nid: {}\n", c.id)));
    assert!(c.message.ends_with('\n'));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let d = d.clone();
        let user = who.user_id.clone();
        tasks.push(tokio::spawn(async move {
            challenge::consume(&d, c.id, &user, SigningKind::Ssh).await
        }));
    }
    let mut won = 0;
    for t in tasks {
        match t.await.expect("task") {
            Ok(m) => {
                assert_eq!(m, c.message);
                won += 1;
            }
            Err(ChallengeError::Reused) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!(won, 1);
}

/// R-3: `delete_user` removes the identity's challenges.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_challenges_purged_on_disable() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = deps_with(&env, |_| {});
    let a = challenge::issue(&d, &who.user_id, SigningKind::Ssh)
        .await
        .expect("issued");
    let b = challenge::issue(&d, &who.user_id, SigningKind::Ssh)
        .await
        .expect("issued");
    let n = d.private.delete_user(&who.user_id).await.expect("deleted");
    assert!(n >= 2, "deleted {n}");
    for id in [a.id, b.id] {
        assert!(matches!(
            challenge::consume(&d, id, &who.user_id, SigningKind::Ssh).await,
            Err(ChallengeError::Unknown)
        ));
    }
}

/// R-1: a bind is one commit holding the key record (comment gone) and one `bind` op naming
/// the challenge and the login key; `plan_bind` requires `KeyUnbound` and `OpsHeadIs`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bind_plan_is_one_change_with_preconditions() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = deps_with(&env, |_| {});
    let key = ed25519(11, "alice@example.org");
    let before = d.registry.head();
    let (id, sig) = signed_challenge(&d, &who, &key).await;
    let fp = bind(&d, &who, id, &line(&key), &sig, None)
        .await
        .expect("bound");
    let head = d.registry.head();
    assert_ne!(head, before);
    let snap = d.reader.snapshot(head).expect("snapshot");
    let dir = snap
        .identity(&who.user_id)
        .expect("read")
        .expect("identity");
    let rec = dir.keys.iter().find(|k| k.fingerprint == fp).expect("key");
    assert_eq!(rec.key_type, sigillr_model::KeyType::Ssh);
    assert_eq!(rec.usage, sigillr_model::KeyUsage::Signing);
    assert_eq!(rec.algorithm, "ssh-ed25519");
    assert!(!rec.public_key.contains("example.org"), "comment kept");
    let op = dir.ops.last().expect("op");
    assert_eq!(op.op, OpKind::BIND);
    assert_eq!(op.key, Some(fp));
    assert_eq!(rec.bound.op, op.seq);
    let text = |k: &str| {
        op.detail
            .get(k)
            .and_then(sigillr_model::Value::as_str)
            .map(str::to_owned)
    };
    assert_eq!(text("via").as_deref(), Some("challenge"));
    assert_eq!(text("challenge"), Some(id.to_string()));
    assert_eq!(text("login_key"), Some(who.key_fingerprint.to_string()));
    assert_eq!(
        snap.owner_of(&fp).expect("owner"),
        Some(who.user_id.clone())
    );
    // One commit: its parent is the head before the bind.
    let ops_before = d
        .reader
        .snapshot(before)
        .expect("snapshot")
        .identity(&who.user_id)
        .expect("read")
        .expect("identity")
        .ops
        .len();
    assert_eq!(dir.ops.len(), ops_before + 1);

    // The preconditions, straight through the plan.
    let input = BoundKeyInput::Ssh(parse_ssh(&line(&key), &POLICY).expect("parses"));
    let seen = dir.ops.last().map(|o| o.seq);
    let login = who.key_fingerprint;
    let again = input.clone();
    let r = d.registry.commit(&who.user_id, NOW, move |e| {
        plan_bind(e, seen, &login, &again, uuid::Uuid::nil(), NOW, 20)
    });
    assert!(matches!(
        r,
        Err(StoreError::PreconditionFailed(Precondition::KeyUnbound(_)))
    ));
    let other = BoundKeyInput::Ssh(parse_ssh(&line(&ed25519(12, "")), &POLICY).expect("parses"));
    let stale = dir.ops.first().map(|o| o.seq);
    let r = d.registry.commit(&who.user_id, NOW, move |e| {
        plan_bind(e, stale, &login, &other, uuid::Uuid::nil(), NOW, 20)
    });
    assert!(matches!(
        r,
        Err(StoreError::PreconditionFailed(Precondition::OpsHeadIs(_)))
    ));
    assert_eq!(d.registry.head(), head);
}

/// R-1: the bind's audit events name the user, the key and a reason, never key bytes, the
/// key's comment or the signature.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_bind_emits_audit_without_key_bytes() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let sink = Arc::new(MemoryAuditSink::new());
    let d = AccountDeps {
        audit: sink.clone(),
        ..deps_with(&env, |_| {})
    };
    let key = ed25519(13, "alice@example.org");
    let (id, sig) = signed_challenge(&d, &who, &key).await;
    bind(&d, &who, id, &line(&key), &sig, None)
        .await
        .expect("bound");
    let refused = bind(&d, &who, id, &line(&key), &sig, None).await;
    assert!(matches!(
        refused,
        Err(BindError::Challenge(ChallengeError::Reused))
    ));
    let events = sink.events();
    let kinds: Vec<&str> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        ["key.challenge.issued", "key.bound", "key.bind_refused"]
    );
    let dump = format!("{events:?}");
    let body = line(&key);
    let body = body.split(' ').nth(1).expect("base64");
    assert!(!dump.contains(body), "key bytes in the audit");
    assert!(!dump.contains("example.org"), "key comment in the audit");
    for l in sig.lines().filter(|l| !l.starts_with("-----")) {
        assert!(!dump.contains(l), "signature in the audit");
    }
    assert!(dump.contains("reused_challenge"));
}

/// The bind refuses an identity login would refuse (disabled), with nothing committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bind_refused_for_unusable_identity() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = deps_with(&env, |_| {});
    let key = ed25519(14, "");
    let (id, sig) = signed_challenge(&d, &who, &key).await;
    d.registry
        .commit(&who.user_id, NOW, |e| {
            let mut r = e.identity().cloned().expect("identity");
            r.status = IdentityStatus::Disabled;
            e.put_identity(r)
        })
        .expect("disabled");
    let head = d.registry.head();
    assert!(matches!(
        bind(&d, &who, id, &line(&key), &sig, None).await,
        Err(BindError::NotUsable)
    ));
    assert_eq!(d.registry.head(), head);
}

/// FEAT-036 R-4: once a disable has taken effect, no key is bound to the identity, with
/// nothing committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bind_refused_for_disabled_identity() {
    use sigillr_account::disable::{plan_complete, plan_request};
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    let d = deps_with(&env, |_| {});
    let key = ed25519(16, "");
    let (id, sig) = signed_challenge(&d, &who, &key).await;
    let window = time::Duration::hours(48);
    let fp = who.key_fingerprint;
    let head_seq = |d: &sigillr_account::AccountDeps| {
        let r = &d.reader;
        r.snapshot(r.head().unwrap())
            .unwrap()
            .identity(&who.user_id)
            .unwrap()
            .unwrap()
            .ops
            .last()
            .map(|o| o.seq)
    };
    let seen = head_seq(&d);
    d.registry
        .commit(&who.user_id, NOW, move |e| {
            plan_request(e, seen, NOW, window, &fp)
        })
        .expect("requested");
    let seen = head_seq(&d);
    let late = NOW + window;
    d.registry
        .commit(&who.user_id, late, move |e| {
            plan_complete(e, seen, late).map(|_| ())
        })
        .expect("disabled");
    let head = d.registry.head();
    assert!(matches!(
        bind(&d, &who, id, &line(&key), &sig, None).await,
        Err(BindError::NotUsable)
    ));
    assert_eq!(d.registry.head(), head);
}

/// The per-identity key cap (`SIGILLR_MAX_KEYS_PER_IDENTITY`) refuses through `bind`, with
/// nothing committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bind_refused_over_key_cap() {
    let env = Env::new().await;
    let who = signed_up(&env, "s1", "alice").await;
    // The login key is the identity's one key.
    let d = deps_with(&env, |c| c.signing_keys.max_keys = 1);
    let key = ed25519(15, "");
    let (id, sig) = signed_challenge(&d, &who, &key).await;
    let head = d.registry.head();
    assert!(matches!(
        bind(&d, &who, id, &line(&key), &sig, None).await,
        Err(BindError::TooManyKeys)
    ));
    assert_eq!(d.registry.head(), head);
}
