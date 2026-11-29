//! SSH signing-key parsing, policy and signature checks (FEAT-041 T3, R-1).
//!
//! The ECDSA and RSA fixtures were made once with OpenSSH 10.2 (`ssh-keygen -t <type>` with a
//! comment `someone@example.org`, then `ssh-keygen -Y sign -n sigillr` over [`FIXTURE_MESSAGE`]);
//! the certificate with `ssh-keygen -s <ca> -I test -n alice`. No private key is kept.
//! `parsers_do_not_panic_on_arbitrary_input` is FEAT-041's fuzz check over `parse_ssh` and
//! `verify_ssh` (R-3, supporting).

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

    let ed = ed25519(9, "")
        .public_key()
        .key_data()
        .ed25519()
        .expect("ed25519");
    let ed = *ed;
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
