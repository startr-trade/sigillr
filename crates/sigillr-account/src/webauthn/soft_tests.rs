//! The verifier against the software authenticator (`sigillr_testkit::webauthn`), with each
//! part a relying party checks bent in turn.

#![allow(clippy::unwrap_used)]

use ciborium::Value;
use serde_json::json;
use sigillr_testkit::webauthn::SoftAuthenticator;

use super::test_support::{b64u, cbor, int};
use super::{
    CheckError, CredentialRecord, ParsedAssertion, ParsedRegistration, RelyingParty, ShapeError,
};

const RP: &str = "example.org";
const ORIGIN: &str = "https://example.org";
const CH: [u8; 32] = [7; 32];
const HANDLE: [u8; 32] = [9; 32];

fn rp() -> RelyingParty {
    RelyingParty::new(RP, ORIGIN)
}

fn create_opts() -> String {
    json!({"rp": {"id": RP, "name": "Sigillr"}, "challenge": b64u(&CH)}).to_string()
}

fn get_opts() -> String {
    json!({"rpId": RP, "challenge": b64u(&CH)}).to_string()
}

fn unb64(s: &str) -> Vec<u8> {
    data_encoding::BASE64URL_NOPAD.decode(s.as_bytes()).unwrap()
}

/// `json` with `response.<field>` decoded, changed by `f`, and encoded again.
fn bend(json: &str, field: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(json).unwrap();
    let mut b = unb64(v["response"][field].as_str().unwrap());
    f(&mut b);
    v["response"][field] = json!(b64u(&b));
    v.to_string()
}

/// The registration with its attestation object's `authData` changed by `f`.
fn bend_auth_data(json: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
    bend(json, "attestationObject", |att| {
        let mut v: Value = ciborium::de::from_reader(att.as_slice()).unwrap();
        let (_, val) = v
            .as_map_mut()
            .unwrap()
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("authData"))
            .unwrap();
        let Value::Bytes(b) = val else { panic!() };
        f(b);
        *att = cbor(&v);
    })
}

/// The registration with its COSE key replaced by `key` (no extensions follow it).
fn with_cose_key(json: &str, cred_len: usize, key: &Value) -> String {
    bend_auth_data(json, |a| {
        a.truncate(37 + 18 + cred_len);
        a.extend_from_slice(&cbor(key));
    })
}

fn register(a: &SoftAuthenticator) -> CredentialRecord {
    let p = ParsedRegistration::parse(a.create(&create_opts()).as_bytes()).unwrap();
    let c = rp().check_registration(&CH, &p).unwrap();
    CredentialRecord {
        credential_id: c.credential_id,
        key: c.key,
        sign_count: c.sign_count,
    }
}

fn assert_json(json: &str, rec: &CredentialRecord) -> Result<u32, CheckError> {
    let p = ParsedAssertion::parse(json.as_bytes()).unwrap();
    rp().check_assertion(&CH, &p, rec, &HANDLE)
        .map(|o| o.new_sign_count)
}

fn reg_shape(json: &str) -> ShapeError {
    ParsedRegistration::parse(json.as_bytes()).err().unwrap()
}

#[test]
fn soft_es256_and_ed25519_register_and_assert() {
    for mut a in [
        SoftAuthenticator::new_es256(),
        SoftAuthenticator::new_ed25519(),
    ] {
        let rec = register(&a);
        assert_eq!(assert_json(&a.get(&get_opts(), &HANDLE), &rec), Ok(0));
    }
}

#[test]
fn credential_id_over_1023_refused() {
    let mut a = SoftAuthenticator::new_es256();
    a.credential_id_len(1023);
    register(&a);
    a.credential_id_len(1024);
    assert_eq!(
        reg_shape(&a.create(&create_opts())),
        ShapeError::TooLarge("id")
    );
}

#[test]
fn es256_off_curve_key_refused() {
    let a = SoftAuthenticator::new_es256();
    let json = bend_auth_data(&a.create(&create_opts()), |b| {
        let last = b.len() - 1;
        b[last] ^= 0x01;
    });
    let p = ParsedRegistration::parse(json.as_bytes()).unwrap();
    assert_eq!(
        rp().check_registration(&CH, &p),
        Err(CheckError::UnsupportedAlgorithm)
    );
}

#[test]
fn compressed_point_refused() {
    let a = SoftAuthenticator::new_es256();
    let pk = a.public_key_bytes();
    let key = Value::Map(vec![
        (int(1), int(2)),
        (int(3), int(-7)),
        (int(-1), int(1)),
        (int(-2), Value::Bytes(pk[1..33].to_vec())),
        (int(-3), Value::Bool(pk[64] & 1 == 1)),
    ]);
    let json = with_cose_key(&a.create(&create_opts()), 16, &key);
    assert!(matches!(reg_shape(&json), ShapeError::Structure(_)));
}

#[test]
fn extra_cose_label_refused() {
    let a = SoftAuthenticator::new_ed25519();
    let pk = a.public_key_bytes();
    let base = vec![
        (int(1), int(1)),
        (int(3), int(-8)),
        (int(-1), int(6)),
        (int(-2), Value::Bytes(pk)),
    ];
    let json = with_cose_key(&a.create(&create_opts()), 16, &Value::Map(base.clone()));
    ParsedRegistration::parse(json.as_bytes()).expect("exactly the OKP labels");
    let mut extra = base.clone();
    extra.push((int(-4), Value::Bytes(vec![0; 32])));
    let json = with_cose_key(&a.create(&create_opts()), 16, &Value::Map(extra));
    assert!(matches!(reg_shape(&json), ShapeError::Structure(_)));
    let mut twice = base;
    twice.push((int(3), int(-8)));
    let json = with_cose_key(&a.create(&create_opts()), 16, &Value::Map(twice));
    assert!(matches!(reg_shape(&json), ShapeError::Structure(_)));
    // A well-formed key of another type (RSA) is a checked refusal, not shape.
    let rsa = Value::Map(vec![
        (int(1), int(3)),
        (int(3), int(-257)),
        (int(-1), Value::Bytes(vec![0xc5; 256])),
        (int(-2), Value::Bytes(vec![1, 0, 1])),
    ]);
    let json = with_cose_key(&a.create(&create_opts()), 16, &rsa);
    let p = ParsedRegistration::parse(json.as_bytes()).unwrap();
    assert_eq!(
        rp().check_registration(&CH, &p),
        Err(CheckError::UnsupportedAlgorithm)
    );
    // No kty at all is not a COSE key: shape.
    let json = with_cose_key(
        &a.create(&create_opts()),
        16,
        &Value::Map(vec![(int(3), int(-8))]),
    );
    assert!(matches!(reg_shape(&json), ShapeError::Structure(_)));
}

#[test]
fn backup_state_without_eligibility_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let rec = register(&a);
    a.flags(true, true, false, true);
    let p = ParsedRegistration::parse(a.create(&create_opts()).as_bytes()).unwrap();
    assert_eq!(
        rp().check_registration(&CH, &p),
        Err(CheckError::BackupStateWithoutEligibility)
    );
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::BackupStateWithoutEligibility)
    );
    a.flags(true, true, true, true);
    assert_eq!(assert_json(&a.get(&get_opts(), &HANDLE), &rec), Ok(0));
}

#[test]
fn trailing_bytes_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let reg = a.create(&create_opts());
    let json = bend_auth_data(&reg, |b| b.push(0));
    assert!(matches!(reg_shape(&json), ShapeError::Structure(_)));
    let json = bend(&reg, "attestationObject", |b| b.push(0));
    assert_eq!(reg_shape(&json), ShapeError::Cbor("trailing"));
    let asr = bend(&a.get(&get_opts(), &HANDLE), "authenticatorData", |b| {
        b.push(0)
    });
    assert!(matches!(
        ParsedAssertion::parse(asr.as_bytes()),
        Err(ShapeError::Structure(_))
    ));
}

#[test]
fn indefinite_length_cbor_refused() {
    let a = SoftAuthenticator::new_es256();
    let json = bend(&a.create(&create_opts()), "attestationObject", |b| {
        // A definite map of 3 (0xa3) rewritten as an indefinite map with a break.
        assert_eq!(b[0], 0xa3);
        b[0] = 0xbf;
        b.push(0xff);
    });
    assert_eq!(reg_shape(&json), ShapeError::Cbor("indefinite"));
}

#[test]
fn at_flag_in_assertion_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let asr = bend(&a.get(&get_opts(), &HANDLE), "authenticatorData", |b| {
        b[32] |= 0x40
    });
    assert!(matches!(
        ParsedAssertion::parse(asr.as_bytes()),
        Err(ShapeError::Structure(_))
    ));
}

#[test]
fn user_handle_mismatch_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let rec = register(&a);
    assert_eq!(
        assert_json(&a.get(&get_opts(), &[8; 32]), &rec),
        Err(CheckError::UserHandleMismatch)
    );
}

#[test]
fn missing_user_handle_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let rec = register(&a);
    a.user_handle(None);
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::UserHandleMissing)
    );
}

#[test]
fn counter_zero_zero_accepted() {
    let mut a = SoftAuthenticator::new_ed25519();
    let rec = register(&a);
    assert_eq!(rec.sign_count, 0);
    assert_eq!(assert_json(&a.get(&get_opts(), &HANDLE), &rec), Ok(0));
    assert_eq!(assert_json(&a.get(&get_opts(), &HANDLE), &rec), Ok(0));
}

#[test]
fn counter_not_increased_refused() {
    let mut a = SoftAuthenticator::new_es256().with_counter(5);
    let mut rec = register(&a);
    assert_eq!(rec.sign_count, 5);
    rec.sign_count = 6;
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::CounterNotIncreased),
        "6 after 6"
    );
    // A counter that went back to 0 after a non-zero one is refused too.
    let mut zero = SoftAuthenticator::new_es256();
    let mut rec = register(&zero);
    rec.sign_count = 3;
    assert_eq!(
        assert_json(&zero.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::CounterNotIncreased)
    );
}

#[test]
fn counter_increase_returned() {
    let mut a = SoftAuthenticator::new_ed25519().with_counter(5);
    let rec = register(&a);
    assert_eq!(assert_json(&a.get(&get_opts(), &HANDLE), &rec), Ok(6));
}

#[test]
fn ed25519_noncanonical_signature_behaviour() {
    // s + L, where L is the order of the Ed25519 base point (RFC 8032 §5.1): the same signature
    // in a non-canonical encoding. graviola refuses it (RFC 8032 §5.1.7's S < L check); each
    // challenge is single use either way, so this only records the behaviour.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut a = SoftAuthenticator::new_ed25519();
    let rec = register(&a);
    let good = a.get(&get_opts(), &HANDLE);
    assert_eq!(assert_json(&good, &rec), Ok(0));
    let bent = bend(&good, "signature", |sig| {
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
            sig[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0, "s + L fits in 32 bytes for a canonical s");
    });
    assert_eq!(assert_json(&bent, &rec), Err(CheckError::BadSignature));
}

#[test]
fn tampered_signature_and_wrong_values_refused() {
    let mut a = SoftAuthenticator::new_es256();
    let rec = register(&a);
    a.tamper_signature();
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::BadSignature)
    );
    a.origin("https://evil.example");
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::WrongOrigin)
    );
    a.origin(ORIGIN).rp_id("evil.example");
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::WrongRpId)
    );
    a.rp_id(RP).flags(true, false, false, false);
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::UserNotVerified)
    );
    a.flags(false, true, false, false);
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &rec),
        Err(CheckError::UserNotPresent)
    );
    a.flags(true, true, false, false).fmt("packed");
    let p = ParsedRegistration::parse(a.create(&create_opts()).as_bytes()).unwrap();
    assert_eq!(
        rp().check_registration(&CH, &p),
        Err(CheckError::AttestationNotNone)
    );
    // An assertion offered as a registration's client data type, and the other way round.
    let other = SoftAuthenticator::new_es256();
    let other_rec = register(&other);
    assert_eq!(
        assert_json(&a.get(&get_opts(), &HANDLE), &other_rec),
        Err(CheckError::CredentialMismatch)
    );
}
