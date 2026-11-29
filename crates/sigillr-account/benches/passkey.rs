//! FTR-010's budgets (B-064, §7): `check_assertion` ≤ 1 ms for ES256 and for EdDSA,
//! `check_registration` ≤ 2 ms, and `ParsedAssertion::parse` ≤ 100 µs on a 16 KiB worst-case
//! input. Built over the software authenticator. Measured once, at the release's consolidation.

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use data_encoding::BASE64URL_NOPAD;
use sigillr_account::webauthn::{
    CredentialRecord, ParsedAssertion, ParsedRegistration, RelyingParty, limits,
};
use sigillr_testkit::webauthn::SoftAuthenticator;

const CHALLENGE: [u8; 32] = [7; 32];
const HANDLE: [u8; 32] = [9; 32];

fn opts() -> (String, String) {
    let ch = BASE64URL_NOPAD.encode(&CHALLENGE);
    (
        format!(r#"{{"rp":{{"id":"example.org","name":"Sigillr"}},"challenge":"{ch}"}}"#),
        format!(r#"{{"rpId":"example.org","challenge":"{ch}"}}"#),
    )
}

fn rp() -> RelyingParty {
    RelyingParty::new("example.org", "https://example.org")
}

/// A registered credential of `a` and one assertion from it.
fn setup(mut a: SoftAuthenticator) -> (CredentialRecord, ParsedAssertion, ParsedRegistration) {
    let (create, get) = opts();
    let reg = ParsedRegistration::parse(a.create(&create).as_bytes()).expect("registration");
    let c = rp()
        .check_registration(&CHALLENGE, &reg)
        .expect("registers");
    let rec = CredentialRecord {
        credential_id: c.credential_id,
        key: c.key,
        sign_count: c.sign_count,
    };
    let asr = ParsedAssertion::parse(a.get(&get, &HANDLE).as_bytes()).expect("assertion");
    (rec, asr, reg)
}

/// An assertion at the 16 KiB bound with every field at its maximum: a 1023-byte id, 2048
/// bytes of client data, 1024 bytes of authenticator data (an extensions map), a 72-byte
/// signature and a 64-byte user handle, padded with a skipped member.
fn worst_case() -> Vec<u8> {
    let b = |v: &[u8]| BASE64URL_NOPAD.encode(v);
    let ch = b(&CHALLENGE);
    let mut cd = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://example.org","pad":""}}"#
    );
    let pad = limits::MAX_CLIENT_DATA - cd.len();
    cd = cd.replace(r#""pad":"""#, &format!(r#""pad":"{}""#, "p".repeat(pad)));
    let mut ad = vec![0u8; 32];
    ad.push(0x85);
    ad.extend_from_slice(&1u32.to_be_bytes());
    let n = limits::MAX_AUTH_DATA - ad.len() - 6;
    ad.extend_from_slice(&[0xa1, 0x61, b'x', 0x59, (n >> 8) as u8, n as u8]);
    ad.extend(std::iter::repeat_n(0u8, n));
    let id = b(&[1; limits::MAX_CREDENTIAL_ID]);
    let mut json = format!(
        r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}","userHandle":"{}"}},"skip":""}}"#,
        b(cd.as_bytes()),
        b(&ad),
        b(&[0x30; limits::MAX_SIGNATURE]),
        b(&[2; limits::MAX_USER_HANDLE]),
    );
    let pad = limits::MAX_BODY - json.len();
    json = json.replace(r#""skip":"""#, &format!(r#""skip":"{}""#, "s".repeat(pad)));
    assert_eq!(json.len(), limits::MAX_BODY);
    json.into_bytes()
}

fn bench(c: &mut Criterion) {
    let (es, es_asr, es_reg) = setup(SoftAuthenticator::new_es256());
    let (ed, ed_asr, _) = setup(SoftAuthenticator::new_ed25519());
    let rp = rp();
    c.bench_function("verify_assertion_es256", |b| {
        b.iter(|| rp.check_assertion(&CHALLENGE, black_box(&es_asr), &es, &HANDLE))
    });
    c.bench_function("verify_assertion_ed25519", |b| {
        b.iter(|| rp.check_assertion(&CHALLENGE, black_box(&ed_asr), &ed, &HANDLE))
    });
    c.bench_function("verify_registration_es256", |b| {
        b.iter(|| rp.check_registration(&CHALLENGE, black_box(&es_reg)))
    });
    let worst = worst_case();
    ParsedAssertion::parse(&worst).expect("the worst case parses");
    c.bench_function("parse_worst_case", |b| {
        b.iter(|| ParsedAssertion::parse(black_box(&worst)))
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
