//! Key material and JWKs of the did:web document (FEAT-042 R-1). Every expected value comes from
//! outside the code under test: the RFC 8037 vector, the bytes of the OpenSSH wire blob read by
//! hand here, and `openssl pkey -pubin -text` output copied once as constants.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sigillr_api::did::{EcCurve, Jwk, MaterialError, PublicMaterial, material, to_jwk};
use sigillr_model::KeyType;

const SSH_P256: &str = include_str!("data/did/ssh-p256.pub");
const SSH_P384: &str = include_str!("data/did/ssh-p384.pub");
const SSH_P521: &str = include_str!("data/did/ssh-p521.pub");
const SSH_RSA3072: &str = include_str!("data/did/ssh-rsa3072.pub");
const X509_P256: &str = include_str!("data/did/x509-p256.pem");
const X509_P384: &str = include_str!("data/did/x509-p384.pem");
const X509_RSA2048: &str = include_str!("data/did/x509-rsa2048.pem");
const X509_SECP256K1: &str = include_str!("data/did/x509-secp256k1.pem");

// `openssl pkey -pubin -text -noout` of the X.509 fixtures, `pub:` and `Modulus:` as hex.
const OPENSSL_P256_PUB: &str = "046c64bfa337cd9f512eb518729dc98558f132fbe80bea17507701ae1477f19fdb821de1dd8596aa2a9ee89cda98a70a118f6d3068f0ce6198e288a7cb24e78c2e";
const OPENSSL_P384_PUB: &str = "044897bc6e92e0119a86ca7d27e62f9386770043cf5f5624b5a0cbf679263767de2fbf70b75b40dc4b77ffb293b2c97d5b10ae00b87fd25a5846402446af890684962354832bf579a58dd0d0b4f1292656f985b682ba6348942e768a95ce6ea182";
const OPENSSL_RSA2048_MODULUS: &str = "00db2408d082e6e1bcd75161c624d16c7615d73b3625afc7b23516dc418f33f923a078e70ae1c15e4e5def0d4f25956cebea36b34c5a4f8eca87b313fed31123faf14affdc6c636867c3720d511a9e7afd03c3bb129ab9ba528e2d598de301aec57c23cf80bd217acc25a29f17a1c283cda3122f2ee0c590992b0a8567b1db1b4ea31dc292d0f30f3da084b8a29e532dcfbe8cc791cd6996872bec12f6232c1f2f37965e0f3c2b535df9eced2945400f5cd44565a53599e7b721e8b6921159b13b831a8782a8c529dc2f18c544dd6e47b9b931e0a6211b18b52b079b940d32e8758e30b95e51fdfb706a0971d55ff6cc6f5680703d3710262d6936b1c6ace05aeb";
const OPENSSL_RSA2048_EXPONENT: u32 = 65537;

// RFC 8032 section 7.1 test 1 public key; RFC 8037 appendix A.2 gives its `x`.
const RFC8032_TEST1_PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8037_A2_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The base64-decoded blob of an OpenSSH line.
fn blob(line: &str) -> Vec<u8> {
    let b64 = line.split_whitespace().nth(1).expect("blob field");
    STANDARD.decode(b64).expect("base64 blob")
}

/// The SSH wire strings of a blob, read by hand (a u32 length, then the bytes).
fn wire_strings(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let len = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        out.push(b[4..4 + len].to_vec());
        b = &b[4 + len..];
    }
    out
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
    &b[i..]
}

fn ec_jwk(m: &PublicMaterial) -> (String, String, String) {
    match to_jwk(m) {
        Jwk::Ec { kty, crv, x, y } => {
            assert_eq!(kty, "EC");
            (crv.to_string(), x, y)
        }
        other => panic!("not an EC JWK: {other:?}"),
    }
}

fn rsa_jwk(m: &PublicMaterial) -> (String, String) {
    match to_jwk(m) {
        Jwk::Rsa { kty, n, e } => {
            assert_eq!(kty, "RSA");
            (n, e)
        }
        other => panic!("not an RSA JWK: {other:?}"),
    }
}

#[test]
fn jwk_matches_rfc8037_ed25519_vector() {
    let bytes: [u8; 32] = hex(RFC8032_TEST1_PUB).try_into().unwrap();
    let jwk = to_jwk(&PublicMaterial::Ed25519(bytes));
    assert_eq!(
        jwk,
        Jwk::Okp {
            kty: "OKP",
            crv: "Ed25519",
            x: RFC8037_A2_X.to_string()
        }
    );
    let json = serde_json::to_value(&jwk).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": RFC8037_A2_X})
    );

    // The same key as an `ssh-ed25519` line goes through `material` to the same JWK.
    let key = ssh_key::PublicKey::from(ssh_key::public::KeyData::Ed25519(
        ssh_key::public::Ed25519PublicKey(bytes),
    ));
    let line = key.to_openssh().unwrap();
    let m = material(KeyType::Ssh, &line).unwrap();
    assert_eq!(to_jwk(&m), jwk);
}

#[test]
fn jwk_for_each_ec_curve_and_rsa_matches_wire_oracle() {
    // SSH EC keys: the point is the blob's last string, 04 || x || y.
    for (line, curve, crv, len) in [
        (SSH_P256, EcCurve::P256, "P-256", 32),
        (SSH_P384, EcCurve::P384, "P-384", 48),
        (SSH_P521, EcCurve::P521, "P-521", 66),
    ] {
        let b = blob(line);
        let point = &b[b.len() - 2 * len..];
        assert_eq!(b[b.len() - 2 * len - 1], 0x04, "{crv}: uncompressed point");
        let m = material(KeyType::Ssh, line.trim()).unwrap();
        assert!(matches!(m, PublicMaterial::Ec { curve: c, .. } if c == curve));
        let (got_crv, x, y) = ec_jwk(&m);
        assert_eq!(got_crv, crv);
        assert_eq!(x, b64u(&point[..len]), "{crv} x");
        assert_eq!(y, b64u(&point[len..]), "{crv} y");
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&x).unwrap().len(),
            len,
            "{crv} x keeps its size"
        );
    }
    // The P-521 fixture's x starts with a zero byte, and the JWK keeps all 66 bytes.
    let b = blob(SSH_P521);
    assert_eq!(
        b[b.len() - 132],
        0,
        "the P-521 fixture has a leading zero in x"
    );
    let (_, x, _) = ec_jwk(&material(KeyType::Ssh, SSH_P521.trim()).unwrap());
    let x = URL_SAFE_NO_PAD.decode(x).unwrap();
    assert_eq!((x.len(), x[0]), (66, 0));

    // SSH RSA: the blob is string "ssh-rsa", mpint e, mpint n.
    let parts = wire_strings(&blob(SSH_RSA3072));
    assert_eq!(parts[0], b"ssh-rsa");
    let (n, e) = rsa_jwk(&material(KeyType::Ssh, SSH_RSA3072.trim()).unwrap());
    assert_eq!(e, b64u(strip_zeros(&parts[1])));
    assert_eq!(n, b64u(strip_zeros(&parts[2])));
    assert_eq!(URL_SAFE_NO_PAD.decode(&n).unwrap().len(), 384);

    // X.509 EC: the point openssl prints.
    for (pem, oracle, crv, len) in [
        (X509_P256, OPENSSL_P256_PUB, "P-256", 32),
        (X509_P384, OPENSSL_P384_PUB, "P-384", 48),
    ] {
        let point = hex(oracle);
        let (got_crv, x, y) = ec_jwk(&material(KeyType::X509, pem).unwrap());
        assert_eq!(got_crv, crv);
        assert_eq!(x, b64u(&point[1..1 + len]), "{crv} x");
        assert_eq!(y, b64u(&point[1 + len..]), "{crv} y");
    }

    // X.509 RSA: the modulus openssl prints (its leading 00 is not part of the JWK).
    let (n, e) = rsa_jwk(&material(KeyType::X509, X509_RSA2048).unwrap());
    let modulus = hex(OPENSSL_RSA2048_MODULUS);
    assert_eq!(modulus[0], 0);
    assert_eq!(n, b64u(&modulus[1..]));
    assert_eq!(URL_SAFE_NO_PAD.decode(&n).unwrap().len(), 256);
    assert_eq!(
        e,
        b64u(strip_zeros(&OPENSSL_RSA2048_EXPONENT.to_be_bytes()))
    );
    assert_eq!(e, "AQAB");
}

/// An X.509 P-256 `SubjectPublicKeyInfo` whose point is one byte short.
fn short_p256_spki_pem() -> String {
    let mut der = hex("3058301306072a8648ce3d020106082a8648ce3d030107034100");
    der.push(0x04);
    der.extend(std::iter::repeat_n(0x11, 63));
    assert_eq!(der.len(), 2 + 0x58);
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(&der)
    )
}

#[test]
fn material_refuses_unsupported_and_malformed() {
    // No OpenPGP key can be bound, so none can be listed.
    assert_eq!(
        material(KeyType::OpenPgp, "anything"),
        Err(MaterialError::Unsupported)
    );
    // An SPKI on a curve the registry does not take.
    assert_eq!(
        material(KeyType::X509, X509_SECP256K1),
        Err(MaterialError::Unsupported)
    );
    // An EC point of the wrong length.
    assert_eq!(
        material(KeyType::X509, &short_p256_spki_pem()),
        Err(MaterialError::Malformed)
    );
    // An `ssh-ed25519` line cut short.
    let bytes: [u8; 32] = hex(RFC8032_TEST1_PUB).try_into().unwrap();
    let line = ssh_key::PublicKey::from(ssh_key::public::KeyData::Ed25519(
        ssh_key::public::Ed25519PublicKey(bytes),
    ))
    .to_openssh()
    .unwrap();
    assert_eq!(
        material(KeyType::Ssh, &line[..line.len() - 8]),
        Err(MaterialError::Malformed)
    );
    // Text that is no key at all, of either kind.
    assert_eq!(
        material(KeyType::Ssh, "garbage"),
        Err(MaterialError::Malformed)
    );
    assert_eq!(
        material(KeyType::X509, "garbage"),
        Err(MaterialError::Malformed)
    );
    // An X.509 SSH line and an SSH PEM are malformed for the other kind.
    assert_eq!(
        material(KeyType::X509, SSH_P256),
        Err(MaterialError::Malformed)
    );
    assert_eq!(
        material(KeyType::Ssh, X509_P256),
        Err(MaterialError::Malformed)
    );
}
