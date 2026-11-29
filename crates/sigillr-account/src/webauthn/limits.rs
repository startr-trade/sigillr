//! The bounds enforced before and during parsing (§3b). Exceeding any of them is a shape
//! refusal: never counted, and never past phase 1.

use data_encoding::BASE64URL_NOPAD;

use super::ShapeError;

/// The whole `passkey` form field, checked before any JSON parsing.
pub const MAX_BODY: usize = 16_384;
/// `id` and `rawId`, decoded (WebAuthn §7.1 step 25).
pub const MAX_CREDENTIAL_ID: usize = 1023;
/// `clientDataJSON`, decoded.
pub const MAX_CLIENT_DATA: usize = 2048;
/// `attestationObject`, decoded.
pub const MAX_ATTESTATION_OBJECT: usize = 4096;
/// `authenticatorData` of an assertion, decoded: at least the fixed 37 bytes.
pub const MIN_AUTH_DATA: usize = 37;
/// `authenticatorData` of an assertion, decoded: at most.
pub const MAX_AUTH_DATA: usize = 1024;
/// `signature`, decoded: at least.
pub const MIN_SIGNATURE: usize = 1;
/// `signature`, decoded: at most (a DER ES256 signature is at most 72 bytes).
pub const MAX_SIGNATURE: usize = 72;
/// `userHandle`, decoded (§5.4.3's maximum).
pub const MAX_USER_HANDLE: usize = 64;
/// CBOR nesting depth: an item is at depth 1 plus the number of containers around it.
pub const CBOR_MAX_DEPTH: usize = 4;
/// CBOR data items in one structure, all levels counted.
pub const CBOR_MAX_ITEMS: usize = 64;
/// Every challenge Sigillr issues is 32 bytes.
pub const CHALLENGE_LEN: usize = 32;

/// The longest unpadded base64url text that decodes to at most `max` bytes.
pub const fn b64_chars(max: usize) -> usize {
    (max * 4).div_ceil(3)
}

/// Decodes unpadded base64url `s` (canonical: no padding, no stray trailing bits) of at most
/// `max` decoded bytes, checking the text's length before decoding.
pub(crate) fn b64(field: &'static str, s: &str, max: usize) -> Result<Vec<u8>, ShapeError> {
    if s.len() > b64_chars(max) {
        return Err(ShapeError::TooLarge(field));
    }
    let out = BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| ShapeError::Base64(field))?;
    if out.len() > max {
        return Err(ShapeError::TooLarge(field));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::cbor_strict::cbor_strict;
    use crate::webauthn::test_support::*;
    #[allow(unused_imports)]
    use crate::webauthn::test_support::{att_object, cbor, ec2_key, reg_auth_data};
    use crate::webauthn::{ParsedAssertion, ParsedRegistration};

    fn shape(r: Result<ParsedAssertion, ShapeError>) -> ShapeError {
        match r {
            Ok(_) => panic!("expected a shape refusal"),
            Err(e) => e,
        }
    }

    #[test]
    fn body_bound() {
        let base = AssertionParts::valid().json();
        let pad = MAX_BODY - base.len();
        // JSON allows whitespace between tokens: pad after the opening brace.
        let at = format!("{{{}{}", " ".repeat(pad), &base[1..]);
        assert_eq!(at.len(), MAX_BODY);
        ParsedAssertion::parse(at.as_bytes()).expect("at the bound");
        let over = format!("{{ {}", &at[1..]);
        assert!(matches!(
            shape(ParsedAssertion::parse(over.as_bytes())),
            ShapeError::TooLarge("body")
        ));
    }

    #[test]
    fn id_bound() {
        let mut p = AssertionParts::valid();
        p.credential_id = vec![7; MAX_CREDENTIAL_ID];
        ParsedAssertion::parse(p.json().as_bytes()).expect("at the bound");
        p.credential_id = vec![7; MAX_CREDENTIAL_ID + 1];
        assert!(matches!(
            shape(ParsedAssertion::parse(p.json().as_bytes())),
            ShapeError::TooLarge("id")
        ));
    }

    #[test]
    fn client_data_bound() {
        let mut p = AssertionParts::valid();
        p.client_data = client_data_of_len("webauthn.get", &[1; 32], ORIGIN, MAX_CLIENT_DATA);
        assert_eq!(p.client_data.len(), MAX_CLIENT_DATA);
        ParsedAssertion::parse(p.json().as_bytes()).expect("at the bound");
        p.client_data = client_data_of_len("webauthn.get", &[1; 32], ORIGIN, MAX_CLIENT_DATA + 1);
        assert!(matches!(
            shape(ParsedAssertion::parse(p.json().as_bytes())),
            ShapeError::TooLarge("clientDataJSON")
        ));
    }

    #[test]
    fn attestation_object_bound() {
        let parts = RegistrationParts::valid();
        let at = parts.clone().with_att_object_len(MAX_ATTESTATION_OBJECT);
        assert_eq!(at.attestation_object.len(), MAX_ATTESTATION_OBJECT);
        ParsedRegistration::parse(at.json().as_bytes()).expect("at the bound");
        let over = parts.with_att_object_len(MAX_ATTESTATION_OBJECT + 1);
        assert!(matches!(
            ParsedRegistration::parse(over.json().as_bytes()),
            Err(ShapeError::TooLarge("attestationObject"))
        ));
    }

    #[test]
    fn auth_data_bounds() {
        let mut p = AssertionParts::valid();
        p.auth_data = assertion_auth_data(RP_ID, FLAGS_UP_UV, 1, None);
        assert_eq!(p.auth_data.len(), MIN_AUTH_DATA);
        ParsedAssertion::parse(p.json().as_bytes()).expect("at the lower bound");
        p.auth_data.pop();
        assert!(matches!(
            shape(ParsedAssertion::parse(p.json().as_bytes())),
            ShapeError::TooLarge("authenticatorData") | ShapeError::Structure(_)
        ));
        p.auth_data = assertion_auth_data_of_len(MAX_AUTH_DATA);
        assert_eq!(p.auth_data.len(), MAX_AUTH_DATA);
        ParsedAssertion::parse(p.json().as_bytes()).expect("at the upper bound");
        p.auth_data = assertion_auth_data_of_len(MAX_AUTH_DATA + 1);
        assert!(matches!(
            shape(ParsedAssertion::parse(p.json().as_bytes())),
            ShapeError::TooLarge("authenticatorData")
        ));
    }

    #[test]
    fn signature_bounds() {
        let mut p = AssertionParts::valid();
        for (len, ok) in [
            (MIN_SIGNATURE, true),
            (0, false),
            (MAX_SIGNATURE, true),
            (MAX_SIGNATURE + 1, false),
        ] {
            p.signature = vec![0x30; len];
            let r = ParsedAssertion::parse(p.json().as_bytes());
            assert_eq!(r.is_ok(), ok, "signature of {len} bytes");
        }
    }

    #[test]
    fn user_handle_bound() {
        let mut p = AssertionParts::valid();
        p.user_handle = Some(vec![9; MAX_USER_HANDLE]);
        ParsedAssertion::parse(p.json().as_bytes()).expect("at the bound");
        p.user_handle = Some(vec![9; MAX_USER_HANDLE + 1]);
        assert!(matches!(
            shape(ParsedAssertion::parse(p.json().as_bytes())),
            ShapeError::TooLarge("userHandle")
        ));
    }

    #[test]
    fn cbor_depth_bound() {
        // [[[0]]]: the 0 is at depth 4.
        assert_eq!(
            cbor_strict(&[0x81, 0x81, 0x81, 0x00], CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Ok(4)
        );
        assert!(matches!(
            cbor_strict(
                &[0x81, 0x81, 0x81, 0x81, 0x00],
                CBOR_MAX_DEPTH,
                CBOR_MAX_ITEMS
            ),
            Err(ShapeError::Cbor("depth"))
        ));
    }

    #[test]
    fn cbor_item_bound() {
        let mut at = vec![0x98, (CBOR_MAX_ITEMS - 1) as u8];
        at.extend(std::iter::repeat_n(0x00, CBOR_MAX_ITEMS - 1));
        assert_eq!(
            cbor_strict(&at, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Ok(at.len())
        );
        let mut over = vec![0x98, CBOR_MAX_ITEMS as u8];
        over.extend(std::iter::repeat_n(0x00, CBOR_MAX_ITEMS));
        assert!(matches!(
            cbor_strict(&over, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Err(ShapeError::Cbor("items"))
        ));
    }

    #[test]
    fn cbor_declared_length_beyond_input_refused() {
        // A byte string declaring 5 bytes with 4 present; an array declaring 3 items with 2.
        for bad in [
            &[0x45, 1, 2, 3, 4][..],
            &[0x83, 0x00, 0x00][..],
            &[0x5a, 0xff, 0xff, 0xff, 0xff][..],
        ] {
            assert!(
                cbor_strict(bad, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS).is_err(),
                "{bad:02x?}"
            );
        }
        assert_eq!(
            cbor_strict(&[0x44, 1, 2, 3, 4], CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Ok(5)
        );
    }

    #[test]
    fn b64_bounds_before_decoding() {
        assert_eq!(b64_chars(1023), 1364);
        assert_eq!(b64_chars(32), 43);
        assert!(matches!(b64("x", "AA=", 4), Err(ShapeError::Base64("x"))));
        assert!(
            matches!(b64("x", "AB", 4), Err(ShapeError::Base64("x"))),
            "stray trailing bits"
        );
        assert_eq!(b64("x", "AA", 4).unwrap(), vec![0]);
    }

    // ---- Allocation bounded by construction (FTR-010 T2, the coordinator's option (c)): each
    // length is checked against its bound before its bytes are decoded, copied or collected.

    #[test]
    fn each_bound_refusal_names_it() {
        let over = |p: &AssertionParts| ParsedAssertion::parse(p.json().as_bytes()).err();
        let base = AssertionParts::valid();
        let mut p = base.clone();
        p.credential_id = vec![1; MAX_CREDENTIAL_ID + 1];
        assert_eq!(over(&p), Some(ShapeError::TooLarge("id")));
        let mut p = base.clone();
        p.client_data = client_data_of_len("webauthn.get", &[1; 32], ORIGIN, MAX_CLIENT_DATA + 1);
        assert_eq!(over(&p), Some(ShapeError::TooLarge("clientDataJSON")));
        let mut p = base.clone();
        p.auth_data = assertion_auth_data_of_len(MAX_AUTH_DATA + 1);
        assert_eq!(over(&p), Some(ShapeError::TooLarge("authenticatorData")));
        let mut p = base.clone();
        p.signature = vec![0x30; MAX_SIGNATURE + 1];
        assert_eq!(over(&p), Some(ShapeError::TooLarge("signature")));
        let mut p = base.clone();
        p.user_handle = Some(vec![2; MAX_USER_HANDLE + 1]);
        assert_eq!(over(&p), Some(ShapeError::TooLarge("userHandle")));
        let body = format!(
            "{{{}{}",
            " ".repeat(MAX_BODY + 1 - base.json().len()),
            &base.json()[1..]
        );
        assert_eq!(
            ParsedAssertion::parse(body.as_bytes()).err(),
            Some(ShapeError::TooLarge("body"))
        );
        let reg = RegistrationParts::valid().with_att_object_len(MAX_ATTESTATION_OBJECT + 1);
        assert_eq!(
            ParsedRegistration::parse(reg.json().as_bytes()).err(),
            Some(ShapeError::TooLarge("attestationObject"))
        );
        // The credential id length inside authData, declared one over the bound.
        let mut r = RegistrationParts::valid();
        let key = cbor(&ec2_key(&[3; 32], &[4; 32]));
        let mut auth = reg_auth_data(RP_ID, FLAGS_UP_UV, 0, &[1; 16], &key);
        auth[37 + 16..37 + 18].copy_from_slice(&((MAX_CREDENTIAL_ID + 1) as u16).to_be_bytes());
        r.attestation_object = att_object("none", ciborium::Value::Map(vec![]), &auth);
        assert_eq!(
            ParsedRegistration::parse(r.json().as_bytes()).err(),
            Some(ShapeError::TooLarge("credentialId"))
        );
        // Nesting and item count, before recursing.
        let deep = [0x81u8; CBOR_MAX_DEPTH]
            .iter()
            .copied()
            .chain([0x00])
            .collect::<Vec<_>>();
        assert_eq!(
            cbor_strict(&deep, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Err(ShapeError::Cbor("depth"))
        );
        let mut many = vec![0x98, CBOR_MAX_ITEMS as u8];
        many.extend(std::iter::repeat_n(0x00, CBOR_MAX_ITEMS));
        assert_eq!(
            cbor_strict(&many, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
            Err(ShapeError::Cbor("items"))
        );
    }

    #[test]
    fn declared_huge_lengths_refused_by_bound() {
        // CBOR heads declaring far more than the input holds, with a short body: refused by the
        // "declared length exceeds the remaining input" check, Cbor("length"), before anything
        // of that size is read or allocated.
        let huge_bytes = [
            0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3,
        ];
        let huge_text = [0x7a, 0xff, 0xff, 0xff, 0xff, b'a'];
        let huge_array = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
        let huge_map = [
            0xbb, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        ];
        for head in [
            &huge_bytes[..],
            &huge_text[..],
            &huge_array[..],
            &huge_map[..],
        ] {
            assert_eq!(
                cbor_strict(head, CBOR_MAX_DEPTH, CBOR_MAX_ITEMS),
                Err(ShapeError::Cbor("length")),
                "{head:02x?}"
            );
        }
        // The same inside an answer: an attestation object that is such a head.
        let mut r = RegistrationParts::valid();
        r.attestation_object = huge_map.to_vec();
        assert_eq!(
            ParsedRegistration::parse(r.json().as_bytes()).err(),
            Some(ShapeError::Cbor("length"))
        );
        // A huge declared credential id length in authData with a short rest.
        let mut auth = reg_auth_data(RP_ID, FLAGS_UP_UV, 0, &[], &[]);
        auth[37 + 16..37 + 18].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut r = RegistrationParts::valid();
        r.attestation_object = att_object("none", ciborium::Value::Map(vec![]), &auth);
        assert_eq!(
            ParsedRegistration::parse(r.json().as_bytes()).err(),
            Some(ShapeError::TooLarge("credentialId"))
        );
        // JSON carries no length header; a field's text is measured before it is decoded.
        let mut p = AssertionParts::valid();
        p.signature = vec![0; 2 * MAX_SIGNATURE];
        assert_eq!(
            ParsedAssertion::parse(p.json().as_bytes()).err(),
            Some(ShapeError::TooLarge("signature"))
        );
        assert_eq!(
            b64("x", &"A".repeat(b64_chars(64) + 1), 64),
            Err(ShapeError::TooLarge("x"))
        );
    }
}
