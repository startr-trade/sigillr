//! Hand-built answers for the parser's unit tests: every part can be set to any bytes, so the
//! bounds and structure rules are tested at the byte, without signatures.

#![allow(clippy::unwrap_used)]

use ciborium::Value;

use super::flags;

pub(crate) const RP_ID: &str = "example.org";
pub(crate) const ORIGIN: &str = "https://example.org";
pub(crate) const FLAGS_UP_UV: u8 = flags::UP | flags::UV;

pub(crate) fn b64u(b: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(b)
}

pub(crate) fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    out
}

pub(crate) fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

pub(crate) fn client_data(ty: &str, challenge: &[u8; 32], origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{ty}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        b64u(challenge)
    )
    .into_bytes()
}

/// Client data padded with an extra member to exactly `len` bytes.
pub(crate) fn client_data_of_len(
    ty: &str,
    challenge: &[u8; 32],
    origin: &str,
    len: usize,
) -> Vec<u8> {
    let base = format!(
        r#"{{"type":"{ty}","challenge":"{}","origin":"{origin}","pad":""}}"#,
        b64u(challenge)
    );
    let pad = len - base.len();
    base.replace(r#""pad":"""#, &format!(r#""pad":"{}""#, "p".repeat(pad)))
        .into_bytes()
}

pub(crate) fn assertion_auth_data(
    rp: &str,
    flags_byte: u8,
    count: u32,
    ext: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = sigillr_pki::crypto::sha256(rp.as_bytes()).to_vec();
    out.push(flags_byte | if ext.is_some() { flags::ED } else { 0 });
    out.extend_from_slice(&count.to_be_bytes());
    if let Some(e) = ext {
        out.extend_from_slice(e);
    }
    out
}

/// An extensions map `{"x": h'…'}` of exactly `len` bytes.
pub(crate) fn extensions_of_len(len: usize) -> Vec<u8> {
    for n in 0..len {
        let e = cbor(&Value::Map(vec![(
            Value::Text("x".into()),
            Value::Bytes(vec![0; n]),
        )]));
        if e.len() == len {
            return e;
        }
    }
    panic!("no extensions map of {len} bytes")
}

/// Assertion authenticator data with ED set, padded to exactly `len` bytes.
pub(crate) fn assertion_auth_data_of_len(len: usize) -> Vec<u8> {
    let ext = extensions_of_len(len - 37);
    assertion_auth_data(RP_ID, FLAGS_UP_UV, 1, Some(&ext))
}

#[derive(Clone)]
pub(crate) struct AssertionParts {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) client_data: Vec<u8>,
    pub(crate) auth_data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) user_handle: Option<Vec<u8>>,
}

impl AssertionParts {
    pub(crate) fn valid() -> Self {
        Self {
            credential_id: vec![1; 16],
            client_data: client_data("webauthn.get", &[1; 32], ORIGIN),
            auth_data: assertion_auth_data(RP_ID, FLAGS_UP_UV, 1, None),
            signature: vec![0x30; 70],
            user_handle: Some(vec![2; 32]),
        }
    }

    pub(crate) fn json(&self) -> String {
        let id = b64u(&self.credential_id);
        let uh = match &self.user_handle {
            Some(u) => format!(r#","userHandle":"{}""#, b64u(u)),
            None => String::new(),
        };
        format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}"{uh}}}}}"#,
            b64u(&self.client_data),
            b64u(&self.auth_data),
            b64u(&self.signature),
        )
    }
}

pub(crate) fn ec2_key(x: &[u8], y: &[u8]) -> Value {
    Value::Map(vec![
        (int(1), int(2)),
        (int(3), int(-7)),
        (int(-1), int(1)),
        (int(-2), Value::Bytes(x.to_vec())),
        (int(-3), Value::Bytes(y.to_vec())),
    ])
}

/// Registration authenticator data around an already-encoded COSE key.
pub(crate) fn reg_auth_data(
    rp: &str,
    flags_byte: u8,
    count: u32,
    cred: &[u8],
    key: &[u8],
) -> Vec<u8> {
    let mut out = sigillr_pki::crypto::sha256(rp.as_bytes()).to_vec();
    out.push(flags_byte | flags::AT);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&u16::try_from(cred.len()).unwrap().to_be_bytes());
    out.extend_from_slice(cred);
    out.extend_from_slice(key);
    out
}

pub(crate) fn att_object(fmt: &str, stmt: Value, auth: &[u8]) -> Vec<u8> {
    cbor(&Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text(fmt.into())),
        (Value::Text("attStmt".into()), stmt),
        (Value::Text("authData".into()), Value::Bytes(auth.to_vec())),
    ]))
}

#[derive(Clone)]
pub(crate) struct RegistrationParts {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) client_data: Vec<u8>,
    pub(crate) attestation_object: Vec<u8>,
}

impl RegistrationParts {
    pub(crate) fn valid() -> Self {
        let cred = vec![1; 16];
        let key = cbor(&ec2_key(&[3; 32], &[4; 32]));
        let auth = reg_auth_data(RP_ID, FLAGS_UP_UV, 0, &cred, &key);
        Self {
            credential_id: cred,
            client_data: client_data("webauthn.create", &[1; 32], ORIGIN),
            attestation_object: att_object("none", Value::Map(vec![]), &auth),
        }
    }

    /// The same answer with `attStmt` padded so the attestation object is exactly `len` bytes.
    pub(crate) fn with_att_object_len(mut self, len: usize) -> Self {
        let key = cbor(&ec2_key(&[3; 32], &[4; 32]));
        let auth = reg_auth_data(RP_ID, FLAGS_UP_UV, 0, &self.credential_id, &key);
        for n in 0..len {
            let stmt = Value::Map(vec![(Value::Text("p".into()), Value::Bytes(vec![0; n]))]);
            let a = att_object("none", stmt, &auth);
            if a.len() == len {
                self.attestation_object = a;
                return self;
            }
        }
        panic!("no attestation object of {len} bytes")
    }

    pub(crate) fn json(&self) -> String {
        let id = b64u(&self.credential_id);
        format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","attestationObject":"{}"}}}}"#,
            b64u(&self.client_data),
            b64u(&self.attestation_object),
        )
    }
}
