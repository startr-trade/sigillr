//! A software WebAuthn authenticator for tests (FTR-010): it answers the options a page renders
//! the way a browser and a platform authenticator would, with `attestation: "none"`, and lets a
//! test bend every part a relying party checks (flags, origin, RP ID, format, credential id
//! length, user handle, signature).
//!
//! It encodes CBOR with ciborium and signs through `sigillr_pki::crypto`, so it shares no code
//! with the verifier it tests.

use ciborium::Value;
use data_encoding::BASE64URL_NOPAD;
use serde_json::json;
use sha2::Digest as _;
use sigillr_pki::crypto::{Ed25519Key, PrivateKey, PublicKey};

enum Key {
    Es256(PrivateKey),
    Ed25519(Ed25519Key),
}

/// A software authenticator holding one credential.
pub struct SoftAuthenticator {
    key: Key,
    credential_id: Vec<u8>,
    counter: u32,
    up: bool,
    uv: bool,
    be: bool,
    bs: bool,
    origin: Option<String>,
    rp_id: Option<String>,
    fmt: String,
    user_handle: Option<Option<Vec<u8>>>,
    tamper: bool,
}

fn b64(b: &[u8]) -> String {
    BASE64URL_NOPAD.encode(b)
}

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("CBOR encodes into a Vec");
    out
}

fn random_id(len: usize) -> Vec<u8> {
    let mut id = vec![0u8; len];
    getrandom::getrandom(&mut id).expect("the system random source");
    id
}

/// What the authenticator reads from the options JSON.
struct Options {
    challenge: String,
    rp_id: String,
}

fn options(options_json: &str) -> Options {
    let v: serde_json::Value = serde_json::from_str(options_json).expect("options are JSON");
    let challenge = v["challenge"]
        .as_str()
        .expect("options carry a challenge")
        .to_owned();
    let rp_id = v["rp"]["id"]
        .as_str()
        .or_else(|| v["rpId"].as_str())
        .expect("options carry an RP ID")
        .to_owned();
    Options { challenge, rp_id }
}

impl SoftAuthenticator {
    fn with_key(key: Key) -> Self {
        Self {
            key,
            credential_id: random_id(16),
            counter: 0,
            up: true,
            uv: true,
            be: false,
            bs: false,
            origin: None,
            rp_id: None,
            fmt: "none".to_owned(),
            user_handle: None,
            tamper: false,
        }
    }

    /// A new ES256 (P-256) credential, counter 0, UP and UV set, a 16-byte credential id.
    pub fn new_es256() -> Self {
        Self::with_key(Key::Es256(
            PrivateKey::generate_p256().expect("a P-256 key"),
        ))
    }

    /// A new EdDSA (Ed25519) credential.
    pub fn new_ed25519() -> Self {
        Self::with_key(Key::Ed25519(
            Ed25519Key::generate().expect("an Ed25519 key"),
        ))
    }

    /// Starts the signature counter at `n` (0 means the authenticator keeps no counter).
    pub fn with_counter(mut self, n: u32) -> Self {
        self.counter = n;
        self
    }

    /// Sets the UP, UV, BE and BS flags of every later answer.
    pub fn flags(&mut self, up: bool, uv: bool, be: bool, bs: bool) -> &mut Self {
        (self.up, self.uv, self.be, self.bs) = (up, uv, be, bs);
        self
    }

    /// The origin the client data names (default `https://<rp id>`).
    pub fn origin(&mut self, origin: &str) -> &mut Self {
        self.origin = Some(origin.to_owned());
        self
    }

    /// The RP ID whose hash goes into the authenticator data (default: the options').
    pub fn rp_id(&mut self, rp_id: &str) -> &mut Self {
        self.rp_id = Some(rp_id.to_owned());
        self
    }

    /// The attestation format (default `none`; the statement stays empty).
    pub fn fmt(&mut self, fmt: &str) -> &mut Self {
        self.fmt = fmt.to_owned();
        self
    }

    /// A new random credential id of `len` bytes.
    pub fn credential_id_len(&mut self, len: usize) -> &mut Self {
        self.credential_id = random_id(len);
        self
    }

    /// Overrides the user handle of later assertions: `None` leaves it out.
    pub fn user_handle(&mut self, handle: Option<Vec<u8>>) -> &mut Self {
        self.user_handle = Some(handle);
        self
    }

    /// Flips one byte of the next assertion's signature (one shot).
    pub fn tamper_signature(&mut self) -> &mut Self {
        self.tamper = true;
        self
    }

    /// The credential id.
    pub fn credential_id(&self) -> Vec<u8> {
        self.credential_id.clone()
    }

    /// The public key: a 65-byte uncompressed P-256 point, or 32 Ed25519 bytes.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => match k.public_key().expect("a public key") {
                PublicKey::P256 { x, y } => {
                    let mut p = vec![0x04];
                    p.extend_from_slice(&x);
                    p.extend_from_slice(&y);
                    p
                }
                PublicKey::Rsa { .. } => unreachable!("only P-256 keys are made"),
            },
            Key::Ed25519(k) => k.public_bytes().to_vec(),
        }
    }

    fn cose_key(&self) -> Value {
        let pk = self.public_key_bytes();
        match &self.key {
            Key::Es256(_) => Value::Map(vec![
                (int(1), int(2)),
                (int(3), int(-7)),
                (int(-1), int(1)),
                (int(-2), Value::Bytes(pk[1..33].to_vec())),
                (int(-3), Value::Bytes(pk[33..].to_vec())),
            ]),
            Key::Ed25519(_) => Value::Map(vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (int(-2), Value::Bytes(pk)),
            ]),
        }
    }

    fn flags_byte(&self, at: bool) -> u8 {
        let mut f = 0u8;
        for (on, bit) in [
            (self.up, 0x01),
            (self.uv, 0x04),
            (self.be, 0x08),
            (self.bs, 0x10),
            (at, 0x40),
        ] {
            if on {
                f |= bit;
            }
        }
        f
    }

    fn client_data(&self, ty: &str, o: &Options) -> Vec<u8> {
        let origin = self
            .origin
            .clone()
            .unwrap_or_else(|| format!("https://{}", o.rp_id));
        json!({"type": ty, "challenge": o.challenge, "origin": origin, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    fn auth_data_head(&self, o: &Options, at: bool) -> Vec<u8> {
        let rp = self.rp_id.as_deref().unwrap_or(&o.rp_id);
        let mut out = sha2::Sha256::digest(rp.as_bytes()).to_vec();
        out.push(self.flags_byte(at));
        out.extend_from_slice(&self.counter.to_be_bytes());
        out
    }

    /// The registration response to creation options, as the page posts it.
    pub fn create(&self, options_json: &str) -> String {
        let o = options(options_json);
        let client_data = self.client_data("webauthn.create", &o);
        let mut auth = self.auth_data_head(&o, true);
        auth.extend_from_slice(&[0u8; 16]);
        auth.extend_from_slice(
            &u16::try_from(self.credential_id.len())
                .expect("a credential id under 64 KiB")
                .to_be_bytes(),
        );
        auth.extend_from_slice(&self.credential_id);
        auth.extend_from_slice(&cbor(&self.cose_key()));
        let att = cbor(&Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text(self.fmt.clone())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(auth)),
        ]));
        let id = b64(&self.credential_id);
        json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data),
                "attestationObject": b64(&att),
                "transports": ["internal"],
            },
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
        })
        .to_string()
    }

    /// The assertion for request options, signed for `user_handle` (unless overridden). A
    /// non-zero counter is incremented first.
    pub fn get(&mut self, options_json: &str, user_handle: &[u8]) -> String {
        if self.counter != 0 {
            self.counter += 1;
        }
        let o = options(options_json);
        let client_data = self.client_data("webauthn.get", &o);
        let auth = self.auth_data_head(&o, false);
        let mut message = auth.clone();
        message.extend_from_slice(&sha2::Sha256::digest(&client_data));
        let mut sig = match &self.key {
            Key::Es256(k) => k.sign_der(&message).expect("an ES256 signature"),
            Key::Ed25519(k) => k.sign(&message).to_vec(),
        };
        if std::mem::take(&mut self.tamper) {
            let last = sig.len() - 1;
            sig[last] ^= 0x01;
        }
        let handle = match &self.user_handle {
            Some(h) => h.clone(),
            None => Some(user_handle.to_vec()),
        };
        let id = b64(&self.credential_id);
        let mut response = json!({
            "clientDataJSON": b64(&client_data),
            "authenticatorData": b64(&auth),
            "signature": b64(&sig),
        });
        if let Some(h) = handle {
            response["userHandle"] = json!(b64(&h));
        }
        json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": response,
            "authenticatorAttachment": "platform",
            "clientExtensionResults": {},
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_authenticator_output_parses() {
        let opts = json!({
            "rp": {"id": "example.org", "name": "Sigillr"},
            "challenge": b64(&[7; 32]),
        })
        .to_string();
        for mut a in [
            SoftAuthenticator::new_es256(),
            SoftAuthenticator::new_ed25519().with_counter(5),
        ] {
            let reg: serde_json::Value = serde_json::from_str(&a.create(&opts)).unwrap();
            assert_eq!(reg["type"], "public-key");
            let att = BASE64URL_NOPAD
                .decode(
                    reg["response"]["attestationObject"]
                        .as_str()
                        .unwrap()
                        .as_bytes(),
                )
                .unwrap();
            let v: Value = ciborium::de::from_reader(att.as_slice()).unwrap();
            assert_eq!(v.as_map().unwrap().len(), 3);
            let get_opts = json!({"rpId": "example.org", "challenge": b64(&[8; 32])}).to_string();
            let before = a.counter;
            let asr: serde_json::Value =
                serde_json::from_str(&a.get(&get_opts, b"handle")).unwrap();
            assert_eq!(asr["response"]["userHandle"], b64(b"handle"));
            let ad = BASE64URL_NOPAD
                .decode(
                    asr["response"]["authenticatorData"]
                        .as_str()
                        .unwrap()
                        .as_bytes(),
                )
                .unwrap();
            assert_eq!(ad.len(), 37);
            let count = u32::from_be_bytes(ad[33..37].try_into().unwrap());
            assert_eq!(count, if before == 0 { 0 } else { before + 1 });
            assert_eq!(ad[32], 0x05, "UP and UV");
        }
        let mut a = SoftAuthenticator::new_es256();
        a.user_handle(None);
        let asr: serde_json::Value = serde_json::from_str(
            &a.get(&json!({"rpId": "x", "challenge": "AA"}).to_string(), b"h"),
        )
        .unwrap();
        assert!(asr["response"].get("userHandle").is_none());
    }
}
