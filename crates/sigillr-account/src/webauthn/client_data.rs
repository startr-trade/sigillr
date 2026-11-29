//! `clientDataJSON` (§5.8.1), decoded in phase 1. Values are kept as given and judged only in
//! phase 2.

use serde::Deserialize;

use super::ShapeError;
use super::limits::{CHALLENGE_LEN, b64_chars};

/// The members the checks read. `type`, `challenge` and `origin` must be strings,
/// `crossOrigin` a boolean when present; `topOrigin` is only noted as present or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientData {
    pub(crate) ty: String,
    pub(crate) challenge: [u8; CHALLENGE_LEN],
    pub(crate) origin: String,
    pub(crate) cross_origin: Option<bool>,
    pub(crate) top_origin_present: bool,
}

#[derive(Deserialize)]
struct Json {
    #[serde(rename = "type")]
    ty: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
    #[serde(rename = "topOrigin", default, deserialize_with = "present")]
    top_origin: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(d)?;
    Ok(true)
}

/// Decodes `bytes` (already within its bound) as client data.
pub(crate) fn parse(bytes: &[u8]) -> Result<ClientData, ShapeError> {
    std::str::from_utf8(bytes).map_err(|_| ShapeError::Utf8)?;
    let j: Json = serde_json::from_slice(bytes).map_err(|_| ShapeError::Json)?;
    if j.challenge.len() != b64_chars(CHALLENGE_LEN) {
        return Err(ShapeError::Base64("challenge"));
    }
    let raw = super::limits::b64("challenge", &j.challenge, CHALLENGE_LEN)?;
    let challenge: [u8; CHALLENGE_LEN] = raw
        .try_into()
        .map_err(|_| ShapeError::Base64("challenge"))?;
    Ok(ClientData {
        ty: j.ty,
        challenge,
        origin: j.origin,
        cross_origin: j.cross_origin,
        top_origin_present: j.top_origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn members_and_types() {
        let ok = format!(r#"{{"type":"webauthn.get","challenge":"{C}","origin":"https://a"}}"#);
        let c = parse(ok.as_bytes()).unwrap();
        assert_eq!(
            (c.ty.as_str(), c.cross_origin, c.top_origin_present),
            ("webauthn.get", None, false)
        );
        let top = format!(r#"{{"type":"t","challenge":"{C}","origin":"o","topOrigin":null}}"#);
        assert!(parse(top.as_bytes()).unwrap().top_origin_present);
        for bad in [
            format!(r#"{{"type":1,"challenge":"{C}","origin":"o"}}"#),
            format!(r#"{{"challenge":"{C}","origin":"o"}}"#),
            format!(r#"{{"type":"t","challenge":"{C}","origin":"o","crossOrigin":"true"}}"#),
            format!(r#"{{"type":"t","type":"u","challenge":"{C}","origin":"o"}}"#),
            "[]".to_owned(),
        ] {
            assert_eq!(parse(bad.as_bytes()), Err(ShapeError::Json), "{bad}");
        }
        let short = r#"{"type":"t","challenge":"AAAA","origin":"o"}"#;
        assert_eq!(
            parse(short.as_bytes()),
            Err(ShapeError::Base64("challenge"))
        );
        assert_eq!(parse(&[0xff, 0xfe]), Err(ShapeError::Utf8));
    }
}
