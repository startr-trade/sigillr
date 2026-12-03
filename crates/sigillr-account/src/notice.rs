//! The permanence notice: the versioned text a person acknowledges before anything of theirs
//! is published, and the rule that decides whether an acknowledgement is still needed.
//!
//! The text of each shipped version lives in `notices/permanence/<version>.md` (full) and
//! `<version>.line.txt` (one line). A shipped file is never edited: new wording is a new file
//! and a raised [`CURRENT`] (test `shipped_notice_texts_are_frozen`).

use sigillr_model::id::{sha256, to_hex};
use sigillr_model::record::OpKind;
use sigillr_model::{OpRecord, Value};

/// A versioned notice: its full text and its one-line form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Notice {
    /// The notice's name (`permanence`).
    pub name: &'static str,
    /// Its version.
    pub version: u32,
    /// The full text.
    pub text: &'static str,
    /// The one-line form shown on every screen that publishes.
    pub line: &'static str,
}

/// The permanence notice, version 3: version 2 (the paragraph about the certificate's public
/// key, FTR-012 R-4) plus the paragraph naming a verified organisation's domain as a value
/// published permanently (FTR-030 R-9). Every identity acknowledges it once before its next
/// publish.
pub const CURRENT: Notice = Notice {
    name: "permanence",
    version: 3,
    text: include_str!("../notices/permanence/3.md"),
    line: include_str!("../notices/permanence/3.line.txt"),
};

/// The binding-life line shown beside the permanence notice (FTR-022): a frozen line, not a new
/// notice version, so nobody acknowledges anything again. Edited wording is a new file.
pub const BINDING_LINE: &str = include_str!("../notices/binding/1.line.txt");

/// Lower-case hex SHA-256 of the notice's full text: what a form sends back to prove the
/// page shown was this text.
pub fn sha256_hex(n: &Notice) -> String {
    to_hex(&sha256(n.text.as_bytes()))
}

/// What the form or JSON body sends back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeAck {
    /// The notice version shown.
    pub version: u32,
    /// The hash of the text shown.
    pub sha256: String,
}

impl NoticeAck {
    /// The acknowledgement of `n` as shown: its version and the hash of its text.
    pub fn of(n: &Notice) -> NoticeAck {
        NoticeAck {
            version: n.version,
            sha256: sha256_hex(n),
        }
    }
}

/// Why publishing is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeRequired {
    /// No acknowledgement was sent and none is stored for the current version.
    Missing,
    /// An acknowledgement was sent for another version or text.
    Stale {
        /// The version the identity has acknowledged, if any.
        acknowledged: Option<u32>,
    },
}

/// Decide whether the current notice is acknowledged.
///
/// An identity already at [`CURRENT`]`.version` needs no form (`Ok(None)`). A form ack equal
/// to [`CURRENT`] in version and hash gives `Ok(Some(version))`, the version to record.
/// Anything else is an error.
pub fn require(
    identity_version: Option<u32>,
    form: Option<&NoticeAck>,
) -> Result<Option<u32>, NoticeRequired> {
    if identity_version == Some(CURRENT.version) {
        return Ok(None);
    }
    match form {
        None => Err(NoticeRequired::Missing),
        Some(a) if a.version == CURRENT.version && a.sha256 == sha256_hex(&CURRENT) => {
            Ok(Some(CURRENT.version))
        }
        Some(_) => Err(NoticeRequired::Stale {
            acknowledged: identity_version,
        }),
    }
}

/// `detail.notice_version` of the last `acknowledge` operation, if any.
pub fn acknowledged_version(ops: &[OpRecord]) -> Option<u32> {
    ops.iter()
        .rev()
        .find(|o| o.op == OpKind::ACKNOWLEDGE)
        .and_then(|o| match o.detail.get("notice_version") {
            Some(Value::UInt(v)) => u32::try_from(*v).ok(),
            Some(Value::Int(v)) => u32::try_from(*v).ok(),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(version, sha256 of <version>.md, sha256 of <version>.line.txt)` for every shipped
    /// version. Never edit a row: a changed wording is a new version and a new row.
    const SHIPPED: &[(u32, &str, &str)] = &[
        (
            1,
            "4e6a94ccf03ec2045edda6071f500d3f1646f86dee66edcfcc3fabe7bd878636",
            "13d25c006b2bd65325a5c9b61c4154f5be23c7b7104cd4d79f8af6277c19951b",
        ),
        (
            2,
            "fcda59f6eaebb4921b9580a38e94c8b4f76708a861c12b3bb02eb14b679ba89c",
            "4dd2cefdc60a9fb3370c0aa895924a676b9f54179013b074b91677eba4605157",
        ),
        (
            3,
            "19c7f01e44bf5a5ed27bbd60f6589c7b0b4e63b2387925c73ce0c2b31777af5f",
            "8e7896434e255a288d4fb8db2195685c43c737c98476ac47299e14497bb15c6d",
        ),
    ];

    fn hash(s: &str) -> String {
        to_hex(&sha256(s.as_bytes()))
    }

    #[test]
    fn shipped_notice_texts_are_frozen() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/notices/permanence");
        for (v, text, line) in SHIPPED {
            let t = std::fs::read_to_string(format!("{dir}/{v}.md")).unwrap();
            let l = std::fs::read_to_string(format!("{dir}/{v}.line.txt")).unwrap();
            assert_eq!(hash(&t), *text, "notice {v} full text changed");
            assert_eq!(hash(&l), *line, "notice {v} line changed");
        }
        assert!(
            SHIPPED.iter().any(|r| r.0 == CURRENT.version),
            "CURRENT has no frozen row"
        );
        let row = SHIPPED.iter().find(|r| r.0 == CURRENT.version).unwrap();
        assert_eq!(hash(CURRENT.text), row.1);
        assert_eq!(hash(CURRENT.line), row.2);
        assert_eq!(sha256_hex(&CURRENT), row.1);
    }

    /// Each shipped binding line's SHA-256 (FTR-022).
    const SHIPPED_BINDING_LINES: &[(u32, &str)] = &[(
        1,
        "6675aa823b7588be6d649fd24b29f148163c24d45bca124b7aa83f07f1df3f4a",
    )];

    /// FTR-022 R-11: a shipped binding line is never edited.
    #[test]
    fn binding_line_text_is_frozen() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/notices/binding");
        for (v, line) in SHIPPED_BINDING_LINES {
            let l = std::fs::read_to_string(format!("{dir}/{v}.line.txt")).unwrap();
            assert_eq!(hash(&l), *line, "binding line {v} changed");
        }
        assert_eq!(hash(BINDING_LINE), SHIPPED_BINDING_LINES[0].1);
        assert!(BINDING_LINE.starts_with("A key stays bound for about 13 months"));
    }

    #[test]
    fn require_rules() {
        let ok = NoticeAck {
            version: CURRENT.version,
            sha256: sha256_hex(&CURRENT),
        };
        assert_eq!(require(Some(CURRENT.version), None), Ok(None));
        assert_eq!(require(None, Some(&ok)), Ok(Some(CURRENT.version)));
        assert_eq!(require(None, None), Err(NoticeRequired::Missing));
        let bad = NoticeAck {
            version: CURRENT.version,
            sha256: "00".into(),
        };
        assert_eq!(
            require(None, Some(&bad)),
            Err(NoticeRequired::Stale { acknowledged: None })
        );
        let old = NoticeAck {
            version: 0,
            sha256: sha256_hex(&CURRENT),
        };
        assert!(require(Some(0), Some(&old)).is_err());
    }
}
