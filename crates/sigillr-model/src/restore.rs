//! The restore notice (DEF-008): `.sigillr/restores/<seq:06>.yaml`, the public record of a
//! deliberate restore of the registry to an older head. It is committed, signed, as the first
//! commit after the restored head, so that copies and verifiers that hold a later head can tell
//! a restore from a rollback.

use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use time::OffsetDateTime;

use crate::format::Versioned;
use crate::id::CommitId;
use crate::record::{Ts, ts};

/// A deliberate restore of the registry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RestoreNotice {
    /// 1, 2, 3, … with no gaps: one more than the notices before it.
    pub seq: u32,
    /// When the restore was made.
    #[serde(with = "ts")]
    pub at: OffsetDateTime,
    /// The instance, as `.sigillr/format` says.
    pub origin: String,
    /// The recorded head the restore discarded.
    pub from: CommitId,
    /// The restored head: the notice commit's parent.
    pub to: CommitId,
}

impl Versioned for RestoreNotice {
    const FORMAT: &'static str = "sigillr.restore/v1";
}

impl Serialize for RestoreNotice {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("RestoreNotice", 6)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("seq", &self.seq)?;
        st.serialize_field("at", &Ts(&self.at))?;
        st.serialize_field("origin", &self.origin)?;
        st.serialize_field("from", &self.from)?;
        st.serialize_field("to", &self.to)?;
        st.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{from_yaml, to_yaml};

    fn notice() -> RestoreNotice {
        RestoreNotice {
            seq: 1,
            at: time::macros::datetime!(2026-11-28 12:00:00 UTC),
            origin: "https://sigillr.example.org".into(),
            from: "1111111111111111111111111111111111111111"
                .parse()
                .expect("from"),
            to: "2222222222222222222222222222222222222222"
                .parse()
                .expect("to"),
        }
    }

    #[test]
    fn restore_notice_round_trips() {
        let n = notice();
        let back: RestoreNotice = from_yaml(&to_yaml(&n)).expect("parse");
        assert_eq!(back, n);
    }

    #[test]
    fn restore_notice_format_line() {
        let text = String::from_utf8(to_yaml(&notice())).expect("utf-8");
        // the model's record serialiser quotes a timestamp and an all-digit id
        assert_eq!(
            text,
            "format: sigillr.restore/v1\n\
             seq: 1\n\
             at: \"2026-11-28T12:00:00Z\"\n\
             origin: https://sigillr.example.org\n\
             from: \"1111111111111111111111111111111111111111\"\n\
             to: \"2222222222222222222222222222222222222222\"\n"
        );
        // another record kind is refused
        let other = text.replace("sigillr.restore/v1", "sigillr.op/v1");
        assert!(from_yaml::<RestoreNotice>(other.as_bytes()).is_err());
    }
}
