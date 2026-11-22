//! Verification of the per-instance hash chain (R-5).
//!
//! Each stored line carries `seq` (from 1, never repeated) and `prev`, which is
//! `"sha256:<hex>"` of the previous line's bytes as stored (LF included), or `null` for seq 1.
//! Unknown fields are ignored, so fields may be added to the line format later.

use crate::{hex, sha256};

/// Why a chain does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// A sequence number is missing (or repeated): `found` came where `expected` should have.
    #[error("gap in the audit chain: expected seq {expected}, found {found}")]
    Gap {
        /// The sequence number that should have come next.
        expected: u64,
        /// The sequence number that came.
        found: u64,
    },
    /// The line `seq` does not name the hash of the line before it, so that line was altered.
    #[error("audit chain broken at seq {seq}: prev does not match the previous line")]
    BadPrev {
        /// The line whose `prev` does not match.
        seq: u64,
    },
    /// The line expected to be `seq` is not a well-formed event line.
    #[error("malformed audit line where seq {seq} was expected")]
    Malformed {
        /// The sequence number expected at that line.
        seq: u64,
    },
}

/// The running state of a chain check: the last line's seq and hash.
#[derive(Debug, Clone, Default)]
pub(crate) struct ChainState {
    last: Option<(u64, [u8; 32])>,
}

impl ChainState {
    /// A state that continues after the line `seq` whose hash is `hash`.
    pub(crate) fn after(seq: u64, hash: [u8; 32]) -> ChainState {
        ChainState {
            last: Some((seq, hash)),
        }
    }

    /// The last line checked: its seq and hash.
    pub(crate) fn last(&self) -> Option<(u64, [u8; 32])> {
        self.last
    }

    /// Checks one line (with or without its LF) against the chain so far.
    pub(crate) fn feed(&mut self, line: &[u8]) -> Result<u64, ChainError> {
        let expected = self.last.map_or(1, |(s, _)| s + 1);
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let v: serde_json::Value =
            serde_json::from_slice(body).map_err(|_| ChainError::Malformed { seq: expected })?;
        let seq = v
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or(ChainError::Malformed { seq: expected })?;
        let prev = match v.get("prev") {
            Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s.as_str()),
            _ => return Err(ChainError::Malformed { seq: expected }),
        };
        match self.last {
            Some((last_seq, last_hash)) => {
                if seq != last_seq + 1 {
                    return Err(ChainError::Gap {
                        expected: last_seq + 1,
                        found: seq,
                    });
                }
                if prev != Some(format!("sha256:{}", hex(&last_hash)).as_str()) {
                    return Err(ChainError::BadPrev { seq });
                }
            }
            None => {
                if seq == 0 {
                    return Err(ChainError::Malformed { seq: 1 });
                }
                // The first line checked: seq 1 must have no predecessor; a later seq starts a
                // check part-way (e.g. `--from <date>`) and its prev cannot be checked here.
                if seq == 1 && prev.is_some() {
                    return Err(ChainError::BadPrev { seq });
                }
                if seq > 1 && prev.is_none() {
                    return Err(ChainError::BadPrev { seq });
                }
            }
        }
        let mut stored = body.to_vec();
        stored.push(b'\n');
        self.last = Some((seq, sha256(&stored)));
        Ok(seq)
    }
}

/// Verifies a sequence of event lines, in order, and returns the last seq verified (0 when there
/// are none). Each item is one line as stored; a missing trailing LF is tolerated.
pub fn verify_chain(lines: impl Iterator<Item = Vec<u8>>) -> Result<u64, ChainError> {
    let mut state = ChainState::default();
    let mut last = 0;
    for line in lines {
        last = state.feed(&line)?;
    }
    Ok(last)
}
