//! [`Envelope`]: a statement's bytes and its signature, and the two carriers: commit trailers
//! and detached files.

use base64ct::{Base64, Encoding};

use super::error::DelegationError;
use super::sig::MAX_SIGNATURE_BYTES;
use super::statement::MAX_STATEMENT_BYTES;

/// The trailer carrying the statement: standard base64 of its bytes.
pub(crate) const TRAILER_STATEMENT: &str = "Sigillr-Delegation";
/// The trailer carrying the statement's signature: the armour's base64 body on one line.
pub(crate) const TRAILER_SIGNATURE: &str = "Sigillr-Delegation-Signature";

const ARMOUR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const ARMOUR_END: &str = "-----END SSH SIGNATURE-----";
const ARMOUR_COLUMNS: usize = 70;

/// A delegation statement's exact bytes and its SSH signature armour.
///
/// Built with [`Envelope::new`] from detached files (`<id>.delegation.json` and
/// `<id>.delegation.sig`), or read from a commit message's trailers with
/// [`Envelope::from_commit_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    statement: Vec<u8>,
    signature: String,
}

impl Envelope {
    /// An envelope from the statement's bytes and its signature armour, as read from detached
    /// files. Nothing is checked until the envelope is verified.
    pub fn new(statement: Vec<u8>, signature_armour: String) -> Envelope {
        Envelope {
            statement,
            signature: signature_armour,
        }
    }

    /// Reads the two trailers `Sigillr-Delegation` and `Sigillr-Delegation-Signature` from the
    /// last paragraph of a commit message. A message with neither answers `Ok(None)`. Only one
    /// of the two, either twice, a folded continuation line, or a value that is not base64 is
    /// `Malformed`.
    pub fn from_commit_message(message: &str) -> Result<Option<Envelope>, DelegationError> {
        let lines: Vec<&str> = message.lines().map(|l| l.trim_end_matches('\r')).collect();
        let end = lines
            .iter()
            .rposition(|l| !l.trim().is_empty())
            .map_or(0, |i| i + 1);
        let start = lines[..end]
            .iter()
            .rposition(|l| l.trim().is_empty())
            .map_or(0, |i| i + 1);
        let paragraph = &lines[start..end];

        let mut statement: Option<&str> = None;
        let mut signature: Option<&str> = None;
        let mut previous_ours = false;
        for line in paragraph {
            if line.starts_with([' ', '\t']) {
                if previous_ours {
                    return Err(DelegationError::malformed(
                        "a delegation trailer is folded over several lines",
                    ));
                }
                continue;
            }
            previous_ours = false;
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim_end();
            let slot = if key.eq_ignore_ascii_case(TRAILER_STATEMENT) {
                &mut statement
            } else if key.eq_ignore_ascii_case(TRAILER_SIGNATURE) {
                &mut signature
            } else {
                continue;
            };
            if slot.is_some() {
                return Err(DelegationError::malformed(format!(
                    "the trailer {key} appears more than once"
                )));
            }
            *slot = Some(value.trim());
            previous_ours = true;
        }

        let (statement, signature) = match (statement, signature) {
            (None, None) => return Ok(None),
            (Some(s), Some(g)) => (s, g),
            _ => {
                return Err(DelegationError::malformed(
                    "only one of the two delegation trailers is present",
                ));
            }
        };
        if statement.len() > MAX_STATEMENT_BYTES.div_ceil(3) * 4
            || signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(DelegationError::malformed(
                "a delegation trailer is too large",
            ));
        }
        let bytes = Base64::decode_vec(statement).map_err(|_| {
            DelegationError::malformed("the Sigillr-Delegation trailer is not standard base64")
        })?;
        Base64::decode_vec(signature).map_err(|_| {
            DelegationError::malformed(
                "the Sigillr-Delegation-Signature trailer is not standard base64",
            )
        })?;
        Ok(Some(Envelope::new(bytes, armour(signature))))
    }

    /// The two trailer lines, `Sigillr-Delegation: …` and `Sigillr-Delegation-Signature: …`,
    /// each ending with a line feed, for a delegate to append to a commit message's last
    /// paragraph.
    pub fn to_trailers(&self) -> String {
        let body: String = self
            .signature
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != ARMOUR_BEGIN && *l != ARMOUR_END)
            .collect();
        format!(
            "{TRAILER_STATEMENT}: {}\n{TRAILER_SIGNATURE}: {body}\n",
            Base64::encode_string(&self.statement)
        )
    }

    /// The statement's exact bytes.
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    /// The signature armour.
    pub fn signature(&self) -> &str {
        &self.signature
    }
}

/// Wraps a one-line base64 body into an SSH signature armour at 70 columns.
fn armour(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + body.len() / ARMOUR_COLUMNS + 64);
    out.push_str(ARMOUR_BEGIN);
    out.push('\n');
    for chunk in body.as_bytes().chunks(ARMOUR_COLUMNS) {
        // The body was decoded as base64 above, so it is ASCII.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(ARMOUR_END);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::{HashAlg, LineEnding, PrivateKey, SshSig};

    use super::*;

    fn signed() -> Envelope {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
        let statement = br#"{"v":1}"#.to_vec();
        let sig = key
            .sign("sigillr-delegation", HashAlg::Sha512, &statement)
            .unwrap();
        Envelope::new(statement, sig.to_pem(LineEnding::LF).unwrap())
    }

    #[test]
    fn trailers_round_trip() {
        let env = signed();
        let message = format!("Fix the build\n\nBody text.\n\n{}", env.to_trailers());
        let back = Envelope::from_commit_message(&message).unwrap().unwrap();
        assert_eq!(back.statement(), env.statement());
        assert_eq!(
            SshSig::from_pem(back.signature()).unwrap(),
            SshSig::from_pem(env.signature()).unwrap()
        );
        // CRLF line endings read the same.
        let crlf = message.replace('\n', "\r\n");
        assert_eq!(Envelope::from_commit_message(&crlf).unwrap(), Some(back));
    }

    #[test]
    fn trailers_duplicated_refused() {
        let env = signed();
        let t = env.to_trailers();
        let twice = format!("Subject\n\n{t}{t}");
        assert!(matches!(
            Envelope::from_commit_message(&twice),
            Err(DelegationError::Malformed { .. })
        ));
        let first = t.lines().next().unwrap();
        let one = format!("Subject\n\n{first}\n");
        assert!(matches!(
            Envelope::from_commit_message(&one),
            Err(DelegationError::Malformed { .. })
        ));
        let folded = format!(
            "Subject\n\n{first}\n  more\n{}\n",
            t.lines().nth(1).unwrap()
        );
        assert!(matches!(
            Envelope::from_commit_message(&folded),
            Err(DelegationError::Malformed { .. })
        ));
    }

    #[test]
    fn trailers_absent_is_none() {
        assert_eq!(
            Envelope::from_commit_message("Subject\n\nSigned-off-by: A <a@example.org>\n"),
            Ok(None)
        );
        // Trailers outside the last paragraph are not read.
        let env = signed();
        let earlier = format!("Subject\n\n{}\nLast paragraph.\n", env.to_trailers());
        assert_eq!(Envelope::from_commit_message(&earlier), Ok(None));
        assert_eq!(Envelope::from_commit_message(""), Ok(None));
    }
}
