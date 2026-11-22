//! Steps 4 to 7: the email detectors (built in FEAT-013 T2).

use super::Reason;

/// Which form a token list was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Normalised,
    Skeleton,
}

pub(super) struct Token;

pub(super) fn tokenise(_text: &str) -> Vec<Token> {
    Vec::new()
}

pub(super) fn plain(_text: &str, _input: &str) -> Option<Reason> {
    None
}

pub(super) fn spelled_out(_tokens: &[Token]) -> Option<Reason> {
    None
}

pub(super) fn mail_domain(_tokens: &[Token], _form: Form) -> Option<Reason> {
    None
}
