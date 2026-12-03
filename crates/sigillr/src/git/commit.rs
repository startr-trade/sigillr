//! Reading a commit and its signature through the `git` program (FTR-005).
//!
//! The repository is the person's own, read exactly as `git verify-commit` reads it: `git rev-parse`,
//! `git cat-file` and `git config`, run with no shell and with `--end-of-options` before the revision, so
//! a revision can never become an option. The commit bytes are untrusted input: the parsers here never
//! panic on any input (`git_parsers_do_not_panic`).

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use time::{OffsetDateTime, UtcOffset};

/// A repository's object format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    /// The header that carries this format's signature.
    fn header(self) -> &'static [u8] {
        match self {
            ObjectFormat::Sha1 => b"gpgsig",
            ObjectFormat::Sha256 => b"gpgsig-sha256",
        }
    }
}

/// A commit, split into its signature and the payload the signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCommit {
    /// The full object id.
    pub id: String,
    /// The `committer` header's time, at the committer's offset.
    pub committer_time: OffsetDateTime,
    /// The armored signature, `None` when the commit is unsigned.
    pub signature: Option<String>,
    /// The commit object without its signature headers.
    pub payload: Vec<u8>,
}

/// Why a commit could not be read.
#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("git was not found on PATH")]
    GitMissing,
    #[error("{} is not in a git repository", .0.display())]
    NotARepository(PathBuf),
    #[error("{0:?} does not name a commit")]
    RevNotFound(String),
    #[error("the commit object is malformed: {0}")]
    Malformed(String),
    #[error("git {args} exited with status {status}: {stderr}")]
    Failed {
        args: String,
        status: i32,
        stderr: String,
    },
}

fn git(repo: &Path, args: &[&str]) -> Result<Output, GitError> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => GitError::GitMissing,
            _ => GitError::Failed {
                args: args.join(" "),
                status: -1,
                stderr: e.to_string(),
            },
        })
}

fn failed(args: &[&str], out: &Output) -> GitError {
    GitError::Failed {
        args: args.join(" "),
        status: out.status.code().unwrap_or(-1),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    }
}

/// Reads `rev` (a tag is peeled to its commit) from the repository at or above `repo`.
pub fn read_commit(repo: &Path, rev: &str) -> Result<SignedCommit, GitError> {
    let args = ["rev-parse", "--show-object-format"];
    let out = git(repo, &args)?;
    if !out.status.success() {
        return Err(match out.status.code() {
            Some(128) => GitError::NotARepository(repo.to_path_buf()),
            _ => failed(&args, &out),
        });
    }
    let format = match String::from_utf8_lossy(&out.stdout).trim() {
        "sha1" => ObjectFormat::Sha1,
        "sha256" => ObjectFormat::Sha256,
        other => return Err(GitError::Malformed(format!("object format {other:?}"))),
    };
    let spec = format!("{rev}^{{commit}}");
    let args = [
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &spec,
    ];
    let out = git(repo, &args)?;
    if !out.status.success() {
        return Err(match out.status.code() {
            Some(1) | Some(128) => GitError::RevNotFound(rev.to_owned()),
            _ => failed(&args, &out),
        });
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let args = ["cat-file", "commit", &id];
    let out = git(repo, &args)?;
    if !out.status.success() {
        return Err(failed(&args, &out));
    }
    let committer_time = committer_time(&out.stdout)?;
    let (signature, payload) = split_signature(&out.stdout, format);
    Ok(SignedCommit {
        id,
        committer_time,
        signature,
        payload,
    })
}

/// The raw commit object `id` (`git cat-file commit <id>`), signature included: the subject a
/// trusted time over a commit is verified for (FTR-036).
pub fn raw_object(repo: &Path, id: &str) -> Result<Vec<u8>, GitError> {
    let args = ["cat-file", "commit", id];
    let out = git(repo, &args)?;
    if !out.status.success() {
        return Err(failed(&args, &out));
    }
    Ok(out.stdout)
}

/// `git config --get <key>`: `Ok(None)` when the key is unset (git exits 1) or `repo` is not in a
/// repository and the key is in no global or system file.
pub fn config_get(repo: &Path, key: &str) -> Result<Option<String>, GitError> {
    let args = ["config", "--get", key];
    let out = git(repo, &args)?;
    match out.status.code() {
        Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())),
        Some(1) | Some(128) => Ok(None),
        _ => Err(failed(&args, &out)),
    }
}

/// The header lines of a commit object: everything before the first empty line, each with its LF.
fn header_lines(raw: &[u8]) -> (Vec<&[u8]>, &[u8]) {
    let mut lines = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let (line, after) = rest.split_at(end);
        if line == b"\n" {
            break;
        }
        lines.push(line);
        rest = after;
    }
    (lines, rest)
}

/// The name of a header line (`gpgsig` in `gpgsig -----BEGIN…`); `None` for a continuation line.
fn header_name(line: &[u8]) -> Option<&[u8]> {
    if line.first() == Some(&b' ') {
        return None;
    }
    let end = line
        .iter()
        .position(|&b| b == b' ' || b == b'\n')
        .unwrap_or(line.len());
    Some(&line[..end])
}

fn strip_lf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

/// Splits a raw commit object into its signature and the payload the signature covers.
///
/// Headers end at the first empty line. The signature is the value of `gpgsig` (SHA-1) or
/// `gpgsig-sha256` (SHA-256), with the one leading space of each continuation line removed and each
/// line ended by LF. The payload is the object with every `gpgsig` and `gpgsig-sha256` header and their
/// continuation lines removed, as git builds it before checking.
pub fn split_signature(raw: &[u8], format: ObjectFormat) -> (Option<String>, Vec<u8>) {
    let (lines, body) = header_lines(raw);
    let mut payload = Vec::with_capacity(raw.len());
    let mut signature: Option<Vec<u8>> = None;
    // Inside a signature header: Some(true) for this format's, Some(false) for the other's.
    let mut inside: Option<bool> = None;
    for line in lines {
        match header_name(line) {
            None if inside.is_some() => {
                if inside == Some(true)
                    && let Some(sig) = signature.as_mut()
                {
                    sig.extend_from_slice(strip_lf(&line[1..]));
                    sig.push(b'\n');
                }
                continue;
            }
            None => {}
            Some(name) if name == b"gpgsig" || name == b"gpgsig-sha256" => {
                let ours = name == format.header() && signature.is_none();
                inside = Some(ours);
                if ours {
                    let value = line.get(name.len() + 1..).unwrap_or_default();
                    let mut sig = strip_lf(value).to_vec();
                    sig.push(b'\n');
                    signature = Some(sig);
                }
                continue;
            }
            Some(_) => inside = None,
        }
        payload.extend_from_slice(line);
    }
    // `body` starts with the empty line that ended the headers (empty when there was none).
    payload.extend_from_slice(body);
    let signature = signature.map(|s| String::from_utf8_lossy(&s).into_owned());
    (signature, payload)
}

/// The `committer` header's time: its last two fields, seconds since the epoch and `±hhmm`.
pub fn committer_time(raw: &[u8]) -> Result<OffsetDateTime, GitError> {
    let (lines, _) = header_lines(raw);
    let line = lines
        .iter()
        .find(|l| header_name(l) == Some(b"committer"))
        .ok_or_else(|| GitError::Malformed("no committer header".into()))?;
    let text = std::str::from_utf8(strip_lf(line))
        .map_err(|_| GitError::Malformed("committer header is not UTF-8".into()))?;
    let mut fields = text.rsplit(' ');
    let (Some(tz), Some(secs)) = (fields.next(), fields.next()) else {
        return Err(GitError::Malformed("committer header has no time".into()));
    };
    let bad = || GitError::Malformed(format!("committer time {secs:?} {tz:?}"));
    let secs: i64 = secs.parse().map_err(|_| bad())?;
    let tz = tz.as_bytes();
    if tz.len() != 5 || !tz[1..].iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let sign: i32 = match tz[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return Err(bad()),
    };
    let digit = |i: usize| i32::from(tz[i] - b'0');
    let minutes = sign * ((digit(1) * 10 + digit(2)) * 60 + digit(3) * 10 + digit(4));
    let offset = UtcOffset::from_whole_seconds(minutes * 60).map_err(|_| bad())?;
    let at = OffsetDateTime::from_unix_timestamp(secs).map_err(|_| bad())?;
    Ok(at.to_offset(offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SIGNED: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author a <a@example.invalid> 1763625600 +0000\n\
committer c <c@example.invalid> 1763632800 +0530\n\
gpgsig -----BEGIN SSH SIGNATURE-----\n \
U1NIU0lH\n \
-----END SSH SIGNATURE-----\n\
\n\
message\n";

    #[test]
    fn split_signature_removes_the_header_and_its_continuations() {
        let (sig, payload) = split_signature(SIGNED, ObjectFormat::Sha1);
        assert_eq!(
            sig.as_deref(),
            Some("-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n")
        );
        assert_eq!(
            payload,
            b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author a <a@example.invalid> 1763625600 +0000\n\
committer c <c@example.invalid> 1763632800 +0530\n\
\n\
message\n"
        );
        // A SHA-256 repository's signature is in `gpgsig-sha256`; `gpgsig` is still removed.
        let (sig, payload2) = split_signature(SIGNED, ObjectFormat::Sha256);
        assert_eq!(sig, None);
        assert_eq!(payload2, payload);
    }

    #[test]
    fn committer_time_reads_seconds_and_offset() {
        let t = committer_time(SIGNED).unwrap();
        assert_eq!(t.unix_timestamp(), 1_763_632_800);
        assert_eq!(t.offset().whole_minutes(), 330);
        assert!(committer_time(b"tree x\n\nno committer\n").is_err());
        assert!(committer_time(b"committer c <c> x +0000\n").is_err());
        assert!(committer_time(b"committer c <c> 1 +99\n").is_err());
    }

    proptest! {
        #[test]
        fn git_parsers_do_not_panic(raw in proptest::collection::vec(any::<u8>(), 0..512),
                                    text in ".{0,256}") {
            let _ = split_signature(&raw, ObjectFormat::Sha1);
            let _ = split_signature(&raw, ObjectFormat::Sha256);
            let _ = committer_time(&raw);
            let _ = super::super::signature::kind(&text);
            let _ = super::super::signature::verify_ssh(&text, &raw);
            let armored = format!("-----BEGIN SSH SIGNATURE-----\n{text}\n-----END SSH SIGNATURE-----\n");
            let _ = super::super::signature::verify_ssh(&armored, &raw);
            let mut framed = b"committer c <c> ".to_vec();
            framed.extend_from_slice(&raw);
            let _ = committer_time(&framed);
            let mut signed = b"gpgsig ".to_vec();
            signed.extend_from_slice(&raw);
            let _ = split_signature(&signed, ObjectFormat::Sha1);
        }
    }
}
