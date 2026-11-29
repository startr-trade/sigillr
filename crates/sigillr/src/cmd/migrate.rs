//! `sigillr migrate`: the migration job's one command (FEAT-014).
//!
//! It applies the private-store migrations, then pre-builds the index (FEAT-012) from the
//! registry source the environment names:
//!
//! - `SIGILLR_SYNC_UPSTREAM`: a verified copy fetched from the running instance with
//!   `sigillr sync` (FTR-008), on `SIGILLR_SYNC_CLONE` or a scratch directory. The job holds no
//!   key of the server and never reads the server's volume.
//! - `SIGILLR_REGISTRY_PATH`: a local registry, as `index prepare` reads it.
//! - neither: the pre-build is skipped; the server builds the index itself at start.
//!
//! It exits 0 printing the applied versions, and 1 (or 78) naming the failing step. For a copy,
//! the outcome of the sync decides as the Design's outcome table says: no answer, a stopped
//! transfer or a busy copy skip the pre-build with a warning; a refusal or an invalid copy fail
//! the job.

use std::path::PathBuf;
use std::process::ExitCode;

use secrecy::SecretString;
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::clone::LocalCopy;

use crate::cli::EXIT_CONFIG;
use crate::cmd::index::{self, IndexCommand};
use crate::sync::{SyncError, SyncFlags, SyncOptions, SyncReport};

/// Where the pre-build reads the registry.
#[derive(Debug)]
pub enum RegistrySource {
    /// No source: the pre-build is skipped.
    None,
    /// A local registry (`SIGILLR_REGISTRY_PATH`).
    Local(PathBuf),
    /// A verified copy fetched from an instance (`SIGILLR_SYNC_UPSTREAM`).
    Clone(Box<SyncOptions>),
}

/// What the job does with the index after the sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrebuildOutcome {
    /// The copy is verified: print this line, then prepare from it.
    Prepared(String),
    /// Skip the pre-build with this warning; the job succeeds.
    Skipped(String),
    /// Fail the job with this message.
    Failed(String),
}

fn set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// The registry source, chosen from the environment before any database connection. `scratch`
/// is the copy's directory when `SIGILLR_SYNC_CLONE` is unset.
pub fn registry_source(scratch: impl FnOnce() -> PathBuf) -> Result<RegistrySource, SyncError> {
    let upstream = set("SIGILLR_SYNC_UPSTREAM");
    let local = set("SIGILLR_REGISTRY_PATH");
    match (upstream, local) {
        (true, true) => Err(SyncError::Config(
            "set one registry source: SIGILLR_SYNC_UPSTREAM or SIGILLR_REGISTRY_PATH".to_owned(),
        )),
        (false, false) => Ok(RegistrySource::None),
        (false, true) => Ok(RegistrySource::Local(PathBuf::from(
            std::env::var_os("SIGILLR_REGISTRY_PATH").unwrap_or_default(),
        ))),
        (true, false) => {
            let clone = if set("SIGILLR_SYNC_CLONE") {
                None
            } else {
                Some(scratch())
            };
            SyncOptions::resolve(SyncFlags {
                clone,
                ..SyncFlags::default()
            })
            .map(|o| RegistrySource::Clone(Box::new(o)))
        }
    }
}

/// Maps the sync's result to the job's outcome and exit code (the Design's outcome table).
pub fn outcome(r: Result<SyncReport, SyncError>, upstream: &str) -> (PrebuildOutcome, u8) {
    match r {
        Ok(rep) => {
            let full = if rep.full_clone { ", full clone" } else { "" };
            (
                PrebuildOutcome::Prepared(format!(
                    "index pre-build from copy at {} ({} new commits{full})",
                    rep.head, rep.new_commits
                )),
                0,
            )
        }
        Err(SyncError::NoAnswer(cause)) => (
            PrebuildOutcome::Skipped(format!(
                "warning: index pre-build skipped: no instance answered at {upstream} ({cause})"
            )),
            0,
        ),
        Err(SyncError::Transfer(cause)) => (
            PrebuildOutcome::Skipped(format!(
                "warning: index pre-build skipped: transfer from {upstream} stopped: {cause}; raise SIGILLR_SYNC_TIMEOUT / _MAX_BYTES / _MAX_OBJECTS if it recurs"
            )),
            0,
        ),
        Err(SyncError::Busy) => (
            PrebuildOutcome::Skipped(
                "warning: index pre-build skipped: the copy is in use by another sync".to_owned(),
            ),
            0,
        ),
        Err(SyncError::Refused(m)) => (
            PrebuildOutcome::Failed(format!("registry copy refused: {m}")),
            1,
        ),
        Err(SyncError::CopyInvalid(m)) => (
            PrebuildOutcome::Failed(format!(
                "registry copy invalid: {m}; see docs/guide/running.md \"When the migrate job refuses its copy\""
            )),
            1,
        ),
        Err(e @ SyncError::Config(_)) => (
            PrebuildOutcome::Failed(format!("registry copy failed: {e}")),
            EXIT_CONFIG,
        ),
        Err(e @ SyncError::Local(_)) => (
            PrebuildOutcome::Failed(format!("registry copy failed: {e}")),
            1,
        ),
    }
}

/// Runs `sigillr migrate`.
pub fn run() -> ExitCode {
    // As `serve` reads it: the variable or `SIGILLR_PRIVATE_DATABASE_URL_FILE`.
    let url = match crate::config::setting_from_env("SIGILLR_PRIVATE_DATABASE_URL") {
        Ok(url) => url,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    // The registry source, before any connection; a scratch copy lives under $TMPDIR and is
    // removed on every path (the TempDir is dropped on return).
    let mut scratch: Option<tempfile::TempDir> = None;
    let mut scratch_err = None;
    let source = registry_source(|| match tempfile::tempdir() {
        Ok(d) => {
            let p = d.path().join("registry.git");
            scratch = Some(d);
            p
        }
        Err(e) => {
            scratch_err = Some(e.to_string());
            PathBuf::new()
        }
    });
    if let Some(e) = scratch_err {
        eprintln!("registry copy failed: cannot make a scratch directory: {e}");
        return ExitCode::FAILURE;
    }
    let source = match source {
        Ok(s) => s,
        Err(e) => {
            eprintln!("registry copy failed: {e}");
            return ExitCode::from(e.exit_code());
        }
    };
    let index_url = match &source {
        RegistrySource::Clone(_) => {
            match crate::config::setting_from_env("SIGILLR_INDEX_DATABASE_URL") {
                Ok(u) => Some(u),
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(EXIT_CONFIG);
                }
            }
        }
        _ => None,
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let store = PrivateStore::connect(PrivateConfig::new(SecretString::from(url))).await?;
        store.migrate().await?;
        store.check_migrated().await
    });
    match result {
        Ok(()) => {
            let versions: Vec<String> = PrivateStore::migration_versions()
                .iter()
                .map(|v| format!("{v:04}"))
                .collect();
            println!("private store migrated: {}", versions.join(", "));
        }
        Err(e) => {
            eprintln!("private store migration failed: {e}");
            return ExitCode::FAILURE;
        }
    }
    let code = match source {
        RegistrySource::None => {
            println!("index pre-build skipped: no registry source");
            ExitCode::SUCCESS
        }
        RegistrySource::Local(_) => {
            drop(runtime);
            return index::run(IndexCommand::Prepare { from: None });
        }
        RegistrySource::Clone(opts) => {
            let index_url = index_url.unwrap_or_default();
            runtime.block_on(prebuild_from_copy(&opts, &index_url))
        }
    };
    drop(runtime);
    drop(scratch);
    code
}

async fn prebuild_from_copy(opts: &SyncOptions, index_url: &str) -> ExitCode {
    let upstream = opts.upstream.as_str().to_owned();
    let (outcome, code) = outcome(crate::sync::sync(opts).await, &upstream);
    match outcome {
        PrebuildOutcome::Skipped(warning) => {
            tracing::warn!(upstream = %upstream, "{warning}");
            println!("{warning}");
            ExitCode::from(code)
        }
        PrebuildOutcome::Failed(message) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
        PrebuildOutcome::Prepared(line) => {
            println!("{line}");
            let reader = tokio::task::block_in_place(|| {
                LocalCopy::open_or_init(&opts.clone)?.reader(&opts.trusted)
            });
            let prepared = match reader {
                Ok(r) => index::prepare_with(&r, index_url).await,
                Err(e) => Err(sigillr_index::IndexError::Store(e)),
            };
            match prepared {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("index pre-build from copy failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_maps_each_sync_error() {
        let up = "https://sigillr.example/registry.git";
        let head: sigillr_model::CommitId = "0123456789abcdef0123456789abcdef01234567"
            .parse()
            .expect("id");
        let rep = |full, n| SyncReport {
            head,
            up_to_date: n == 0,
            full_clone: full,
            new_commits: n,
            objects: 0,
            bytes: 0,
            restore: None,
        };
        assert_eq!(
            outcome(Ok(rep(true, 5)), up),
            (
                PrebuildOutcome::Prepared(format!(
                    "index pre-build from copy at {head} (5 new commits, full clone)"
                )),
                0
            )
        );
        assert_eq!(
            outcome(Ok(rep(false, 3)), up).0,
            PrebuildOutcome::Prepared(format!(
                "index pre-build from copy at {head} (3 new commits)"
            ))
        );
        assert_eq!(
            outcome(Ok(rep(false, 0)), up).0,
            PrebuildOutcome::Prepared(format!(
                "index pre-build from copy at {head} (0 new commits)"
            ))
        );
        let (o, c) = outcome(Err(SyncError::NoAnswer("refused".into())), up);
        assert_eq!(c, 0);
        assert_eq!(
            o,
            PrebuildOutcome::Skipped(format!(
                "warning: index pre-build skipped: no instance answered at {up} (refused)"
            ))
        );
        let (o, c) = outcome(Err(SyncError::Transfer("limit".into())), up);
        assert_eq!(c, 0);
        assert!(matches!(&o, PrebuildOutcome::Skipped(w)
            if w.starts_with(&format!("warning: index pre-build skipped: transfer from {up} stopped: limit;"))
            && w.ends_with("raise SIGILLR_SYNC_TIMEOUT / _MAX_BYTES / _MAX_OBJECTS if it recurs")));
        assert_eq!(
            outcome(Err(SyncError::Busy), up),
            (
                PrebuildOutcome::Skipped(
                    "warning: index pre-build skipped: the copy is in use by another sync".into()
                ),
                0
            )
        );
        assert_eq!(
            outcome(Err(SyncError::Refused("commit x is not signed".into())), up),
            (
                PrebuildOutcome::Failed("registry copy refused: commit x is not signed".into()),
                1
            )
        );
        let (o, c) = outcome(Err(SyncError::CopyInvalid("bad".into())), up);
        assert_eq!(c, 1);
        assert!(matches!(&o, PrebuildOutcome::Failed(m)
            if m.starts_with("registry copy invalid: bad; see docs/guide/running.md")));
        let (o, c) = outcome(Err(SyncError::Local("disk full".into())), up);
        assert_eq!(c, 1);
        assert!(
            matches!(&o, PrebuildOutcome::Failed(m) if m.starts_with("registry copy failed: "))
        );
        let (o, c) = outcome(Err(SyncError::Config("SIGILLR_SYNC_X bad".into())), up);
        assert_eq!(c, 78);
        assert!(
            matches!(&o, PrebuildOutcome::Failed(m) if m.starts_with("registry copy failed: "))
        );
    }
}
