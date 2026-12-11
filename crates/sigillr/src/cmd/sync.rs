//! `sigillr sync`: keep a verified copy of a registry from an instance's clone address (FTR-008).
//!
//! Exit codes: 0 ok, 1 local I/O, 2 no answer, 3 refused, 4 busy, 5 transfer, 6 copy invalid,
//! 78 configuration.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::sync::{SyncFlags, SyncOptions, SyncReport};

/// The flags of `sigillr sync`; each defaults to its `SIGILLR_SYNC_*` variable.
#[derive(Debug, clap::Args)]
pub struct SyncArgs {
    /// The clone address, e.g. https://sigillr.example.org/registry.git (SIGILLR_SYNC_UPSTREAM).
    #[arg(long)]
    pub upstream: Option<String>,
    /// The local copy's directory (SIGILLR_SYNC_CLONE).
    #[arg(long)]
    pub clone: Option<PathBuf>,
    /// The pinned signers, an OpenSSH allowed_signers file (SIGILLR_SYNC_TRUSTED_SIGNERS).
    #[arg(long)]
    pub trusted_signers: Option<PathBuf>,
    /// The pinned instance origin (SIGILLR_SYNC_INSTANCE).
    #[arg(long)]
    pub instance: Option<String>,
    /// Re-hash every object of the copy before this sync, whenever it was last done (DEF-044;
    /// otherwise every SIGILLR_SYNC_FULL_CHECK_EVERY).
    #[arg(long)]
    pub full_check: bool,
}

/// The success line.
pub fn success_line(r: &SyncReport) -> String {
    if r.up_to_date {
        format!("up to date at {}", r.head)
    } else {
        format!(
            "synced {}: {} new commits, {} objects, {} bytes",
            r.head, r.new_commits, r.objects, r.bytes
        )
    }
}

/// Runs `sigillr sync`.
pub fn run(args: SyncArgs) -> ExitCode {
    let flags = SyncFlags {
        upstream: args.upstream,
        clone: args.clone,
        trusted_signers: args.trusted_signers,
        instance: args.instance,
        full_check: args.full_check,
    };
    let opts = match SyncOptions::resolve(flags) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(e.exit_code());
        }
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
    match runtime.block_on(crate::sync::sync(&opts)) {
        Ok(r) => {
            if let Some(f) = &r.restore {
                let line = format!(
                    "followed restore {}: from {} to {}; discarded {}",
                    f.notice, f.from, f.to, f.discarded
                );
                tracing::warn!(notice = %f.notice, from = %f.from, to = %f.to, discarded = %f.discarded, "the copy followed a restore of the registry");
                println!("{line}");
            }
            println!("{}", success_line(&r));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(e.exit_code())
        }
    }
}
