//! `sigillr audit verify` and `sigillr audit status` (FTR-001).
//!
//! Both read only the `SIGILLR_AUDIT_*` settings they need, so they run beside the service
//! (status reads the spool without taking its lock) or on an operator's machine. `verify` runs
//! with the audit role's credential in `SIGILLR_AUDIT_S3_ACCESS_KEY_ID` and
//! `SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY` (or `_FILE`): the writer's cannot read.

use std::path::PathBuf;
use std::process::ExitCode;

use secrecy::SecretString;
use sigillr_audit::{S3Reader, VerifyError};

use crate::cli::EXIT_CONFIG;
use crate::config::parse;

/// The `audit` subcommands.
#[derive(clap::Subcommand)]
pub enum AuditCommand {
    /// Read every stored object of an instance, in order, and verify its hash chain. Prints
    /// `verified <n> events up to seq <s>`, or exits 1 naming the first gap or altered line.
    Verify {
        /// The instance id (the `instance` file of its spool; part of every object key).
        #[arg(long)]
        instance: String,
    },
    /// Print the local spool's backlog: instance, segments and bytes waiting for upload.
    Status {
        /// The spool directory (default `SIGILLR_AUDIT_SPOOL_DIR`).
        #[arg(long)]
        spool_dir: Option<PathBuf>,
    },
}

/// The variable `env`, or the content of the file `env_FILE` names (secrets).
fn var(env: &str, secret: bool) -> Option<String> {
    if let Some(v) = std::env::var(env).ok().filter(|v| !v.is_empty()) {
        return Some(v);
    }
    if !secret {
        return None;
    }
    let path = std::env::var(format!("{env}_FILE"))
        .ok()
        .filter(|v| !v.is_empty())?;
    parse::secret_file(path.as_ref()).ok()
}

fn required(env: &str, secret: bool) -> Result<String, String> {
    var(env, secret).ok_or_else(|| format!("missing required setting {env}"))
}

/// Runs an `audit` subcommand.
pub fn run(cmd: AuditCommand) -> ExitCode {
    match cmd {
        AuditCommand::Status { spool_dir } => status(spool_dir),
        AuditCommand::Verify { instance } => verify(&instance),
    }
}

fn status(spool_dir: Option<PathBuf>) -> ExitCode {
    let Some(dir) = spool_dir.or_else(|| var("SIGILLR_AUDIT_SPOOL_DIR", false).map(PathBuf::from))
    else {
        eprintln!("missing required setting SIGILLR_AUDIT_SPOOL_DIR (or --spool-dir)");
        return ExitCode::from(EXIT_CONFIG);
    };
    match sigillr_audit::spool::inspect(&dir) {
        Ok(st) => {
            println!(
                "instance {}",
                st.instance.as_deref().unwrap_or("(none yet)")
            );
            println!("segments waiting {}", st.segments);
            println!("bytes waiting {}", st.bytes);
            if let Some(seq) = st.oldest_first_seq {
                println!("oldest waiting seq {seq}");
            }
            if let Some(seq) = st.head_seq {
                println!("head seq {seq}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("cannot read the audit spool {}: {e}", dir.display());
            ExitCode::FAILURE
        }
    }
}

fn verify(instance: &str) -> ExitCode {
    let setup = (|| {
        let endpoint = parse::url(&required("SIGILLR_AUDIT_S3_ENDPOINT", false)?)?;
        let bucket = required("SIGILLR_AUDIT_S3_BUCKET", false)?;
        let region = var("SIGILLR_AUDIT_S3_REGION", false).unwrap_or_else(|| "us-east-1".into());
        let key_id = required("SIGILLR_AUDIT_S3_ACCESS_KEY_ID", false)?;
        let secret = SecretString::from(required("SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY", true)?);
        S3Reader::new(endpoint, &bucket, &region, &key_id, &secret).map_err(|e| e.to_string())
    })();
    let reader = match setup {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(reader.verify_instance(instance)) {
        Ok(v) => {
            println!("verified {} events up to seq {}", v.events, v.last_seq);
            ExitCode::SUCCESS
        }
        Err(VerifyError::Chain(e)) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("cannot read the audit objects: {e}");
            ExitCode::FAILURE
        }
    }
}
