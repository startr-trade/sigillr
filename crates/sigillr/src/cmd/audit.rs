//! `sigillr audit verify` and `sigillr audit status` (FTR-001), and `sigillr audit init-bucket`
//! (FTR-026).
//!
//! Both read only the `SIGILLR_AUDIT_*` settings they need, so they run beside the service
//! (status reads the spool without taking its lock) or on an operator's machine. `verify` runs
//! with the audit role's credential in `SIGILLR_AUDIT_S3_ACCESS_KEY_ID` and
//! `SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY` (or `_FILE`): the writer's cannot read. `init-bucket`
//! runs with the store's root credential under the same names.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use secrecy::SecretString;
use sigillr_audit::provision::BucketAdmin;
use sigillr_audit::{S3Reader, VerifyError};

use crate::cli::EXIT_CONFIG;
use crate::config::parse;
use crate::config::settings::{self, LENGTHEN_ONLY};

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
    /// Create the audit bucket with object lock, its compliance default retention and the writer and
    /// audit-role policy, or check and complete an existing one. Runs with the store's root credential.
    InitBucket {
        /// The writer's access key id (the service's credential).
        #[arg(long)]
        writer: String,
        /// The audit role's access key id.
        #[arg(long)]
        auditor: String,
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
        AuditCommand::InitBucket { writer, auditor } => {
            ExitCode::from(init_bucket(&var, &writer, &auditor))
        }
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

/// What `init-bucket` reads from its settings.
struct InitSetup {
    admin: BucketAdmin,
    bucket: String,
    retention: Duration,
}

/// `init-bucket`'s settings, read through `lookup` (`var` outside tests). An error names the
/// setting, never its value.
fn init_setup(lookup: &dyn Fn(&str, bool) -> Option<String>) -> Result<InitSetup, String> {
    let required = |env: &str, secret: bool| {
        lookup(env, secret).ok_or_else(|| format!("missing required setting {env}"))
    };
    let endpoint = parse::url(&required("SIGILLR_AUDIT_S3_ENDPOINT", false)?)
        .map_err(|e| format!("SIGILLR_AUDIT_S3_ENDPOINT: {e}"))?;
    if !matches!(endpoint.scheme(), "http" | "https") {
        return Err("SIGILLR_AUDIT_S3_ENDPOINT: must be an http or https URL".into());
    }
    let bucket = required("SIGILLR_AUDIT_S3_BUCKET", false)?;
    let region = lookup("SIGILLR_AUDIT_S3_REGION", false).unwrap_or_else(|| "us-east-1".into());
    let key_id = required("SIGILLR_AUDIT_S3_ACCESS_KEY_ID", false)?;
    let secret = SecretString::from(required("SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY", true)?);
    let retention = retention(lookup)?;
    let admin = BucketAdmin::new(endpoint, &bucket, &region, &key_id, &secret)
        .map_err(|e| e.to_string())?;
    Ok(InitSetup {
        admin,
        bucket,
        retention,
    })
}

/// `SIGILLR_AUDIT_RETENTION`, or its default; a value shorter than the default is refused
/// (B-078), as the server refuses it.
fn retention(lookup: &dyn Fn(&str, bool) -> Option<String>) -> Result<Duration, String> {
    const ENV: &str = "SIGILLR_AUDIT_RETENTION";
    let s = settings::setting(ENV).expect("in SETTINGS");
    let settings::Default::Value(dflt) = s.default else {
        unreachable!("the audit retention has a default");
    };
    let min = parse::duration(dflt).expect("SETTINGS defaults parse");
    let Some(text) = lookup(ENV, false) else {
        return Ok(min);
    };
    let d = parse::duration(&text).map_err(|e| format!("{ENV}: {e}"))?;
    if LENGTHEN_ONLY.contains(&ENV) && d < min {
        return Err(format!("{ENV}: may only be lengthened, at least {dflt}"));
    }
    Ok(d)
}

/// Runs `init-bucket`: 0 on success, 78 on a missing or refused setting, 1 when the store
/// refuses or the bucket cannot be completed.
fn init_bucket(lookup: &dyn Fn(&str, bool) -> Option<String>, writer: &str, auditor: &str) -> u8 {
    let setup = match init_setup(lookup) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return EXIT_CONFIG;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return 1;
        }
    };
    match runtime.block_on(setup.admin.init(setup.retention, writer, auditor)) {
        Ok(r) => {
            let made = if r.created { "created" } else { "exists" };
            println!("bucket {}: {made}", setup.bucket);
            println!("object lock: enabled");
            if r.retention_set {
                println!(
                    "default retention: COMPLIANCE {} days (set)",
                    r.default_days
                );
            } else {
                println!(
                    "default retention: COMPLIANCE {} days (kept, {} days)",
                    sigillr_audit::provision::wanted_days(setup.retention),
                    r.default_days
                );
            }
            println!("versioning: enabled");
            println!("policy: writer {writer}, auditor {auditor}");
            0
        }
        Err(e) => {
            eprintln!("init-bucket: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_bucket_names_a_missing_setting() {
        let none = |_: &str, _: bool| None;
        let Err(e) = init_setup(&none) else {
            panic!("a missing endpoint must be refused");
        };
        assert!(e.contains("SIGILLR_AUDIT_S3_ENDPOINT"), "{e}");
        assert_eq!(init_bucket(&none, "w", "a"), EXIT_CONFIG);

        // A retention shorter than the default is refused, naming the setting and not its value.
        let short = |env: &str, _: bool| match env {
            "SIGILLR_AUDIT_S3_ENDPOINT" => Some("http://store.invalid:7070".to_owned()),
            "SIGILLR_AUDIT_S3_BUCKET" => Some("b".to_owned()),
            "SIGILLR_AUDIT_S3_ACCESS_KEY_ID" => Some("root".to_owned()),
            "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY" => Some("s3cret-value".to_owned()),
            "SIGILLR_AUDIT_RETENTION" => Some("30d".to_owned()),
            _ => None,
        };
        let Err(e) = init_setup(&short) else {
            panic!("a shorter retention must be refused");
        };
        assert!(e.contains("SIGILLR_AUDIT_RETENTION"), "{e}");
        assert!(!e.contains("30d") && !e.contains("s3cret"), "{e}");
        assert_eq!(init_bucket(&short, "w", "a"), EXIT_CONFIG);
    }
}
