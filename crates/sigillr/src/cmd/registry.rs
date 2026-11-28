//! `sigillr registry init` and `sigillr registry verify` (FEAT-011).

use std::path::PathBuf;
use std::process::ExitCode;

use sigillr_store::{AllowedSigners, Reader, Registry, RegistryConfig, StoreError, layout};

use crate::cli::EXIT_CONFIG;

/// The `registry` subcommands.
#[derive(clap::Subcommand)]
pub enum RegistryCommand {
    /// Create the registry repository: an empty or missing directory gets a bare repository and
    /// a signed root commit. Prints the root commit.
    Init {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// The OpenSSH Ed25519 signing key (default `SIGILLR_REGISTRY_SIGNING_KEY_FILE`).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// The instance origin (default `SIGILLR_PUBLIC_ORIGIN`).
        #[arg(long)]
        origin: Option<String>,
        /// When the path already holds a registry, print its root commit and exit 0. A folder
        /// that is not empty and holds no registry still fails.
        #[arg(long)]
        if_absent: bool,
    },
    /// Verify every commit of a registry or any clone of it, from head to the root. Prints
    /// `verified <n> commits up to <head>`; exits 1 with the failing commit on any failure.
    Verify {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// An allowed-signers file to trust (default: the one in the root commit).
        #[arg(long)]
        signers: Option<PathBuf>,
    },
}

/// Runs a `registry` subcommand.
pub fn run(cmd: RegistryCommand) -> ExitCode {
    match cmd {
        RegistryCommand::Init {
            path,
            signing_key,
            origin,
            if_absent,
        } => init(path, signing_key, origin, if_absent),
        RegistryCommand::Verify { path, signers } => verify(path, signers),
    }
}

fn env_path(arg: Option<PathBuf>, var: &str) -> Result<PathBuf, String> {
    arg.or_else(|| std::env::var_os(var).map(PathBuf::from))
        .ok_or_else(|| format!("{var} is not set (or pass the flag)"))
}

fn init(
    path: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    origin: Option<String>,
    if_absent: bool,
) -> ExitCode {
    let cfg = (|| {
        let path = env_path(path, "SIGILLR_REGISTRY_PATH")?;
        let signing_key = env_path(signing_key, "SIGILLR_REGISTRY_SIGNING_KEY_FILE")?;
        let origin = origin
            .or_else(|| std::env::var("SIGILLR_PUBLIC_ORIGIN").ok())
            .ok_or("SIGILLR_PUBLIC_ORIGIN is not set (or pass --origin)")?;
        let origin = origin.trim_end_matches('/').to_owned();
        let host = url::Url::parse(&origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .ok_or_else(|| format!("origin `{origin}` is not a URL with a host"))?;
        Ok::<_, String>(RegistryConfig {
            path,
            signing_key,
            extra_signers: None,
            origin,
            committer_host: host,
            gc_every: 1000,
        })
    })();
    let cfg = match cfg {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    if if_absent && is_non_empty_dir(&cfg.path) {
        return match existing_root(&cfg.path) {
            Ok(root) => {
                println!("{root}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!(
                    "{} is not empty and holds no registry: {e}",
                    cfg.path.display()
                );
                ExitCode::FAILURE
            }
        };
    }
    match Registry::init(&cfg) {
        Ok(root) => {
            println!("{root}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn is_non_empty_dir(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_some())
}

/// The root commit of the registry at `path`, or why there is none.
fn existing_root(path: &std::path::Path) -> Result<sigillr_model::CommitId, StoreError> {
    let reader = Reader::open(path, &AllowedSigners::new())?;
    reader.root(reader.head()?)
}

fn verify(path: Option<PathBuf>, signers: Option<PathBuf>) -> ExitCode {
    let path = match env_path(path, "SIGILLR_REGISTRY_PATH") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match verify_all(&path, signers.as_deref()) {
        Ok((n, m, head)) => {
            println!("verified {n} commits up to {head}; {m} objects rehashed");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn verify_all(
    path: &std::path::Path,
    signers: Option<&std::path::Path>,
) -> Result<(u64, u64, sigillr_model::CommitId), StoreError> {
    let trusted = match signers {
        Some(f) => {
            let text = std::fs::read_to_string(f)?;
            AllowedSigners::parse(&text).map_err(|e| StoreError::Git(e.to_string()))?
        }
        None => {
            // Trust the list the root commit carries: a later commit cannot widen it.
            let bootstrap = Reader::open(path, &AllowedSigners::new())?;
            let root = bootstrap.root(bootstrap.head()?)?;
            let text = bootstrap
                .snapshot(root)?
                .read(layout::ALLOWED_SIGNERS)?
                .ok_or_else(|| StoreError::Git("the root commit has no allowed_signers".into()))?;
            let text = String::from_utf8_lossy(&text).into_owned();
            AllowedSigners::parse(&text).map_err(|e| StoreError::Git(e.to_string()))?
        }
    };
    let reader = Reader::open(path, &trusted)?;
    let head = reader.head()?;
    // every object first, so a substituted commit is named as an object mismatch, not as a bad
    // signature (DEF-007)
    let m = reader.rehash_all(head)?;
    let n = reader.verify_chain(None, head)?;
    Ok((n, m, head))
}
