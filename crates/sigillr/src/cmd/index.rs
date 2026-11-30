//! `sigillr index prepare` and `sigillr index status` (FEAT-012).
//!
//! `prepare` builds the next schema from the registry and never swaps, so a running service is
//! not disturbed; the new binary swaps it in at start. It is the migration job's command.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig, IndexError};
use sigillr_pg::DbTls;
use sigillr_store::{AllowedSigners, Reader, StoreError, layout};

use crate::cli::EXIT_CONFIG;

/// The `index` subcommands.
#[derive(clap::Subcommand)]
pub enum IndexCommand {
    /// Build the next index schema from the registry, verified, without swapping. Prints
    /// `prepared at <commit>: <n> identities, <k> keys in <s> s`.
    Prepare {
        /// The registry repository (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Print the live and next schema hashes, the commit, and the lag behind the registry head.
    Status {
        /// The registry repository (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        from: Option<PathBuf>,
    },
}

/// Runs an `index` subcommand.
pub fn run(cmd: IndexCommand) -> ExitCode {
    let (from, prepare) = match cmd {
        IndexCommand::Prepare { from } => (from, true),
        IndexCommand::Status { from } => (from, false),
    };
    let setup = (|| {
        let path = from
            .or_else(|| std::env::var_os("SIGILLR_REGISTRY_PATH").map(PathBuf::from))
            .ok_or_else(|| "SIGILLR_REGISTRY_PATH is not set (or pass --from)".to_owned())?;
        // As `serve` reads it: the variable or `SIGILLR_INDEX_DATABASE_URL_FILE`.
        let url = crate::config::setting_from_env("SIGILLR_INDEX_DATABASE_URL")?;
        Ok::<_, String>((path, url))
    })();
    let (path, url) = match setup {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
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
    let result = runtime.block_on(async {
        let reader = open_reader(&path).map_err(IndexError::Store)?;
        // MNT-004 T6 wires SIGILLR_INDEX_DATABASE_TLS
        let index = Index::connect(IndexConfig::new(SecretString::from(url), DbTls::Off)).await?;
        if prepare {
            prepare_on(&index, &reader).await
        } else {
            status(&index, &reader).await
        }
    });
    match result {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// Prepares the next schema at `reader`'s head and returns the `prepared at …` line.
async fn prepare_on(index: &Index, reader: &Reader) -> Result<String, IndexError> {
    let head = reader.head()?;
    let r = index.prepare(reader, head).await?;
    Ok(format!(
        "prepared at {}: {} identities, {} keys in {:.1} s",
        r.commit, r.identities, r.keys, r.seconds
    ))
}

/// The body `Prepare` runs, over a reader the caller opened (the migrate job's verified copy,
/// opened with the pinned signers).
pub(crate) async fn prepare_with(reader: &Reader, index_url: &str) -> Result<String, IndexError> {
    // MNT-004 T6 wires SIGILLR_INDEX_DATABASE_TLS
    let index = Index::connect(IndexConfig::new(
        SecretString::from(index_url.to_owned()),
        DbTls::Off,
    ))
    .await?;
    prepare_on(&index, reader).await
}

async fn status(index: &Index, reader: &Reader) -> Result<String, IndexError> {
    let st = index.status().await?;
    let head = reader.head()?;
    let none = "(none)";
    let mut out = format!(
        "binary schema: {}\nlive schema:   {}\nnext schema:   {}\n",
        Index::SCHEMA_HASH,
        st.live_hash.as_deref().unwrap_or(none),
        st.next_hash.as_deref().unwrap_or(none),
    );
    match st.state {
        Some(s) => {
            out.push_str(&format!("commit:        {}\n", s.commit));
            out.push_str(&format!("registry head: {head}\n"));
            if s.commit == head {
                out.push_str("lag:           none");
            } else {
                out.push_str("lag:           behind the registry head");
            }
        }
        None => {
            out.push_str(&format!(
                "commit:        {none}\nregistry head: {head}\nlag:           not built"
            ));
        }
    }
    Ok(out)
}

/// Opens the registry, trusting the signer list its root commit carries.
fn open_reader(path: &Path) -> Result<Reader, StoreError> {
    let bootstrap = Reader::open(path, &AllowedSigners::new())?;
    let root = bootstrap.root(bootstrap.head()?)?;
    let text = bootstrap
        .snapshot(root)?
        .read(layout::ALLOWED_SIGNERS)?
        .ok_or_else(|| StoreError::Git("the root commit has no allowed_signers".into()))?;
    let trusted = AllowedSigners::parse(&String::from_utf8_lossy(&text))
        .map_err(|e| StoreError::Git(e.to_string()))?;
    Reader::open(path, &trusted)
}
