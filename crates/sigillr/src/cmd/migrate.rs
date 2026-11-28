//! `sigillr migrate`: the migration job's one command (FEAT-014).
//!
//! It applies the private-store migrations, then runs `index prepare` (FEAT-012) when a
//! registry source is configured (`SIGILLR_REGISTRY_PATH`). Without one it says the pre-build is
//! skipped: the server builds the index itself at start. It exits 0 printing the applied
//! versions, and 1 naming the failing step.

use std::process::ExitCode;

use secrecy::SecretString;
use sigillr_private::{PrivateConfig, PrivateStore};

use crate::cli::EXIT_CONFIG;
use crate::cmd::index::{self, IndexCommand};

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
    drop(runtime);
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
    if std::env::var_os("SIGILLR_REGISTRY_PATH").is_none() {
        println!("index pre-build skipped: no registry source");
        return ExitCode::SUCCESS;
    }
    index::run(IndexCommand::Prepare { from: None })
}
