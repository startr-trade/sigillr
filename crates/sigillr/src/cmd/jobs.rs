//! `sigillr jobs run <name>` (MNT-006): runs one job of the server's scheduler once, now, and
//! exits 0 when it succeeded or 1 when it failed, with the job's result line.
//!
//! It reads the same settings as `serve` and starts the same service, so the job runs exactly as
//! the server's scheduler would run it, under its advisory lock. Starting the service takes the
//! registry's writer lock: while a server holds it the command is refused, saying so; the
//! server's own scheduler runs the job on its schedule. An unknown name is refused (exit 1) with
//! the names of the scheduler's jobs.

use std::process::ExitCode;

use sigillr_store::StoreError;

use crate::cli::EXIT_CONFIG;
use crate::config::Config;
use crate::service::{Service, StartError, StartOptions};

/// `sigillr jobs …`.
#[derive(Debug, clap::Subcommand)]
pub enum JobsCommand {
    /// Run one job of the server's scheduler once, now, with the server's settings: exit 0 when
    /// it succeeded, 1 when it failed or was refused. Refused while a server holds the
    /// registry's writer lock. An unknown name lists the jobs.
    Run {
        /// The job's name, e.g. `ca-revocation-sweep` or `purge`.
        name: String,
    },
}

/// Runs `cmd`.
pub fn run(cmd: JobsCommand) -> ExitCode {
    let JobsCommand::Run { name } = cmd;
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    crate::cli::init_logging(&config.log);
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
    runtime.block_on(run_job(config, &name))
}

async fn run_job(config: Config, name: &str) -> ExitCode {
    let lock = config.registry.path.join(sigillr_store::LOCK_FILE);
    let service = match Service::start_with(config, StartOptions::default()).await {
        Ok(s) => s,
        Err(StartError::Registry(StoreError::Locked)) => {
            eprintln!(
                "refused: a running server holds the registry's writer lock ({}); its scheduler \
                 runs `{name}` on its own schedule. Stop the server to run the job by hand.",
                lock.display()
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("{e}");
            let code = crate::service::exit_code(&e);
            return ExitCode::from(u8::try_from(code).unwrap_or(1));
        }
    };
    let code = run_on(&service, name).await;
    service
        .shutdown_audit(service.config.web.shutdown_grace)
        .await;
    code
}

async fn run_on(service: &Service, name: &str) -> ExitCode {
    let provider = match crate::serve::trust_sets(service)
        .and_then(|(person, client)| crate::serve::oidc_provider(service, &person, &client))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(crate::serve::exit_code(&e));
        }
    };
    let jobs = crate::serve::scheduler(service, &provider);
    let names = jobs.names();
    if !names.contains(&name) {
        eprintln!("no job named {name:?}; the jobs are: {}", names.join(", "));
        return ExitCode::FAILURE;
    }
    match jobs.run_once(name).await {
        Ok(()) => {
            println!("job {name}: ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("job {name}: failed: {e}");
            ExitCode::FAILURE
        }
    }
}
