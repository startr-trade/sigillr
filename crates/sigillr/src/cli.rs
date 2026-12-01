//! The `sigillr` command line.

use std::process::ExitCode;

use crate::config::Config;

/// Sigillr: a public identity registry with nothing personal behind it.
#[derive(clap::Parser)]
#[command(name = "sigillr", version, about, long_about = None, after_help = PLANNED)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

/// `sigillr serve`'s flags.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct ServeArgs {
    /// Serve as a read-only mirror of the registry copy in SIGILLR_SYNC_CLONE (FTR-002): only
    /// the lookups, `/registry.git`, the contract and the health routes. Requires
    /// SIGILLR_SYNC_UPSTREAM, SIGILLR_SYNC_INSTANCE, SIGILLR_SYNC_TRUSTED_SIGNERS,
    /// SIGILLR_SYNC_CLONE, SIGILLR_TLS_CERT_FILE and SIGILLR_TLS_KEY_FILE; reads none of the
    /// service's other required settings.
    #[arg(long)]
    pub mirror: bool,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Run an instance: read the configuration, open the registry, the index and the private
    /// store, then serve the public host and the certificate host on SIGILLR_LISTEN until
    /// SIGTERM. Refuses to start (exit 78) when a setting is missing or invalid. Required:
    /// SIGILLR_REGISTRY_PATH, SIGILLR_REGISTRY_SIGNING_KEY_FILE, SIGILLR_INDEX_DATABASE_URL,
    /// SIGILLR_PRIVATE_DATABASE_URL, SIGILLR_PUBLIC_ORIGIN, SIGILLR_TLS_CERT_FILE,
    /// SIGILLR_TLS_KEY_FILE, SIGILLR_CSRF_KEY and SIGILLR_SEAL_KEY; with SIGILLR_CERT_ORIGIN set, also
    /// SIGILLR_CERT_ORIGIN_TLS_CERT_FILE and SIGILLR_CERT_ORIGIN_TLS_KEY_FILE. With --mirror (or
    /// SIGILLR_MODE=mirror), serve the lookups read-only from a copy `sigillr sync` keeps instead.
    Serve(ServeArgs),
    /// Print the contract (lookup API, certificate-host JSON routes, OIDC token and userinfo) (OpenAPI 3.1 JSON), as `/openapi.json` serves it.
    Openapi,
    /// Print the verifier contract (the key and identity lookups and the instance document)
    /// (OpenAPI 3.1 JSON), the file transport clients for other languages are generated from.
    OpenapiVerifier,
    /// Print the instance document (its origin, TLS key pins and registry signing keys) as
    /// `/.well-known/sigillr-instance.json` serves it, from the configuration read from the
    /// environment, to publish through a second channel. Opens no database and no connection.
    /// Exit 78 for a configuration error, 1 when a certificate or key file cannot be read.
    Instance,
    /// Inspect the configuration read from the environment.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Create or verify the registry repository.
    Registry {
        #[command(subcommand)]
        command: crate::cmd::registry::RegistryCommand,
    },
    /// Prepare or inspect the relational index.
    Index {
        #[command(subcommand)]
        command: crate::cmd::index::IndexCommand,
    },
    /// Ask the local service whether it is ready (exit 0) or not (exit 1); the container probe.
    Healthcheck(crate::cmd::healthcheck::HealthcheckArgs),
    /// The OpenID Connect provider: initial access tokens and signing keys.
    Oidc {
        #[command(subcommand)]
        command: crate::oidc_cmd::OidcCommand,
    },
    /// Verify the stored audit events or inspect the local audit spool.
    Audit {
        #[command(subcommand)]
        command: crate::cmd::audit::AuditCommand,
    },
    /// Run one job of the server's scheduler once, now (`sigillr jobs run <name>`).
    Jobs {
        #[command(subcommand)]
        command: crate::cmd::jobs::JobsCommand,
    },
    /// The migration job: apply the private-store migrations, then prepare the index.
    Migrate,
    /// Review impersonation reports and name-refusal appeals, and record decisions.
    Moderation {
        #[command(subcommand)]
        command: crate::cmd::moderation::ModerationCommand,
    },
    /// Fetch a registry from an instance's clone address, verify its signed history against
    /// pinned signers and the pinned origin, and advance a local copy fast-forward only. Exit
    /// codes: 0 ok, 1 local I/O, 2 no answer, 3 refused, 4 busy, 5 transfer, 6 copy invalid,
    /// 78 configuration.
    Sync(crate::cmd::sync::SyncArgs),
    /// Write git's allowed-signers file, and its revocation file, for the user_ids named, from
    /// the registry. Exit codes: 0 written, 1 unknown user_id, 2 usage, 3 no usable answer,
    /// 4 local I/O, 78 configuration.
    AllowedSigners(crate::cmd::allowed_signers::AllowedSignersArgs),
    /// Check one commit's SSH signature and print the identity, status and registry commit behind
    /// its key, judged now or at the commit date. Exit codes: 0 verified, 1 not verified, 3 no
    /// usable answer, 4 local, 78 configuration.
    VerifyCommit(crate::cmd::verify_commit::VerifyCommitArgs),
}

#[derive(clap::Subcommand)]
enum ConfigCommand {
    /// Print each setting, its effective value and its source; secrets print as `(set)`.
    Show,
}

const PLANNED: &str = "Commands arrive in later releases: lookup (check a key or certificate), index rebuild (rebuild the index from the registry).";

/// The exit code for a refused configuration (EX_CONFIG).
pub const EXIT_CONFIG: u8 = 78;

/// The exit code for a processor the TLS library cannot use (EX_UNAVAILABLE).
pub const EXIT_UNAVAILABLE: u8 = 69;

/// Turns a failed CPU check into the refusal at start: the message on standard error and exit 69.
fn refuse_unsupported_cpu(
    check: Result<(), sigillr_pki::cpu::MissingCpuFeatures>,
) -> Option<ExitCode> {
    match check {
        Ok(()) => None,
        Err(e) => {
            eprintln!("{e}");
            Some(ExitCode::from(EXIT_UNAVAILABLE))
        }
    }
}

/// Parses the command line and runs the chosen command.
///
/// clap handles `--version`, `--help` and argument errors itself (exit 0 or 2).
pub fn run() -> ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    // Every command may open TLS: refuse a processor graviola cannot use before anything is
    // read, opened or bound (after parse, so --help and --version still answer).
    if let Some(code) = refuse_unsupported_cpu(sigillr_pki::cpu::check()) {
        return code;
    }
    match cli.command {
        None => ExitCode::SUCCESS,
        Some(Command::Serve(args)) => match crate::mirror::mode(args.mirror) {
            Ok(crate::mirror::MirrorMode::Service) => serve(),
            Ok(crate::mirror::MirrorMode::Mirror) => {
                match crate::mirror::MirrorOptions::resolve(true) {
                    Ok(opts) => crate::mirror::run(opts),
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(e.exit_code())
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(e.exit_code())
            }
        },
        Some(Command::Openapi) => {
            print!("{}", crate::contract::openapi_json());
            ExitCode::SUCCESS
        }
        Some(Command::OpenapiVerifier) => {
            print!("{}", sigillr_api::openapi_json());
            ExitCode::SUCCESS
        }
        Some(Command::Instance) => instance(),
        Some(Command::Config {
            command: ConfigCommand::Show,
        }) => config_show(),
        Some(Command::Registry { command }) => crate::cmd::registry::run(command),
        Some(Command::Index { command }) => crate::cmd::index::run(command),
        Some(Command::Healthcheck(args)) => crate::cmd::healthcheck::run(&args),
        Some(Command::Oidc { command }) => crate::oidc_cmd::run(command),
        Some(Command::Audit { command }) => crate::cmd::audit::run(command),
        Some(Command::Jobs { command }) => crate::cmd::jobs::run(command),
        Some(Command::Migrate) => crate::cmd::migrate::run(),
        Some(Command::Moderation { command }) => crate::cmd::moderation::run(command),
        Some(Command::Sync(args)) => crate::cmd::sync::run(args),
        Some(Command::AllowedSigners(args)) => crate::cmd::allowed_signers::run(args),
        Some(Command::VerifyCommit(args)) => crate::cmd::verify_commit::run(args),
    }
}

fn config_show() -> ExitCode {
    match Config::from_env() {
        Ok(config) => {
            print!("{}", crate::config::show(&config));
            for var in &config.unknown {
                eprintln!("warning: {var} names no setting; ignored");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(EXIT_CONFIG)
        }
    }
}

fn instance() -> ExitCode {
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match crate::instance::build(&config) {
        Ok(doc) => {
            print!("{}", doc.to_json());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn serve() -> ExitCode {
    // 1. Configuration first: on error nothing is opened or bound (FEAT-022 R-2).
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    // 2. Logging.
    init_logging(&config.log);
    for var in &config.unknown {
        tracing::warn!(variable = %var, "SIGILLR_ variable names no setting; ignored");
    }
    // 3. The service.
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
    runtime.block_on(async {
        // Metrics from the environment; without an endpoint they are off and the server starts.
        let exporter = match crate::serve::start_exporter(None, env!("CARGO_PKG_VERSION")) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(EXIT_CONFIG);
            }
        };
        let progress = sigillr_telemetry::Progress::new();
        let start_file = crate::start_progress::StartFile::spawn(
            crate::start_progress::start_file_path(),
            progress.clone(),
            crate::start_progress::START_FILE_EVERY,
        );
        let opts = crate::service::StartOptions {
            metrics: exporter.metrics.clone(),
            progress: Some(progress),
            ..crate::service::StartOptions::default()
        };
        let started = crate::service::Service::start_with(config, opts).await;
        start_file.finish().await;
        let code = match started {
            Ok(service) => {
                // 4. The listener: both hosts on the one port, until SIGTERM.
                let served = match crate::serve::bind(&service.config).await {
                    Ok(listener) => {
                        crate::serve::run(&service, listener, crate::serve::shutdown_signal()).await
                    }
                    Err(e) => Err(e),
                };
                match served {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::from(crate::serve::exit_code(&e))
                    }
                }
            }
            Err(e) => {
                eprintln!("{e}");
                let code = crate::service::exit_code(&e);
                ExitCode::from(u8::try_from(code).unwrap_or(1))
            }
        };
        // Graceful shutdown: flush the last metrics.
        exporter.shutdown().await;
        code
    })
}

pub(crate) fn init_logging(log: &crate::config::LogConfig) {
    use std::io::IsTerminal;
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_new(&log.filter).unwrap_or_else(|e| {
        eprintln!("SIGILLR_LOG: {e}; using info");
        EnvFilter::new("info")
    });
    let json = match log.format {
        Some(f) => f == crate::config::LogFormat::Json,
        None => !std::io::stdout().is_terminal(),
    };
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let result = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
    if let Err(e) = result {
        eprintln!("cannot initialise logging: {e}");
    }
}

/// The command line's clap definition, for the guide check.
#[cfg(test)]
pub(crate) fn command() -> clap::Command {
    <Cli as clap::CommandFactory>::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_refuses_a_processor_without_tls_features() {
        let refused = refuse_unsupported_cpu(Err(sigillr_pki::cpu::MissingCpuFeatures {
            missing: vec!["aes"],
        }));
        assert_eq!(refused, Some(ExitCode::from(EXIT_UNAVAILABLE)));
        assert_eq!(EXIT_UNAVAILABLE, 69);
        assert_eq!(refuse_unsupported_cpu(Ok(())), None);

        // The check runs in run() before its match on the command.
        let src = include_str!("cli.rs");
        let body = &src[src.find("pub fn run() -> ExitCode {").expect("run()")..];
        let call = body
            .find("refuse_unsupported_cpu(sigillr_pki::cpu::check())")
            .expect("run() calls the CPU check");
        let dispatch = body
            .find("match cli.command")
            .expect("run() matches the command");
        assert!(call < dispatch, "the CPU check comes before the match");
    }
}
