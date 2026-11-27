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

#[derive(clap::Subcommand)]
enum Command {
    /// Run an instance: read the configuration, open the registry, the index and the private
    /// store. Refuses to start (exit 78) when a setting is missing or invalid.
    Serve,
    /// Print the public lookup API's contract (OpenAPI 3.1 JSON), as `/openapi.json` serves it.
    Openapi,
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
}

#[derive(clap::Subcommand)]
enum ConfigCommand {
    /// Print each setting, its effective value and its source; secrets print as `(set)`.
    Show,
}

const PLANNED: &str = "Commands arrive in later releases: lookup (check a key or certificate), index rebuild (rebuild the index from the registry).";

/// The exit code for a refused configuration (EX_CONFIG).
pub const EXIT_CONFIG: u8 = 78;

/// Parses the command line and runs the chosen command.
///
/// clap handles `--version`, `--help` and argument errors itself (exit 0 or 2).
pub fn run() -> ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    match cli.command {
        None => ExitCode::SUCCESS,
        Some(Command::Serve) => serve(),
        Some(Command::Openapi) => {
            print!("{}", sigillr_api::openapi_json());
            ExitCode::SUCCESS
        }
        Some(Command::Config {
            command: ConfigCommand::Show,
        }) => config_show(),
        Some(Command::Registry { command }) => crate::cmd::registry::run(command),
        Some(Command::Index { command }) => crate::cmd::index::run(command),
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
        match crate::service::Service::start(config).await {
            Ok(_service) => {
                // 4. FEAT-016's listener mounts here once it is merged.
                println!("ready; no listener in this build");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                let code = crate::service::exit_code(&e);
                ExitCode::from(u8::try_from(code).unwrap_or(1))
            }
        }
    })
}

fn init_logging(log: &crate::config::LogConfig) {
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
