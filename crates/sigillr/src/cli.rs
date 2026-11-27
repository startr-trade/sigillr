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
    /// Inspect the configuration read from the environment.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
}

#[derive(clap::Subcommand)]
enum ConfigCommand {
    /// Print each setting, its effective value and its source; secrets print as `(set)`.
    Show,
}

const PLANNED: &str = "Commands arrive in later releases: serve (run an instance), \
lookup (check a key or certificate), index rebuild (rebuild the index from the registry).";

/// The exit code for a refused configuration (EX_CONFIG).
pub const EXIT_CONFIG: u8 = 78;

/// Parses the command line and runs the chosen command.
///
/// clap handles `--version`, `--help` and argument errors itself (exit 0 or 2).
pub fn run() -> ExitCode {
    let cli = <Cli as clap::Parser>::parse();
    match cli.command {
        None => ExitCode::SUCCESS,
        Some(Command::Config {
            command: ConfigCommand::Show,
        }) => config_show(),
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
