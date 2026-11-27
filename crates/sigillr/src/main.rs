mod healthcheck;

/// Sigillr: a public identity registry with nothing personal behind it.
#[derive(clap::Parser)]
#[command(name = "sigillr", version, about, long_about = None, after_help = PLANNED)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Ask the local service whether it is ready (exit 0) or not (exit 1); the container probe
    Healthcheck(healthcheck::HealthcheckArgs),
}

const PLANNED: &str = "Commands arrive in later releases: serve (run an instance), \
lookup (check a key or certificate), index rebuild (rebuild the index from the registry).";

fn main() -> std::process::ExitCode {
    match <Cli as clap::Parser>::parse().command {
        Some(Command::Healthcheck(args)) => healthcheck::run(&args),
        None => std::process::ExitCode::SUCCESS,
    }
}
