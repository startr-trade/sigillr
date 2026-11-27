//! The `sigillr` binary: everything is in the library, see [`sigillr::cli`].

fn main() -> std::process::ExitCode {
    sigillr::cli::run()
}
