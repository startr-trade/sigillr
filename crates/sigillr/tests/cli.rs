//! Command-line behaviour of the `sigillr` binary in release 0.1.0.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigillr"))
        .args(args)
        .output()
        .expect("sigillr binary runs")
}

/// R-1: `--version` prints the crate name and version, then exits 0.
#[test]
fn cli_version_prints_name_and_version() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    let expected = format!("sigillr {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
}

/// R-2: `--help` prints usage and the planned commands, then exits 0.
#[test]
fn cli_help_prints_usage() {
    let out = run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Usage: sigillr"),
        "usage line missing: {stdout}"
    );
    assert!(
        stdout.contains("index rebuild"),
        "planned commands missing: {stdout}"
    );
}

/// Unknown arguments are refused by clap with exit code 2.
#[test]
fn cli_unknown_argument_exits_2() {
    let out = run(&["--no-such-flag"]);
    assert_eq!(out.status.code(), Some(2));
}

/// FTR-008: `sigillr sync` with an upstream but no pinned signers is a configuration error.
#[test]
fn sync_without_signers_exits_78() {
    let dir = std::env::temp_dir().join(format!("sigillr-sync-cli-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_sigillr"))
        .args(["sync", "--upstream", "https://sigillr.example/registry.git"])
        .args(["--instance", "https://sigillr.example", "--clone"])
        .arg(&dir)
        .env_remove("SIGILLR_SYNC_TRUSTED_SIGNERS")
        .output()
        .expect("sigillr binary runs");
    assert_eq!(out.status.code(), Some(78));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("SIGILLR_SYNC_TRUSTED_SIGNERS"), "{stderr}");
    assert!(
        !dir.exists(),
        "nothing is created before the configuration is accepted"
    );
}

/// FEAT-023 T16: `migrate`, `index prepare` and `index status` read their database addresses as
/// `serve` does: `<NAME>_FILE` is accepted, both forms set is refused (exit 78), and the value is
/// never printed. The address in the file is not a valid one, so each command fails at once past
/// the configuration (exit 1, not 78) without any network.
#[test]
fn one_off_commands_read_database_url_file() {
    const SECRET: &str = "s3cr3t-pw";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("db-url");
    std::fs::write(&file, format!("not-an-address-{SECRET}\n")).unwrap();
    let missing = dir.path().join("missing");
    let from = dir.path().to_str().unwrap();
    let cmd = |args: &[&str], vars: &[(&str, &std::path::Path)], plain: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sigillr"));
        c.args(args);
        for v in [
            "SIGILLR_REGISTRY_PATH",
            "SIGILLR_INDEX_DATABASE_URL",
            "SIGILLR_INDEX_DATABASE_URL_FILE",
            "SIGILLR_PRIVATE_DATABASE_URL",
            "SIGILLR_PRIVATE_DATABASE_URL_FILE",
        ] {
            c.env_remove(v);
        }
        for (k, p) in vars {
            c.env(k, p);
        }
        if let Some(k) = plain {
            c.env(k, format!("postgres://u:{SECRET}@127.0.0.1/x"));
        }
        let out = c.output().expect("sigillr binary runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !said.contains(SECRET),
            "a database address was printed: {said}"
        );
        (out.status.code(), said)
    };

    for (args, var) in [
        (&["migrate"][..], "SIGILLR_PRIVATE_DATABASE_URL"),
        (
            &["index", "prepare", "--from", from][..],
            "SIGILLR_INDEX_DATABASE_URL",
        ),
        (
            &["index", "status", "--from", from][..],
            "SIGILLR_INDEX_DATABASE_URL",
        ),
    ] {
        let file_var = format!("{var}_FILE");
        let (code, said) = cmd(args, &[(&file_var, &file)], None);
        assert_eq!(
            code,
            Some(1),
            "{args:?} read {file_var} past the configuration: {said}"
        );

        let (code, said) = cmd(args, &[(&file_var, &file)], Some(var));
        assert_eq!(code, Some(78), "{args:?} with both forms: {said}");
        assert!(said.contains("not both"), "{args:?}: {said}");

        let (code, said) = cmd(args, &[(&file_var, &missing)], None);
        assert_eq!(code, Some(78), "{args:?} with a missing file: {said}");
        assert!(said.contains("cannot read"), "{args:?}: {said}");

        let (code, said) = cmd(args, &[], None);
        assert_eq!(code, Some(78), "{args:?} with neither: {said}");
        assert!(
            said.contains(&file_var),
            "{args:?} names the _FILE form: {said}"
        );
    }
}
