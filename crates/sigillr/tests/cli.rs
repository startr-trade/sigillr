//! Command-line behaviour of the `sigillr` binary in release 0.1.0.

mod support;

use std::collections::BTreeMap;
use std::process::{Command, Output};

use support::{Options, Setup};

fn run(args: &[&str]) -> Output {
    Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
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
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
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
/// never printed. The address in the file is well formed (MNT-004 checks it at load) but nothing
/// listens there, so each command fails at once past the configuration (exit 1, not 78) without
/// any network.
#[test]
fn one_off_commands_read_database_url_file() {
    const SECRET: &str = "s3cr3t-pw";
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("db-url");
    std::fs::write(&file, format!("postgres://u:{SECRET}@127.0.0.1:1/x\n")).unwrap();
    let missing = dir.path().join("missing");
    let from = dir.path().to_str().unwrap();
    let cmd = |args: &[&str], vars: &[(&str, &std::path::Path)], plain: Option<&str>| {
        let mut c = Command::new(sigillr_testkit::bin_exe(
            "sigillr",
            env!("CARGO_BIN_EXE_sigillr"),
        ));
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

/// `sigillr <args>` with exactly `vars` as its `SIGILLR_*` settings.
fn sigillr_with(vars: &BTreeMap<String, String>, args: &[&str]) -> Output {
    let mut c = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ));
    for (k, _) in std::env::vars() {
        if k.starts_with("SIGILLR_") {
            c.env_remove(k);
        }
    }
    c.envs(vars)
        .args(args)
        .output()
        .expect("sigillr binary runs")
}

/// The `second_factor_enrolment` rows naming `user`.
fn enrolments(db: &sigillr_testkit::pg::TestDb, user: &str) -> usize {
    db.rows_containing(user)
        .iter()
        .filter(|r| r.contains("second_factor_enrolment:"))
        .count()
}

/// MNT-006 R-4: `sigillr jobs run purge` runs the scheduler's purge once and exits 0 (an expired
/// second-factor enrolment is gone, an unexpired one stays); an unknown name exits 1 listing the
/// scheduler's jobs; while a server holds the registry's writer lock the command is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn jobs_run_runs_one_job_once() {
    let setup = Setup::new();
    setup.record(setup.root()).await;
    for (user, expires) in [
        ("jobs-old", "now() - interval '1 hour'"),
        ("jobs-new", "now() + interval '1 hour'"),
    ] {
        setup.db().run_sql(&format!(
            "INSERT INTO sigillr_private.second_factor_enrolment \
             (user_id, totp_secret_ct, totp_key_id, created_at, expires_at) \
             VALUES ('{user}', '\\x00', 'local-aesgcm-v1:test', now() - interval '2 hours', {expires})"
        ));
    }
    assert_eq!(enrolments(setup.db(), "jobs-old"), 1);

    let out = sigillr_with(&setup.vars, &["jobs", "run", "purge"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("job purge: ok"), "{said}");
    assert_eq!(
        enrolments(setup.db(), "jobs-old"),
        0,
        "the expired one is deleted"
    );
    assert_eq!(
        enrolments(setup.db(), "jobs-new"),
        1,
        "the unexpired one stays"
    );

    let out = sigillr_with(&setup.vars, &["jobs", "run", "no-such-job"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    for name in [
        "ca-revocation-sweep",
        "oidc-key-rotation",
        "oidc-gc",
        "recovery-finaliser",
        "logout-dispatch",
        "op-outbox-flush",
        "purge",
    ] {
        assert!(err.contains(name), "{name} not listed: {err}");
    }

    // A server on the same registry holds its writer lock: refused, saying so.
    let _server = setup
        .start(Options::default())
        .await
        .expect("server starts");
    let out = sigillr_with(&setup.vars, &["jobs", "run", "purge"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("writer lock"), "{err}");
}

/// MNT-004 R-1: `sigillr migrate` with verified TLS and no CA file exits with the configuration
/// code before any connection, naming the CA file setting and both ways out, never the address.
#[test]
fn migrate_without_ca_file_exits_config() {
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("migrate")
    .env_clear()
    .env(
        "SIGILLR_PRIVATE_DATABASE_URL",
        "postgres://u:pw-secret@127.0.0.1:1/x",
    )
    .env("SIGILLR_PRIVATE_DATABASE_TLS", "verify-full")
    .output()
    .expect("sigillr binary runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(78), "{said}");
    assert!(
        said.contains(
            "missing setting SIGILLR_PRIVATE_DATABASE_CA_FILE \
             (required while SIGILLR_PRIVATE_DATABASE_TLS is verify-full; give the CA file, \
             or set SIGILLR_PRIVATE_DATABASE_TLS to off for a connection without TLS)"
        ),
        "{said}"
    );
    assert!(!said.contains("pw-secret"), "{said}");
}
