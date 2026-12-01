//! `sigillr allowed-signers` (FTR-005): writes git's allowed-signers file for the user_ids a project
//! names, and the paired revocation file listing compromised keys.
//!
//! Exit codes: 0 written; 1 an unknown user_id (nothing written); 2 usage; 3 the registry gave no usable
//! answer (nothing written); 4 local I/O; 78 configuration.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sigillr_client::{IdentityLookup, Lookup};

use crate::git::commit::config_get;
use crate::git::signers::{self, IdentitySigners};
use crate::git::write::{WriteError, write_one, write_pair};
use crate::registry_client::{self, RegistryArgs};

/// The arguments of `sigillr allowed-signers`.
#[derive(Debug, clap::Args)]
pub struct AllowedSignersArgs {
    /// A user_id whose SSH signing keys are written; repeat for several.
    #[arg(long = "user", value_name = "USER_ID")]
    pub users: Vec<String>,
    /// A file of user_ids, one per line; blank lines and lines starting with `#` are skipped.
    #[arg(long, value_name = "PATH")]
    pub users_file: Option<PathBuf>,
    /// The allowed-signers file to write (git's gpg.ssh.allowedSignersFile); `-` for stdout.
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: String,
    /// The revocation file to write (git's gpg.ssh.revocationFile). Default: the output path with
    /// `.revoked` appended; required with `-o -`.
    #[arg(long, value_name = "PATH")]
    pub revocations: Option<PathBuf>,
    #[command(flatten)]
    pub registry: RegistryArgs,
}

fn fail(code: u8, msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(code)
}

/// A user_id as the registry spells it: `[a-z0-9-]{3,32}`.
fn valid_user_id(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The user_ids to export, lower-cased, de-duplicated and sorted; `Err` is an exit code and message.
fn user_ids(args: &AllowedSignersArgs) -> Result<Vec<String>, (u8, String)> {
    let mut given: Vec<String> = args.users.clone();
    if let Some(path) = &args.users_file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| (4, format!("cannot read {}: {e}", path.display())))?;
        given.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_owned),
        );
    }
    let ids: BTreeSet<String> = given.iter().map(|u| u.trim().to_lowercase()).collect();
    if ids.is_empty() {
        return Err((
            2,
            "no user_id given: pass --user <user_id> or --users-file <path>".into(),
        ));
    }
    if let Some(bad) = ids.iter().find(|u| !valid_user_id(u)) {
        let shown: String = bad
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        return Err((2, format!("{shown:?} is not a valid user_id")));
    }
    Ok(ids.into_iter().collect())
}

fn write_error(e: &WriteError) -> ExitCode {
    match e {
        WriteError::SamePath => fail(2, e),
        WriteError::Io { .. } => fail(4, e),
    }
}

/// Runs `sigillr allowed-signers`.
pub fn run(args: AllowedSignersArgs) -> ExitCode {
    let to_stdout = args.output == "-";
    let revocations: PathBuf = match (&args.revocations, to_stdout) {
        (Some(p), _) => p.clone(),
        (None, true) => {
            return fail(
                2,
                "-o - writes the allowed-signers file to stdout: name the revocation file with --revocations <path>",
            );
        }
        (None, false) => PathBuf::from(format!("{}.revoked", args.output)),
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (client, resolved) =
        match registry_client::client(&args.registry, &|k| config_get(&cwd, k).ok().flatten()) {
            Ok(c) => c,
            Err(e) => return fail(e.exit_code(), e),
        };
    let ids = match user_ids(&args) {
        Ok(ids) => ids,
        Err((code, msg)) => return fail(code, msg),
    };

    let mut answers: Vec<IdentityLookup> = Vec::with_capacity(ids.len());
    let mut unknown = Vec::new();
    let mut warned = false;
    for id in &ids {
        match client.identity(id) {
            Ok(a) => match a.result {
                Lookup::Found(l) => {
                    if let Some(m) = l.mirror.as_ref().filter(|m| m.stale)
                        && !warned
                    {
                        warned = true;
                        let synced = m
                            .synced_at
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default();
                        eprintln!(
                            "warning: mirror {} last synced {synced}, past its {} s limit; answers may be out of date",
                            resolved.mirror.as_deref().unwrap_or(&m.upstream),
                            m.stale_after_seconds
                        );
                    }
                    answers.push(l);
                }
                Lookup::NotFound(_) => unknown.push(id.clone()),
            },
            Err(e) => {
                let (code, text) = registry_client::lookup_failure(&e);
                return fail(code, text);
            }
        }
    }
    if !unknown.is_empty() {
        return fail(
            1,
            format!(
                "no identity at {} for: {}; nothing written",
                resolved.instance,
                unknown.join(", ")
            ),
        );
    }

    let mut identities: Vec<IdentitySigners> = Vec::with_capacity(answers.len());
    for a in &answers {
        match signers::entries(a, &resolved.instance_host) {
            Ok(s) => identities.push(s),
            Err(e) => return fail(3, format!("{e}; nothing written")),
        }
    }
    let commits: BTreeSet<String> = identities
        .iter()
        .map(|i| i.registry_commit.clone())
        .collect();
    let signers_text = signers::render_signers(&resolved.instance, &commits, &identities);
    let revocations_text = signers::render_revocations(&identities);

    let written = if to_stdout {
        let mut out = std::io::stdout().lock();
        if let Err(e) = out
            .write_all(signers_text.as_bytes())
            .and_then(|()| out.flush())
        {
            return fail(4, format!("cannot write to stdout: {e}"));
        }
        write_one(&revocations, &revocations_text)
    } else {
        write_pair(
            Path::new(&args.output),
            &signers_text,
            &revocations,
            &revocations_text,
        )
    };
    if let Err(e) = written {
        return write_error(&e);
    }

    let entries: usize = identities.iter().map(|i| i.entries.len()).sum();
    let listed: usize = identities.iter().map(|i| i.revoked.len()).sum();
    let skipped: usize = identities.iter().map(|i| i.skipped.len()).sum();
    let output = if to_stdout { "stdout" } else { &args.output };
    eprintln!(
        "wrote {entries} entries for {} identities ({listed} listed revoked, {skipped} skipped) to {output} and {}",
        identities.len(),
        revocations.display()
    );
    ExitCode::SUCCESS
}
