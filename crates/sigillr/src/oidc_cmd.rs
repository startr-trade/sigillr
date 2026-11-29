//! `sigillr oidc` (FEAT-018): issue an initial access token for client registration, and list or
//! revoke the provider's signing keys.
//!
//! `new-initial-token` needs no configuration and no database: it prints a token and the hash
//! the operator adds to `SIGILLR_DCR_INITIAL_TOKEN_HASHES`. The `keys` commands read the
//! configuration from the environment, like `sigillr serve`, and reach the private store.

use std::process::ExitCode;
use std::sync::Arc;

use sigillr_model::{Clock, SystemClock};
use sigillr_private::{PrivateStore, SigningKeyRow};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::cli::EXIT_CONFIG;
use crate::config::Config;

/// The `oidc` subcommands.
#[derive(clap::Subcommand)]
pub enum OidcCommand {
    /// Print a new initial access token for `POST /oauth2/register` and its SHA-256; add the
    /// hash to SIGILLR_DCR_INITIAL_TOKEN_HASHES and give the token to the client's operator.
    NewInitialToken,
    /// The provider's signing keys.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
}

/// The `oidc keys` subcommands.
#[derive(clap::Subcommand)]
pub enum KeysCommand {
    /// List every signing key: kid, alg, when it is published, signs from, signs until and
    /// retires, and its state (next, signing, overlap, retired or compromised).
    List,
    /// Mark the key `kid` compromised: it leaves the JWKS at once, a replacement signs from now,
    /// and every grant that obtained tokens while it signed is revoked. Prints how many.
    Compromise {
        /// The key's id, as `sigillr oidc keys list` prints it.
        kid: String,
    },
}

/// Runs an `oidc` subcommand.
pub fn run(cmd: OidcCommand) -> ExitCode {
    let keys_cmd = match cmd {
        OidcCommand::NewInitialToken => {
            let (token, hash) = sigillr_oidc::new_initial_token();
            println!("token:  {token}");
            println!("sha256: {hash}");
            return ExitCode::SUCCESS;
        }
        OidcCommand::Keys { command } => command,
    };
    let config = match Config::from_env() {
        Ok(c) => c,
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
    runtime.block_on(async move {
        let private = match PrivateStore::connect_lazy(config.private.clone()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cannot reach the private store: {e}");
                return ExitCode::FAILURE;
            }
        };
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        match keys_cmd {
            KeysCommand::List => match private.signing_keys().list().await {
                Ok(rows) => {
                    print!("{}", list(&rows, clock.now()));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("cannot read the signing keys: {e}");
                    ExitCode::FAILURE
                }
            },
            KeysCommand::Compromise { kid } => {
                let keys = match crate::serve::signing_keys(&config, private, clock) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(crate::serve::exit_code(&e));
                    }
                };
                match keys.mark_compromised(&kid).await {
                    Ok(revoked) => {
                        println!(
                            "key {kid} marked compromised; {} grant(s) revoked",
                            revoked.len()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("cannot mark {kid} compromised: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        }
    })
}

/// A key's state at `now`.
pub fn state(k: &SigningKeyRow, now: OffsetDateTime) -> &'static str {
    if k.compromised_at.is_some() {
        "compromised"
    } else if now >= k.retire_at {
        "retired"
    } else if now >= k.sign_until {
        "overlap"
    } else if now >= k.sign_from {
        "signing"
    } else {
        "next"
    }
}

/// The `keys list` table: a header, then one line per key.
pub fn list(rows: &[SigningKeyRow], now: OffsetDateTime) -> String {
    let t = |at: OffsetDateTime| at.format(&Rfc3339).unwrap_or_else(|_| at.to_string());
    let mut out = String::from("kid\talg\tpublish_at\tsign_from\tsign_until\tretire_at\tstate\n");
    for k in rows {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            k.kid,
            k.alg,
            t(k.publish_at),
            t(k.sign_from),
            t(k.sign_until),
            t(k.retire_at),
            state(k, now)
        ));
    }
    out
}
