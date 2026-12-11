//! The registry client of the git commands (FTR-005): a `sigillr_client::Client` built from flags, the
//! environment and git config.
//!
//! These are command-line settings, not server settings: the variables carry `CLIENT_` so they cannot
//! collide with the server's `SIGILLR_*` variables, and they have no row in the server's settings table.

use sigillr_client::{Client, ConfigError};

use crate::cli::EXIT_CONFIG;

/// Which instance to trust and where to read it from.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct RegistryArgs {
    /// The instance whose answers are trusted, as an origin (`https://sigillr.example.org`). Else
    /// SIGILLR_CLIENT_INSTANCE, else git config sigillr.instance.
    #[arg(long, value_name = "ORIGIN")]
    pub instance: Option<String>,
    /// The online service's base URL. Else SIGILLR_CLIENT_ONLINE, else git config sigillr.online, else
    /// the instance origin.
    #[arg(long, value_name = "URL")]
    pub online: Option<String>,
    /// Read from this mirror and never contact the online service. Else SIGILLR_CLIENT_MIRROR, else git
    /// config sigillr.mirror.
    #[arg(long, value_name = "URL")]
    pub mirror: Option<String>,
    /// Refuse a mirror past its sync limit instead of using it with a warning.
    #[arg(long)]
    pub refuse_stale_mirror: bool,
}

/// The settings the client was built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The instance origin, as configured.
    pub instance: String,
    /// `host[:port]` of the instance origin: the part of each principal after `@`.
    pub instance_host: String,
    /// The mirror URL, when answers come from a mirror.
    pub mirror: Option<String>,
}

/// A configuration error: exit 78, as every sigillr command.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error(
        "no instance configured: pass --instance <origin>, set SIGILLR_CLIENT_INSTANCE, or run \
         `git config sigillr.instance <origin>`"
    )]
    NoInstance,
    #[error("{0}")]
    Config(#[from] ConfigError),
}

impl RegistryError {
    /// The process exit code: 78.
    pub fn exit_code(&self) -> u8 {
        EXIT_CONFIG
    }
}

/// Instance, online and mirror after the flag, environment and git config, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    instance: String,
    online: Option<String>,
    mirror: Option<String>,
}

fn resolve(
    args: &RegistryArgs,
    env: &dyn Fn(&str) -> Option<String>,
    git_config: &dyn Fn(&str) -> Option<String>,
) -> Result<Settings, RegistryError> {
    let pick = |flag: &Option<String>, var: &str, key: &str| {
        flag.clone()
            .or_else(|| env(var))
            .or_else(|| git_config(key))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    Ok(Settings {
        instance: pick(
            &args.instance,
            "SIGILLR_CLIENT_INSTANCE",
            "sigillr.instance",
        )
        .ok_or(RegistryError::NoInstance)?,
        online: pick(&args.online, "SIGILLR_CLIENT_ONLINE", "sigillr.online"),
        mirror: pick(&args.mirror, "SIGILLR_CLIENT_MIRROR", "sigillr.mirror"),
    })
}

/// `host[:port]` of an origin, or `BadUrl`.
fn host_of(origin: &str) -> Result<String, ConfigError> {
    let bad = |why| ConfigError::BadUrl {
        url: origin.to_owned(),
        why,
    };
    let url = url::Url::parse(origin).map_err(|_| bad("does not parse"))?;
    let host = url.host_str().ok_or_else(|| bad("has no host"))?;
    Ok(match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    })
}

/// Builds the client. Each of instance, online and mirror is the flag, else `SIGILLR_CLIENT_INSTANCE`,
/// `_ONLINE` or `_MIRROR`, else `git_config("sigillr.instance" | "sigillr.online" | "sigillr.mirror")`.
/// No instance is [`RegistryError::NoInstance`]. The client keeps FTR-004's cache defaults (60 s cap).
/// Nothing goes over the network here.
pub fn client(
    args: &RegistryArgs,
    git_config: &dyn Fn(&str) -> Option<String>,
) -> Result<(Client, Resolved), RegistryError> {
    let env = |k: &str| std::env::var(k).ok();
    let s = resolve(args, &env, git_config)?;
    let mut b = Client::builder(&s.instance).accept_stale_mirror(!args.refuse_stale_mirror);
    if let Some(o) = &s.online {
        b = b.online(o);
    }
    if let Some(m) = &s.mirror {
        b = b.mirror(m);
    }
    let client = b.build()?;
    let instance_host = host_of(&s.instance)?;
    Ok((
        client,
        Resolved {
            instance: s.instance,
            instance_host,
            mirror: s.mirror,
        },
    ))
}

/// The verifier's trust anchors for trusted times (FTR-036): the TSA roots and transparency log
/// keys of the flags, else of git config `sigillr.tsaRoots` and `sigillr.rekorKeys` (one path
/// each). None is built in. A file that cannot be read or parsed is a configuration error.
pub fn time_anchors(
    tsa_roots: &[std::path::PathBuf],
    rekor_keys: &[std::path::PathBuf],
    git_config: &dyn Fn(&str) -> Option<String>,
) -> Result<sigillr_client::TimeAnchors, String> {
    let pick = |flag: &[std::path::PathBuf], key: &str| -> Vec<std::path::PathBuf> {
        if flag.is_empty() {
            git_config(key)
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
                .into_iter()
                .collect()
        } else {
            flag.to_vec()
        }
    };
    let mut anchors = sigillr_client::TimeAnchors::new();
    for p in pick(tsa_roots, "sigillr.tsaRoots") {
        let pem = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        anchors = anchors
            .with_tsa_roots_pem(&pem)
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    for p in pick(rekor_keys, "sigillr.rekorKeys") {
        let pem = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        anchors = anchors
            .with_log_key_pem(&pem)
            .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(anchors)
}

/// The exit code and the one-line text of a lookup error: exit 3 for every variant, the error's text.
pub fn lookup_failure(e: &sigillr_client::Error) -> (u8, String) {
    (3, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn registry_settings_resolve_flag_env_git_config() {
        let env = map(&[
            ("SIGILLR_CLIENT_INSTANCE", "https://env.test"),
            ("SIGILLR_CLIENT_ONLINE", "https://env-online.test"),
            ("SIGILLR_CLIENT_MIRROR", "https://env-mirror.test"),
        ]);
        let git = map(&[
            ("sigillr.instance", "https://git.test"),
            ("sigillr.online", "https://git-online.test"),
            ("sigillr.mirror", "https://git-mirror.test"),
        ]);
        let none = HashMap::new();
        let get = |m: &HashMap<String, String>| {
            let m = m.clone();
            move |k: &str| m.get(k).cloned()
        };
        let flags = RegistryArgs {
            instance: Some("https://flag.test".into()),
            online: Some("https://flag-online.test".into()),
            mirror: Some("https://flag-mirror.test".into()),
            refuse_stale_mirror: false,
        };
        let s = resolve(&flags, &get(&env), &get(&git)).unwrap();
        assert_eq!(s.instance, "https://flag.test");
        assert_eq!(s.online.as_deref(), Some("https://flag-online.test"));
        assert_eq!(s.mirror.as_deref(), Some("https://flag-mirror.test"));

        let s = resolve(&RegistryArgs::default(), &get(&env), &get(&git)).unwrap();
        assert_eq!(s.instance, "https://env.test");
        assert_eq!(s.online.as_deref(), Some("https://env-online.test"));
        assert_eq!(s.mirror.as_deref(), Some("https://env-mirror.test"));

        let s = resolve(&RegistryArgs::default(), &get(&none), &get(&git)).unwrap();
        assert_eq!(s.instance, "https://git.test");
        assert_eq!(s.online.as_deref(), Some("https://git-online.test"));
        assert_eq!(s.mirror.as_deref(), Some("https://git-mirror.test"));

        // Per setting: a flag for one, the environment for another, git config for the third.
        let mixed = RegistryArgs {
            mirror: Some("https://flag-mirror.test".into()),
            ..RegistryArgs::default()
        };
        let env_online = map(&[("SIGILLR_CLIENT_ONLINE", "https://env-online.test")]);
        let s = resolve(&mixed, &get(&env_online), &get(&git)).unwrap();
        assert_eq!(s.instance, "https://git.test");
        assert_eq!(s.online.as_deref(), Some("https://env-online.test"));
        assert_eq!(s.mirror.as_deref(), Some("https://flag-mirror.test"));

        assert!(matches!(
            resolve(&RegistryArgs::default(), &get(&none), &get(&none)),
            Err(RegistryError::NoInstance)
        ));
        assert_eq!(RegistryError::NoInstance.exit_code(), 78);
    }

    #[test]
    fn instance_host_keeps_the_port() {
        assert_eq!(
            host_of("https://sigillr.example.org").unwrap(),
            "sigillr.example.org"
        );
        assert_eq!(host_of("http://127.0.0.1:8443/").unwrap(), "127.0.0.1:8443");
        assert!(host_of("not a url").is_err());
    }
}
