//! The URL rules: what a database URL may say about TLS, and the `tokio_postgres::Config` built
//! from it. No function here formats the URL or the config into an error or a log line.

use std::str::FromStr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use tokio_postgres::config::{Host, SslMode};

use crate::error::DbConfigError;
use crate::tls::DbTlsMode;

/// TCP connect timeout, unless the URL sets `connect_timeout`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Checks `url` against `mode` without connecting (config load and `sigillr config show` use it).
pub fn check_url(url: &SecretString, mode: DbTlsMode) -> Result<(), DbConfigError> {
    config(url, mode).map(|_| ())
}

/// Builds the connection config for `url` under `mode`, by the Design's rules.
pub(crate) fn config(
    url: &SecretString,
    mode: DbTlsMode,
) -> Result<tokio_postgres::Config, DbConfigError> {
    // 1. scheme
    let mut parsed =
        ::url::Url::parse(url.expose_secret()).map_err(|e| DbConfigError::Url(e.to_string()))?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql") {
        return Err(DbConfigError::Scheme);
    }

    // 2. and 3. sslmode and the other ssl* keys; the raw segments are kept as written so
    // re-serialising changes nothing else.
    let mut kept: Vec<String> = Vec::new();
    if let Some(query) = parsed.query() {
        for segment in query.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = ::url::form_urlencoded::parse(segment.as_bytes())
                .next()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .unwrap_or_default();
            if key == "sslmode" {
                let accepted = match mode {
                    DbTlsMode::VerifyFull => "verify-full",
                    DbTlsMode::Off => "disable",
                };
                if value != accepted {
                    return Err(DbConfigError::SslModeConflict {
                        found: value,
                        setting: mode.as_str(),
                        expected: accepted,
                    });
                }
            } else if key.starts_with("ssl") {
                return Err(DbConfigError::SslParameter(key));
            } else {
                kept.push(segment.to_owned());
            }
        }
    }
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        parsed.set_query(Some(&kept.join("&")));
    }

    // 4. tokio-postgres's own parser; its messages name the option, never the value
    let mut config = tokio_postgres::Config::from_str(parsed.as_str())
        .map_err(|e| DbConfigError::Url(crate::error::chain_text(&e)))?;

    // 5. a socket path only where there are Unix sockets, and only without TLS (same node)
    socket_hosts(&config, cfg!(unix), mode)?;

    // 6. TLS required, never a fallback; or none at all
    config.ssl_mode(match mode {
        DbTlsMode::VerifyFull => SslMode::Require,
        DbTlsMode::Off => SslMode::Disable,
    });

    // 7. connect timeout
    if config.get_connect_timeout().is_none() {
        config.connect_timeout(CONNECT_TIMEOUT);
    }
    Ok(config)
}

/// Whether `host` names a socket directory: a Unix socket host, or, where tokio-postgres has no
/// Unix sockets and keeps a decoded path such as `%2Ftmp` as a TCP host name, a name that is a path.
fn is_socket_path(host: &Host) -> bool {
    match host {
        Host::Tcp(name) => name.starts_with('/'),
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

/// Step 5 for a platform with (`unix_sockets`) or without Unix sockets: a host that is a socket
/// path is refused where there are none (a socket host never silently becomes a TCP host name),
/// and refused with TLS where there are.
fn socket_hosts(
    config: &tokio_postgres::Config,
    unix_sockets: bool,
    mode: DbTlsMode,
) -> Result<(), DbConfigError> {
    if !config.get_hosts().iter().any(is_socket_path) {
        return Ok(());
    }
    if !unix_sockets {
        return Err(DbConfigError::NoUnixSockets);
    }
    if mode == DbTlsMode::VerifyFull {
        return Err(DbConfigError::UnixSocketWithTls);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    const BASE: &str = "postgres://sigillr:pw@db.example:5432/sigillr";

    #[test]
    fn url_sslmode_must_match_setting() {
        for mode in [DbTlsMode::VerifyFull, DbTlsMode::Off] {
            for bad in ["prefer", "require", "allow", "verify-ca"] {
                let u = url(&format!("{BASE}?sslmode={bad}"));
                assert!(
                    matches!(config(&u, mode), Err(DbConfigError::SslModeConflict { .. })),
                    "sslmode={bad} under {mode:?} must be refused"
                );
            }
        }
        let vf = url(&format!("{BASE}?sslmode=verify-full"));
        assert!(config(&vf, DbTlsMode::VerifyFull).is_ok());
        assert!(matches!(
            config(&vf, DbTlsMode::Off),
            Err(DbConfigError::SslModeConflict { .. })
        ));
        let dis = url(&format!("{BASE}?sslmode=disable"));
        assert!(config(&dis, DbTlsMode::Off).is_ok());
        assert!(matches!(
            config(&dis, DbTlsMode::VerifyFull),
            Err(DbConfigError::SslModeConflict { .. })
        ));
        assert!(config(&url(BASE), DbTlsMode::VerifyFull).is_ok());
        assert!(config(&url(BASE), DbTlsMode::Off).is_ok());
        let other = url(&format!(
            "{BASE}?sslmode=verify-full&application_name=sigillr"
        ));
        assert!(
            config(&other, DbTlsMode::VerifyFull).is_ok(),
            "other keys are kept"
        );
    }

    #[test]
    fn url_ssl_parameters_refused() {
        for key in [
            "sslrootcert",
            "sslcert",
            "sslkey",
            "sslpassword",
            "sslcrl",
            "sslcrldir",
            "sslsni",
            "sslnegotiation",
            "sslcompression",
        ] {
            let u = url(&format!("{BASE}?{key}=x"));
            for mode in [DbTlsMode::VerifyFull, DbTlsMode::Off] {
                match config(&u, mode) {
                    Err(DbConfigError::SslParameter(k)) => assert_eq!(k, key),
                    other => panic!("{key} under {mode:?}: {other:?}"),
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn url_unix_socket_refused_with_tls_allowed_without() {
        let u = url("postgres://sigillr:pw@%2Fvar%2Frun%2Fpostgresql/sigillr");
        assert!(matches!(
            config(&u, DbTlsMode::VerifyFull),
            Err(DbConfigError::UnixSocketWithTls)
        ));
        assert!(config(&u, DbTlsMode::Off).is_ok());
        let q = url("postgres://sigillr:pw@localhost/sigillr?host=/var/run/postgresql");
        assert!(matches!(
            config(&q, DbTlsMode::VerifyFull),
            Err(DbConfigError::UnixSocketWithTls)
        ));
        assert!(config(&q, DbTlsMode::Off).is_ok());
    }

    #[test]
    fn verify_full_requires_tls_mode() {
        let c = config(&url(BASE), DbTlsMode::VerifyFull).expect("config");
        assert_eq!(c.get_ssl_mode(), SslMode::Require);
        assert_eq!(c.get_connect_timeout(), Some(&CONNECT_TIMEOUT));
        let c = config(&url(BASE), DbTlsMode::Off).expect("config");
        assert_eq!(c.get_ssl_mode(), SslMode::Disable);
        let t = config(&url(&format!("{BASE}?connect_timeout=9")), DbTlsMode::Off).expect("config");
        assert_eq!(t.get_connect_timeout(), Some(&Duration::from_secs(9)));
    }

    #[test]
    fn config_errors_never_contain_the_url() {
        let cases = [
            "mysql://u:pw-secret@db/x",
            "postgres://u:pw-secret@db/x?sslmode=require",
            "postgres://u:pw-secret@db/x?sslrootcert=/pw-secret",
            "postgres://u:pw-secret@db/x?no_such_option=pw-secret",
            "postgres://u:pw-secret@db/x?connect_timeout=pw-secret",
            "postgres://u:pw-secret@[db/x",
            "postgres://u:pw-secret@db:notaport/x",
            "postgres://u:pw-secret@%2Ftmp/x",
        ];
        for case in cases {
            let err = config(&url(case), DbTlsMode::VerifyFull)
                .map(|_| ())
                .expect_err(case);
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(
                    !text.contains("pw-secret"),
                    "error for a URL leaks it: {text}"
                );
            }
        }
        // the branch a platform without Unix sockets takes, on every platform (DEF-030 R-4)
        let socket =
            tokio_postgres::Config::from_str("postgres://u:pw-secret@%2Ftmp/x").expect("parses");
        for mode in [DbTlsMode::VerifyFull, DbTlsMode::Off] {
            let err = socket_hosts(&socket, false, mode).expect_err("a socket path is refused");
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(
                    !text.contains("pw-secret"),
                    "error for a URL leaks it: {text}"
                );
            }
        }
    }

    /// DEF-030 R-4. Where there are no Unix sockets (Windows), a host that is a path is refused
    /// whatever the TLS setting; where there are, it is refused with TLS only. A host name passes.
    #[test]
    fn socket_path_refused_without_unix_sockets() {
        for case in [
            "postgres://sigillr:pw@%2Ftmp/sigillr",
            "postgres://sigillr:pw@localhost/sigillr?host=/var/run/postgresql",
        ] {
            let c = tokio_postgres::Config::from_str(case).expect(case);
            for mode in [DbTlsMode::VerifyFull, DbTlsMode::Off] {
                let err = socket_hosts(&c, false, mode).expect_err(case);
                assert!(
                    matches!(err, DbConfigError::NoUnixSockets),
                    "{case}: {err:?}"
                );
                assert_eq!(
                    err.to_string(),
                    "this platform has no Unix sockets; give a host name"
                );
            }
            assert!(matches!(
                socket_hosts(&c, true, DbTlsMode::VerifyFull),
                Err(DbConfigError::UnixSocketWithTls)
            ));
            assert!(socket_hosts(&c, true, DbTlsMode::Off).is_ok());
        }
        let host = tokio_postgres::Config::from_str(BASE).expect("parses");
        for unix_sockets in [false, true] {
            for mode in [DbTlsMode::VerifyFull, DbTlsMode::Off] {
                assert!(socket_hosts(&host, unix_sockets, mode).is_ok());
            }
        }
    }
}
