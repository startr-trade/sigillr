//! Parsing of setting text: durations, counts, origins, URLs, addresses and `_FILE` secrets.
//!
//! Every error is a short reason. None of them repeats the text it was given, so a caller may
//! use them for secret settings too.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use url::Url;

/// A `humantime` duration greater than zero (`60s`, `5m`, `48h`, `7d`).
pub fn duration(text: &str) -> Result<Duration, String> {
    let d = humantime::parse_duration(text)
        .map_err(|e| format!("not a duration such as 60s, 5m, 48h or 7d ({e})"))?;
    if d.is_zero() {
        return Err("must be longer than zero".into());
    }
    Ok(d)
}

/// A decimal `u32` of at least 1.
pub fn count(text: &str) -> Result<u32, String> {
    match text.parse::<u32>() {
        Ok(0) => Err("must be at least 1".into()),
        Ok(n) => Ok(n),
        Err(_) => Err("not a whole number of at least 1".into()),
    }
}

/// An `https://host[:port]` origin with no path, query, fragment or user info.
/// `http://127.0.0.1…` and `http://localhost…` are accepted for local development.
pub fn origin(text: &str) -> Result<Url, String> {
    let url = Url::parse(text).map_err(|e| format!("not a URL ({e})"))?;
    let host = url.host_str().ok_or("has no host")?.to_owned();
    let local = host == "127.0.0.1" || host == "localhost";
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => {
            return Err(
                "must be an https:// origin (http:// only for 127.0.0.1 or localhost)".into(),
            );
        }
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err("must be an origin with no path, query or fragment".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry user info".into());
    }
    Ok(url)
}

/// The origin's text with no trailing slash, e.g. `https://sigillr.provr.dev`.
pub fn origin_text(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// A `postgres://` or `postgresql://` URL. The error never repeats the URL (it holds a password).
pub fn postgres_url(text: &str) -> Result<(), String> {
    let url = Url::parse(text).map_err(|e| format!("not a URL ({e})"))?;
    match url.scheme() {
        "postgres" | "postgresql" => Ok(()),
        _ => Err("must be a postgres:// or postgresql:// URL".into()),
    }
}

/// Any URL.
pub fn url(text: &str) -> Result<Url, String> {
    Url::parse(text).map_err(|e| format!("not a URL ({e})"))
}

/// A socket address such as `0.0.0.0:8443`.
pub fn socket_addr(text: &str) -> Result<SocketAddr, String> {
    text.parse()
        .map_err(|_| "not a socket address such as 0.0.0.0:8443".into())
}

/// The content of a `_FILE` secret, with one trailing newline (`\n` or `\r\n`) stripped.
/// The error names the path, never the content.
pub fn secret_file(path: &Path) -> Result<String, String> {
    let mut text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}
