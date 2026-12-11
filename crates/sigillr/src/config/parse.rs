//! Parsing of setting text: durations, counts, origins, URLs, addresses and `_FILE` secrets.
//!
//! Every error is a short reason. None of them repeats the text it was given, so a caller may
//! use them for secret settings too.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use url::Url;

/// A duration greater than zero, in the `humantime` notation: one or more `<number><unit>`
/// parts (`60s`, `5m`, `48h`, `7d`, `1h 30m`). Units: `ms`, `s`, `m`, `h`, `d`, `w`, and their
/// long forms (`sec`, `min`, `hour`, `day`, `week`, singular or plural).
///
/// Parsed here rather than with the `humantime` crate, which RUSTSEC-2026-0542 marks unmaintained.
pub fn duration(text: &str) -> Result<Duration, String> {
    const BAD: &str = "not a duration such as 60s, 5m, 48h or 7d";
    let mut total = Duration::ZERO;
    let mut rest = text.trim();
    if rest.is_empty() {
        return Err(BAD.into());
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits == 0 {
            return Err(BAD.into());
        }
        let n: u64 = rest[..digits].parse().map_err(|_| "is too long")?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let secs: u64 = match &rest[..unit_len] {
            "ms" | "msec" | "millis" => 0,
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 604_800,
            _ => return Err(BAD.into()),
        };
        let part = if secs == 0 {
            Duration::from_millis(n)
        } else {
            n.checked_mul(secs)
                .map(Duration::from_secs)
                .ok_or("is too long")?
        };
        total = total.checked_add(part).ok_or("is too long")?;
        rest = rest[unit_len..].trim_start();
    }
    if total.is_zero() {
        return Err("must be longer than zero".into());
    }
    Ok(total)
}

/// As [`duration`], but zero (`0s`) is allowed: for a wait that may be switched off, such as the
/// registry pack grace (DEF-026).
pub fn duration_or_zero(text: &str) -> Result<Duration, String> {
    match duration(text) {
        Err(e) if e == "must be longer than zero" => Ok(Duration::ZERO),
        other => other,
    }
}

/// A size in bytes: a whole number, optionally followed by `KiB`, `MiB` or `GiB` (`64MiB`).
pub fn bytes(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (num, mul) = [("GiB", 1u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)]
        .iter()
        .find_map(|(unit, mul)| t.strip_suffix(unit).map(|n| (n.trim(), *mul)))
        .unwrap_or((t, 1));
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mul))
        .filter(|n| *n > 0)
        .ok_or_else(|| "must be a size such as 64MiB, greater than zero".into())
}

/// `true` or `false`.
pub fn boolean(text: &str) -> Result<bool, String> {
    match text.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("must be true or false".into()),
    }
}

/// A decimal `u64`, zero allowed (FTR-022: a limit an operator may set to 0).
pub fn count_or_zero(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .map_err(|_| "not a whole number".to_owned())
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

/// The origin's text with no trailing slash, e.g. `https://sigillr.example.org`.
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

#[cfg(test)]
mod pack_grace_tests {
    use super::*;

    #[test]
    fn duration_or_zero_allows_zero() {
        assert_eq!(duration_or_zero("0s"), Ok(Duration::ZERO));
        assert_eq!(duration_or_zero("24h"), Ok(Duration::from_secs(86_400)));
        assert!(duration_or_zero("soon").is_err());
        assert!(duration("0s").is_err(), "other durations still refuse zero");
    }
}
