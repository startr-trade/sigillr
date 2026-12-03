//! The conformance vectors (`conformance/lookup/v1`, FTR-017): their format, and the Rust
//! client's run over every one. A vector is a recorded scenario: the answers the server gives,
//! the times of the calls, the caller's settings and the verdict a correct client must reach.
//! The client is the authority: a vector it disagrees with fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sigillr_client::testing::{FakeClock, FakeTransport};
use sigillr_client::{
    Answer, Client, Error, HttpResponse, KeyLookup, Lookup, TransportError, TransportErrorKind,
};
use time::OffsetDateTime;

/// Every rule id a vector may name; each must have at least one vector.
const RULES: [&str; 9] = [
    "R1-instance",
    "R2-lifetime",
    "R3-cache-hit",
    "R4-stale",
    "R5-status-recompute",
    "R6-validity",
    "R7-errors",
    "R8-query-precheck",
    "R9-pin",
];

/// The client's body limit: a longer body is a transport failure.
const MAX_BODY: usize = 1024 * 1024;

/// One vector file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    format: u32,
    id: String,
    rule: String,
    title: String,
    client: ClientSettings,
    #[serde(with = "time::serde::rfc3339")]
    start: OffsetDateTime,
    steps: Vec<Step>,
}

/// The caller's settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientSettings {
    instance: String,
    #[serde(default = "default_max_lifetime")]
    max_lifetime_s: u64,
}

fn default_max_lifetime() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    at_s: u64,
    call: Call,
    network: Network,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    op: Op,
    query: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    Key,
    Identity,
}

/// What the server does if the client sends a request: one reply, or several consumed in order.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Network {
    Many(Vec<Reply>),
    One(Reply),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Reply {
    Response(Response),
    Failure(Failure),
    Nothing(Nothing),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    /// A JSON value is sent serialised; a string is sent as its bytes.
    body: serde_json::Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    error: NetError,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetError {
    Connect,
    Timeout,
    TlsPin,
}

/// `{"none": true}`: the client must send no request.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {
    none: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    outcome: Outcome,
    #[serde(default)]
    error: Option<ErrorKind>,
    /// The problem's or pre-check's code, for `invalid_query` and `unavailable`.
    #[serde(default)]
    code: Option<String>,
    from_cache: bool,
    requests_total: usize,
    #[serde(default)]
    lifetime_s: Option<u64>,
    #[serde(default)]
    valid_at_at_s: Option<bool>,
    #[serde(default)]
    status_at_at_s: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Found,
    NotFound,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ErrorKind {
    InvalidQuery,
    Unreachable,
    Unavailable,
    Stale,
    WrongInstance,
    ServerKeyNotPinned,
    Protocol,
}

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/lookup/v1")
}

/// Every vector file, parsed, with its file stem. Panics on a file that does not parse.
fn vectors() -> Vec<(String, Vector)> {
    let dir = folder();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{} holds no vector", dir.display());
    files
        .into_iter()
        .map(|p| {
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("a UTF-8 file name")
                .to_owned();
            let text = std::fs::read_to_string(&p).expect("read the vector");
            let v: Vector = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("{}: not a vector: {e}", p.display()));
            (stem, v)
        })
        .collect()
}

/// R-2: every file parses as a vector (an unknown field is refused), its id is its file name,
/// ids are unique, every rule has a vector, there are at least 30, and each step's fields fit
/// its outcome.
#[test]
fn conformance_vectors_are_well_formed_and_cover_every_rule() {
    let all = vectors();
    assert!(all.len() >= 30, "only {} vectors", all.len());
    let mut ids = BTreeSet::new();
    let mut rules = BTreeSet::new();
    for (stem, v) in &all {
        let id = &v.id;
        assert_eq!(v.format, 1, "{id}: format");
        assert_eq!(id, stem, "the id is not the file name");
        assert!(ids.insert(id.clone()), "{id}: duplicate id");
        assert!(
            RULES.contains(&v.rule.as_str()),
            "{id}: unknown rule {}",
            v.rule
        );
        let prefix = v.rule.split('-').next().unwrap_or_default();
        assert!(
            id.starts_with(&format!("{prefix}-")),
            "{id}: not named after its rule"
        );
        assert!(!v.title.trim().is_empty(), "{id}: no title");
        assert!(!v.steps.is_empty(), "{id}: no steps");
        rules.insert(v.rule.clone());
        let mut last = 0;
        for (n, s) in v.steps.iter().enumerate() {
            let at = format!("{id} step {n}");
            assert!(s.at_s >= last, "{at}: at_s decreases");
            last = s.at_s;
            if let Network::Many(list) = &s.network {
                assert!(!list.is_empty(), "{at}: empty network list");
                assert!(
                    !list.iter().any(|r| matches!(r, Reply::Nothing(_))),
                    "{at}: none inside a list"
                );
            }
            if let Network::One(Reply::Nothing(n)) = &s.network {
                assert!(n.none, "{at}: none must be true");
            }
            let e = &s.expect;
            let is_error = e.outcome == Outcome::Error;
            assert_eq!(
                e.error.is_some(),
                is_error,
                "{at}: error iff outcome is error"
            );
            assert_eq!(
                e.lifetime_s.is_none(),
                is_error,
                "{at}: lifetime_s iff an answer"
            );
            assert!(
                !(is_error && e.from_cache),
                "{at}: an error is never from the cache"
            );
            let verdict = e.outcome == Outcome::Found && s.call.op == Op::Key;
            assert_eq!(e.valid_at_at_s.is_some(), verdict, "{at}: valid_at_at_s");
            assert_eq!(e.status_at_at_s.is_some(), verdict, "{at}: status_at_at_s");
            if let Some(st) = &e.status_at_at_s {
                assert!(
                    [
                        "active",
                        "not_yet_valid",
                        "expired",
                        "revoked",
                        "suspended",
                        "unknown",
                        "lapsed",
                        "provisional",
                        "other"
                    ]
                    .contains(&st.as_str()),
                    "{at}: status_at_at_s {st}"
                );
            }
            if e.code.is_some() {
                assert!(
                    matches!(
                        e.error,
                        Some(ErrorKind::InvalidQuery | ErrorKind::Unavailable)
                    ),
                    "{at}: code only for invalid_query or unavailable"
                );
            }
        }
    }
    for r in RULES {
        assert!(rules.contains(r), "rule {r} has no vector");
    }
}

/// What the client returned, in the vector's terms.
#[derive(Debug, PartialEq, Eq)]
struct Got {
    outcome: Outcome,
    error: Option<ErrorKind>,
    code: Option<String>,
    from_cache: bool,
    lifetime_s: Option<u64>,
    valid_at_at_s: Option<bool>,
    status_at_at_s: Option<String>,
}

fn reply(r: &Reply) -> Option<Result<HttpResponse, TransportError>> {
    match r {
        Reply::Nothing(_) => None,
        Reply::Failure(f) => {
            let kind = match f.error {
                NetError::Connect => TransportErrorKind::Connect,
                NetError::Timeout => TransportErrorKind::Timeout,
                NetError::TlsPin => TransportErrorKind::ServerKeyNotPinned,
            };
            Some(Err(TransportError::new(kind, "conformance vector")))
        }
        Reply::Response(resp) => {
            let body = match &resp.body {
                serde_json::Value::String(s) => s.as_bytes().to_vec(),
                v => serde_json::to_vec(v).expect("serialise the body"),
            };
            if body.len() > MAX_BODY {
                // What the client's transport does with a body over its limit.
                return Some(Err(TransportError::new(
                    TransportErrorKind::TooLarge,
                    "the body is longer than the limit",
                )));
            }
            let headers = resp
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            Some(Ok(HttpResponse::new(resp.status, headers, body)))
        }
    }
}

fn from_error(e: &Error) -> Got {
    let (kind, code) = match e {
        Error::InvalidQuery { code, .. } => (ErrorKind::InvalidQuery, Some(code.clone())),
        Error::Unreachable { .. } => (ErrorKind::Unreachable, None),
        Error::Unavailable { code, .. } => (ErrorKind::Unavailable, Some(code.clone())),
        Error::Stale { .. } => (ErrorKind::Stale, None),
        Error::WrongInstance { .. } => (ErrorKind::WrongInstance, None),
        Error::ServerKeyNotPinned => (ErrorKind::ServerKeyNotPinned, None),
        Error::Protocol { .. } => (ErrorKind::Protocol, None),
        other => panic!("an error no vector describes: {other:?}"),
    };
    Got {
        outcome: Outcome::Error,
        error: Some(kind),
        code,
        from_cache: false,
        lifetime_s: None,
        valid_at_at_s: None,
        status_at_at_s: None,
    }
}

fn from_answer<T>(a: &Answer<T>) -> Got {
    Got {
        outcome: match a.result {
            Lookup::Found(_) => Outcome::Found,
            Lookup::NotFound(_) => Outcome::NotFound,
        },
        error: None,
        code: None,
        from_cache: a.from_cache,
        lifetime_s: Some(a.lifetime.as_secs()),
        valid_at_at_s: None,
        status_at_at_s: None,
    }
}

/// The verdict at `t`: the status recomputed for `t`, and the validity rule applied to it.
fn verdict(k: &KeyLookup, t: OffsetDateTime) -> (bool, String) {
    let status = k.status_at(t);
    let mut at_t = k.clone();
    at_t.status = status;
    let name = serde_json::to_value(status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    (at_t.is_valid(), name)
}

/// Play one vector against a client over the fake transport and clock; the failures, if any.
fn run(v: &Vector) -> Vec<String> {
    let transport = FakeTransport::new();
    let clock = FakeClock::new();
    let client = Client::builder(&v.client.instance)
        .max_lifetime(Duration::from_secs(v.client.max_lifetime_s))
        .transport(Arc::clone(&transport) as _)
        .clock(Arc::clone(&clock) as _)
        .build()
        .expect("the vector's client settings build a client");
    let mut failures = Vec::new();
    let mut now = 0;
    for (n, s) in v.steps.iter().enumerate() {
        clock.advance(Duration::from_secs(s.at_s - now));
        now = s.at_s;
        let replies: Vec<&Reply> = match &s.network {
            Network::One(r) => vec![r],
            Network::Many(rs) => rs.iter().collect(),
        };
        for r in replies {
            if let Some(r) = reply(r) {
                transport.push(r);
            }
        }
        let t = v.start + Duration::from_secs(s.at_s);
        let got = match s.call.op {
            Op::Key => match client.key(&s.call.query) {
                Ok(a) => {
                    let mut g = from_answer(&a);
                    if let Some(k) = a.found() {
                        let (valid, status) = verdict(k, t);
                        g.valid_at_at_s = Some(valid);
                        g.status_at_at_s = Some(status);
                    }
                    g
                }
                Err(e) => from_error(&e),
            },
            Op::Identity => match client.identity(&s.call.query) {
                Ok(a) => from_answer(&a),
                Err(e) => from_error(&e),
            },
        };
        let e = &s.expect;
        let want = Got {
            outcome: e.outcome,
            error: e.error,
            // A vector that names no code does not check it.
            code: e.code.clone().or_else(|| got.code.clone()),
            from_cache: e.from_cache,
            lifetime_s: e.lifetime_s,
            valid_at_at_s: e.valid_at_at_s,
            status_at_at_s: e.status_at_at_s.clone(),
        };
        if got != want {
            failures.push(format!("{} step {n}: expected {want:?}, got {got:?}", v.id));
        }
        if transport.calls() != e.requests_total {
            failures.push(format!(
                "{} step {n}: expected {} requests in all, the client sent {}",
                v.id,
                e.requests_total,
                transport.calls()
            ));
        }
    }
    failures
}

/// R-3: the Rust client reaches every vector's verdict.
#[test]
fn rust_client_passes_the_conformance_vectors() {
    let failures: Vec<String> = vectors().iter().flat_map(|(_, v)| run(v)).collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
