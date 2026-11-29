//! The one audit interface of the workspace (B-078, B-079). Every other crate emits through an
//! [`AuditSink`] and defines no audit trait of its own. Events carry literal kinds and ids,
//! never request text.

use std::sync::Mutex;

use time::OffsetDateTime;

use crate::id::{CommitId, Fingerprint, UserId};

/// Who acted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// A registered user.
    User(UserId),
    /// A certificate's issuing CA (CRL or OCSP).
    Ca,
    /// The service itself.
    Service,
    /// The operator running the instance.
    Operator,
}

/// What an event is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// An identity.
    User(UserId),
    /// A key.
    Key(Fingerprint),
    /// An OIDC client id.
    Client(String),
    /// An authorisation (grant) id.
    Grant(String),
    /// A registry commit.
    Commit(CommitId),
    /// Anything else: a literal label and a value.
    Other(&'static str, String),
}

/// One audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// A dotted literal, e.g. `identity.registered`, `key.revoked`; never request text.
    pub kind: &'static str,
    /// When.
    pub at: OffsetDateTime,
    /// Who.
    pub actor: Actor,
    /// What it is about.
    pub subjects: Vec<Subject>,
    /// The request's correlation id, when there is one.
    pub correlation_id: Option<String>,
}

/// Appends `s` as a JSON string literal.
fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends `{"<key>":"<value>"}`.
fn json_tagged(out: &mut String, key: &str, value: &str) {
    out.push('{');
    json_str(out, key);
    out.push(':');
    json_str(out, value);
    out.push('}');
}

impl AuditEvent {
    /// The stored form: UTF-8 JSON on one line, keys in field order, LF-terminated, e.g.
    /// `{"kind":"key.revoked","at":"2026-11-22T10:00:00Z","actor":{"user":"alice"},"subjects":[{"key":"sha256:…"}],"correlation_id":null}`.
    /// Unit actors are plain strings (`"ca"`, `"service"`, `"operator"`); `Other(label, v)` is
    /// `{"other":{"label":"v"}}`.
    pub fn to_json_line(&self) -> Vec<u8> {
        let mut o = String::with_capacity(160);
        o.push_str("{\"kind\":");
        json_str(&mut o, self.kind);
        o.push_str(",\"at\":");
        let at = crate::format::rfc3339(self.at).unwrap_or_else(|_| self.at.to_string());
        json_str(&mut o, &at);
        o.push_str(",\"actor\":");
        match &self.actor {
            Actor::User(u) => json_tagged(&mut o, "user", u.as_str()),
            Actor::Ca => json_str(&mut o, "ca"),
            Actor::Service => json_str(&mut o, "service"),
            Actor::Operator => json_str(&mut o, "operator"),
        }
        o.push_str(",\"subjects\":[");
        for (i, s) in self.subjects.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            match s {
                Subject::User(u) => json_tagged(&mut o, "user", u.as_str()),
                Subject::Key(k) => json_tagged(&mut o, "key", &k.to_string()),
                Subject::Client(c) => json_tagged(&mut o, "client", c),
                Subject::Grant(g) => json_tagged(&mut o, "grant", g),
                Subject::Commit(c) => json_tagged(&mut o, "commit", &c.to_string()),
                Subject::Other(label, v) => {
                    o.push_str("{\"other\":");
                    json_tagged(&mut o, label, v);
                    o.push('}');
                }
            }
        }
        o.push_str("],\"correlation_id\":");
        match &self.correlation_id {
            Some(c) => json_str(&mut o, c),
            None => o.push_str("null"),
        }
        o.push_str("}\n");
        o.into_bytes()
    }
}

/// Where audit events go. `emit` returns once the event is durably queued and never fails the
/// caller.
pub trait AuditSink: Send + Sync + 'static {
    /// Records one event.
    fn emit(&self, e: AuditEvent);

    /// Whether new audited actions may start (Q-6): `false` while the sink's spool is short of
    /// room, and those actions are then refused with 503 `audit_unavailable` until it drains.
    /// `emit` still records every event of an action already past this check. Sinks that cannot
    /// run short keep the default, `true`.
    fn accepting(&self) -> bool {
        true
    }
}

/// Writes one JSON line per event on the `tracing` target `audit`. The default until the S3
/// sink (FTR-001) ships.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingAuditSink;

impl AuditSink for TracingAuditSink {
    fn emit(&self, e: AuditEvent) {
        let line = e.to_json_line();
        let line = String::from_utf8_lossy(&line);
        tracing::info!(target: "audit", "{}", line.trim_end());
    }
}

/// Keeps events in memory, in order; for tests.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditSink {
    /// An empty sink.
    pub fn new() -> MemoryAuditSink {
        MemoryAuditSink::default()
    }

    /// Every event emitted so far, in order.
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn emit(&self, e: AuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn ev(kind: &'static str, subjects: Vec<Subject>) -> AuditEvent {
        AuditEvent {
            kind,
            at: datetime!(2026-11-22 10:00:00 UTC),
            actor: Actor::User(UserId::from_registry("alice").unwrap()),
            subjects,
            correlation_id: None,
        }
    }

    #[test]
    fn memory_sink_records_events() {
        let sink = MemoryAuditSink::new();
        let a = ev("identity.registered", vec![]);
        let b = ev(
            "authorisation.revoked",
            vec![Subject::Client("koshr".into())],
        );
        sink.emit(a.clone());
        sink.emit(b.clone());
        assert_eq!(sink.events(), vec![a, b.clone()]);

        let line = String::from_utf8(b.to_json_line()).unwrap();
        assert_eq!(
            line,
            "{\"kind\":\"authorisation.revoked\",\"at\":\"2026-11-22T10:00:00Z\",\
             \"actor\":{\"user\":\"alice\"},\"subjects\":[{\"client\":\"koshr\"}],\
             \"correlation_id\":null}\n"
        );
        assert_eq!(line.matches('\n').count(), 1, "one LF-terminated line");

        let mut c = ev("x.y", vec![Subject::Other("label", "a\"b\nc".into())]);
        c.actor = Actor::Operator;
        c.correlation_id = Some("01J".into());
        let line = String::from_utf8(c.to_json_line()).unwrap();
        assert!(line.contains("\"actor\":\"operator\""), "{line}");
        assert!(
            line.contains("{\"other\":{\"label\":\"a\\\"b\\nc\"}}"),
            "{line}"
        );
        assert!(line.ends_with(",\"correlation_id\":\"01J\"}\n"), "{line}");
        assert_eq!(line.matches('\n').count(), 1);
        TracingAuditSink.emit(c);
    }
}
