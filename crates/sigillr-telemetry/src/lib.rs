//! sigillr's metrics: counters for registrations, revocations and lookups and gauges for the
//! last index rebuild, exported over OTLP to the operator's OpenTelemetry collector.
//!
//! No recorder takes free text: every label value is a variant of a closed enum, so a user_id,
//! fingerprint or certificate detail cannot become a label.
