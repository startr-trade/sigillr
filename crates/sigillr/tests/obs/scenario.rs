//! The scripted traffic of the local check (FTR-007 T7): sign-ups and lookups against a running
//! instance that exports to the otel-lgtm stack.

/// The metrics the scenario must move off 0.
#[derive(Debug, Clone, Copy)]
pub struct Driven {
    pub metrics: &'static [&'static str],
}
