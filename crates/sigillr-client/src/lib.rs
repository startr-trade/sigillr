//! Look up a key fingerprint or a user_id in a Sigillr identity registry, online or from a
//! mirror, with a bounded in-memory cache.
//!
//! # Semver promise
//!
//! **Covered:**
//! - every public item of this crate;
//! - the behaviour: never an answer past its lifetime, never a stale answer on failure, never
//!   the online service when a mirror is set, never an answer from another instance, and
//!   unknown statuses never valid;
//! - the `/v1` wire contract the client reads.
//!
//! **Not covered:** the wording of `Display`, `Debug` output, and the versions of `ureq` and
//! `rustls`, which do not appear in the public API.
//!
//! **Compatibility rules:**
//! - Structs and enums are `#[non_exhaustive]`, so a new wire field or status is a minor
//!   release.
//! - Removing or renaming a public item, or reading `/v2`, is a breaking release. Before 1.0
//!   that means `0.x` to `0.(x+1)`, and the CHANGELOG names it.
//! - Depend on `sigillr-client = "0.x"` to get every compatible fix.
//!
//! # Forward compatibility of the wire types
//!
//! A field the server adds is ignored until a client release adds it. A field that is absent
//! or `null` decodes as `None` where the type is an `Option`. An enum value the client does
//! not know decodes as `Other`, and every `Other` status counts as not valid.
//!
//! # Supported targets
//!
//! Linux, macOS and Windows on x86_64 and aarch64 (the TLS provider, graviola, builds on
//! those two architectures only).

use std::sync::Arc;

pub mod answer;
mod builder;
pub mod clock;
pub mod transport;
pub mod wire;

pub use answer::{Answer, Lookup, NotFound, Source};
pub use builder::{ClientBuilder, ConfigError};
pub use clock::{Clock, SystemClock};
pub use transport::{HttpResponse, HttpTransport, Transport, TransportError, TransportErrorKind};
pub use wire::{
    Identity, IdentityLookup, IdentityStatus, Issuer, KeyEntry, KeyLookup, KeyStatus, KeyType,
    KeyUsage, MatchedVia, MirrorFreshness, Problem, Proofing, Revoked, RevokedBy,
};

/// A lookup client pinned to one instance. Cheap to clone; clones share one cache.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("instance", &self.inner.cfg.instance)
            .field("base", &self.inner.cfg.base)
            .field("source", &self.inner.cfg.source)
            .finish_non_exhaustive()
    }
}

struct Inner {
    #[allow(dead_code)]
    cfg: builder::Config,
    #[allow(dead_code)]
    transport: Arc<dyn Transport>,
    #[allow(dead_code)]
    clock: Arc<dyn Clock>,
}

impl Client {
    /// `instance` is the origin of the instance the caller trusts, e.g.
    /// `"https://sigillr.provr.dev"`. There is no default: a verifier pins its instance.
    pub fn builder(instance: &str) -> ClientBuilder {
        ClientBuilder::new(instance)
    }

    pub(crate) fn from_parts(
        cfg: builder::Config,
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
    ) -> Client {
        Client {
            inner: Arc::new(Inner {
                cfg,
                transport,
                clock,
            }),
        }
    }
}
