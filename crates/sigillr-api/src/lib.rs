//! sigillr-api: public lookup and verification.
//!
//! Role as described in the architecture component doc `architecture/components/api.md` on the sigillr board.
//!
//! [`router`] serves `GET /v1/keys/{fingerprint}` and `GET /v1/identities/{user_id}`; both
//! are described by [`openapi`], built from the same [`OpenApiRouter`], so a route cannot exist
//! without its description.

pub mod answer;
pub mod ca;
pub mod cache;
pub mod did;
pub mod directory;
pub mod docs;
pub mod fresh;
pub mod grpc;
pub mod health;
pub mod instance;
pub mod key_query;
mod lookup;
pub mod nip05;
pub mod orgs;
pub mod provisional;
pub mod ratelimit;
pub mod registry_git;
pub mod sigstore;
mod source;
#[cfg(feature = "testing")]
pub mod testing;

use std::time::Duration;

use axum::Router;
use axum::extract::MatchedPath;
use http::{Method, Request};
use sigillr_store::Reader;
use sigillr_telemetry::Metrics;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

pub use lookup::{Answer, COMMIT_HEADER, lookup_identity, lookup_key};
pub use provisional::{ProvisionalHit, ProvisionalSource};
pub use source::{IndexSource, LookupSource, MirrorServed, SnapshotSource};

/// What the handlers share. Cheap to clone.
///
/// Built only with [`ApiState::new`] and its `with_` setters (`#[non_exhaustive]`), so a field a
/// later change adds gets its default in one place and no call site can leave it out.
#[derive(Clone)]
#[non_exhaustive]
pub struct ApiState {
    /// Where lookups read from: the index online ([`IndexSource`]), a registry clone on a mirror.
    pub source: std::sync::Arc<dyn LookupSource>,
    /// The registry, for its head, its instance origin and `/registry.git`.
    pub reader: Reader,
    /// `SIGILLR_LOOKUP_CACHE_MAX_AGE`: the longest an answer may be cached.
    pub cache_max_age: Duration,
    /// The recorders: one `lookup` per answered lookup (FEAT-024).
    pub metrics: Metrics,
    /// Where `/readyz` gets its answer (`sigillr`'s `Service`).
    pub readiness: health::ReadyState,
    /// Where CA-issued keys' CA status comes from (FEAT-017); `None`: every one is `unknown`.
    pub ca_status: Option<std::sync::Arc<dyn ca::CaStatusSource>>,
    /// The process's one rate limiter (FEAT-048), for the routes that are limited.
    pub limiter: std::sync::Arc<ratelimit::RateLimiter>,
    /// Where the instance document comes from (FTR-006).
    pub instance: std::sync::Arc<dyn instance::InstanceSource>,
    /// Where NIP-05 names are read (FEAT-044): the index online; `None` on a mirror, which
    /// answers `/.well-known/nostr.json` with 409.
    pub nip05_source: Option<sigillr_index::Index>,
    /// The directory's page sizes (FEAT-047).
    pub directory: directory::DirectoryConfig,
    /// The Sigstore resolver's roots and limits (FEAT-043); `None`: it answers 501.
    pub sigstore: Option<std::sync::Arc<sigstore::SigstoreCfg>>,
    /// Where provisional registrations are found (FTR-022); `None` (a mirror, a registry
    /// copy): none is.
    pub provisional: Option<std::sync::Arc<dyn ProvisionalSource>>,
}

impl ApiState {
    /// The state over `source` and `reader`, with `/readyz` from `readiness`, and these
    /// defaults, which suit tests and benches: a 60 s cache lifetime, no-op metrics, no CA
    /// status source (CA-issued keys answer `unknown`), no rate limit and no instance document.
    /// The service and a mirror set every one they have with the `with_` setters.
    pub fn new(
        source: std::sync::Arc<dyn LookupSource>,
        reader: Reader,
        readiness: health::ReadyState,
    ) -> ApiState {
        ApiState {
            source,
            reader,
            cache_max_age: Duration::from_secs(60),
            metrics: Metrics::noop(),
            readiness,
            ca_status: None,
            limiter: ratelimit::RateLimiter::unlimited(),
            instance: std::sync::Arc::new(instance::NoInstance),
            nip05_source: None,
            directory: directory::DirectoryConfig::default(),
            sigstore: None,
            provisional: None,
        }
    }

    /// The longest an answer may be cached (`SIGILLR_LOOKUP_CACHE_MAX_AGE`).
    #[must_use]
    pub fn with_cache_max_age(mut self, max_age: Duration) -> ApiState {
        self.cache_max_age = max_age;
        self
    }

    /// The recorders lookups report to.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Metrics) -> ApiState {
        self.metrics = metrics;
        self
    }

    /// Where CA-issued keys' CA status comes from.
    #[must_use]
    pub fn with_ca_status(mut self, ca_status: std::sync::Arc<dyn ca::CaStatusSource>) -> ApiState {
        self.ca_status = Some(ca_status);
        self
    }

    /// The process's rate limiter.
    #[must_use]
    pub fn with_limiter(mut self, limiter: std::sync::Arc<ratelimit::RateLimiter>) -> ApiState {
        self.limiter = limiter;
        self
    }

    /// Where the instance document comes from.
    #[must_use]
    pub fn with_instance(
        mut self,
        instance: std::sync::Arc<dyn instance::InstanceSource>,
    ) -> ApiState {
        self.instance = instance;
        self
    }

    /// Where NIP-05 names are read (FEAT-044): the index.
    #[must_use]
    pub fn with_nip05_source(mut self, index: sigillr_index::Index) -> ApiState {
        self.nip05_source = Some(index);
        self
    }

    /// The directory's page sizes (FEAT-047: `SIGILLR_DIRECTORY_PAGE_SIZE`,
    /// `SIGILLR_DIRECTORY_MAX_PAGE_SIZE`).
    #[must_use]
    pub fn with_directory(mut self, directory: directory::DirectoryConfig) -> ApiState {
        self.directory = directory;
        self
    }

    /// Where provisional registrations are found (FTR-022); only the service sets it.
    #[must_use]
    pub fn with_provisional(
        mut self,
        provisional: std::sync::Arc<dyn ProvisionalSource>,
    ) -> ApiState {
        self.provisional = Some(provisional);
        self
    }

    /// The Sigstore resolver's roots and limits.
    #[must_use]
    pub fn with_sigstore(mut self, sigstore: std::sync::Arc<sigstore::SigstoreCfg>) -> ApiState {
        self.sigstore = Some(sigstore);
        self
    }
}

/// The contract's fixed part: its title and version.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "sigillr lookup API",
        version = "1",
        description = "Look up which identity a public key or user_id is bound to, its status, \
                       and the registry commit the answer was read at.",
        license(name = "MIT OR Apache-2.0", identifier = "MIT OR Apache-2.0")
    ),
    tags(
        (name = "lookup", description = "Public, anonymous lookups"),
        (name = "instance", description = "The instance's name, TLS key pins and registry signing keys"),
        (name = "interop", description = "Documents for other ecosystems' tools: the did:web DID document"),
        (name = "directory", description = "Public, anonymous directory lists: tags, identities by tag, search by pseudonym"),
        (name = "orgs", description = "Public, anonymous membership of one identity in one organisation over time")
    )
)]
struct ApiDoc;

/// The lookup routes, the instance route, the interoperability route and the organisation
/// routes: every REST route that is not rate limited.
fn lookup_api() -> OpenApiRouter<ApiState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(lookup::get_key))
        .routes(routes!(lookup::get_identity))
        .routes(routes!(instance::get_instance))
        .routes(routes!(sigstore::resolve::resolve_sigstore))
        .routes(routes!(did::get_did_document))
        .routes(routes!(nip05::get_nostr_json))
        .routes(routes!(orgs::list_members))
        .routes(routes!(orgs::list_former_members))
        .routes(routes!(orgs::get_membership_spans))
        .routes(routes!(orgs::get_memberships))
}

/// Every REST route of the contract: [`lookup_api`] and the directory (FEAT-047).
fn api() -> OpenApiRouter<ApiState> {
    lookup_api().merge(directory::routes())
}

/// The REST API: the lookup routes, any origin without credentials, logged by route template;
/// `/openapi.json` and `/docs`; and the gRPC service `sigillr.lookup.v1.Lookup`, on the same
/// router (its paths are `/sigillr.lookup.v1.Lookup/*`, requested as `application/grpc`); and
/// the operator routes `/healthz` and `/readyz`, which the contract leaves out.
pub fn router(state: ApiState) -> Router {
    let grpc = grpc::router(state.clone());
    let health = health::router(state.readiness.clone());
    let git = registry_git::router(state.reader.clone());
    let (lookups, _) = lookup_api().split_for_parts();
    // FEAT-047: the directory routes only, behind the directory's rate limit.
    let (dir, _) = directory::routes().split_for_parts();
    let v1 = lookups.merge(dir.layer(ratelimit::layer(
        state.limiter.clone(),
        ratelimit::Class::Directory,
    )));
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET]);
    v1.layer(cors)
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
                // the route template only: never the fingerprint or user_id asked about
                let route = req
                    .extensions()
                    .get::<MatchedPath>()
                    .map_or("unmatched", |m| m.as_str());
                tracing::info_span!("request", method = %req.method(), route)
            }),
        )
        .with_state(state)
        .merge(docs::router())
        .merge(health)
        .merge(git)
        .merge(grpc)
}

/// The OpenAPI description of [`router`]'s REST routes; needs no state.
pub fn openapi() -> utoipa::openapi::OpenApi {
    api().split_for_parts().1
}

/// [`openapi`] as the committed `openapi.json` holds it: pretty-printed, with a final newline.
pub fn openapi_json() -> String {
    let mut s = openapi().to_pretty_json().unwrap_or_default();
    s.push('\n');
    s
}

/// Every REST route [`router`] registers, for the contract test.
pub fn route_table() -> Vec<(Method, &'static str)> {
    vec![
        (Method::GET, "/v1/keys/{fingerprint}"),
        (Method::GET, "/v1/identities/{user_id}"),
        (Method::GET, instance::INSTANCE_PATH),
        (Method::POST, sigstore::RESOLVE_PATH),
        (Method::GET, did::DID_PATH),
        (Method::GET, nip05::NOSTR_PATH),
        (Method::GET, "/v1/orgs/{org}/members"),
        (Method::GET, "/v1/orgs/{org}/former-members"),
        (Method::GET, "/v1/orgs/{org}/members/{user_id}/spans"),
        (Method::GET, "/v1/identities/{user_id}/memberships"),
        (Method::GET, "/v1/directory/tags"),
        (Method::GET, "/v1/directory/tags/{tag}"),
        (Method::GET, "/v1/directory/tags/{tag}/facets"),
        (Method::GET, "/v1/directory/countries"),
        (Method::GET, "/v1/directory/search"),
    ]
}
