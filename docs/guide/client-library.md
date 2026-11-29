# The client library

`sigillr-client` is a Rust crate for programs that verify keys against a Sigillr registry: it
looks up a key fingerprint or a user_id, online or from a mirror, and keeps the answers in a
bounded in-memory cache. It is blocking, reads the REST `/v1` lookups only, and depends on no
other Sigillr crate.

## Adding the crate and pinning an instance

```toml
[dependencies]
sigillr-client = "0.1"
```

A client is built for one instance, the one you trust. There is no default instance: name its
origin yourself.

```rust,no_run
use sigillr_client::Client;

let client = Client::builder("https://sigillr.provr.dev").build()?;
let answer = client.key("ssh:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")?;
match answer.found() {
    Some(k) if k.is_valid() => println!("bound to {} at {}", k.user_id, k.registry_commit),
    Some(k) => println!("bound to {}, but not valid: {:?}", k.user_id, k.status),
    None => println!("not registered"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

`key` takes a fingerprint in any form the server accepts: `sha256:<64 hex>` (X.509),
`ssh:<64 hex>`, `gpg:<40 or 64 hex>`, or `SHA256:<base64>` as `ssh-keygen` prints it.
`identity` takes a user_id, in any case.

Every answer carries the instance that gave it, the registry commit it was read at and the
time its status was computed. An answer whose `instance` is not the pinned origin is refused.

### Pinning the server's key

To rule out a man in the middle, pin the server certificate's public key as well:

```rust,no_run
# use sigillr_client::Client;
let client = Client::builder("https://sigillr.provr.dev")
    .pin_server_keys(&["sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="])?
    .build()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

A pin is `sha256//` and the base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo,
the form `curl --pinnedpubkey` takes. Take the pins from the instance document and from a
second channel, and compare the two. Several pins may be set, so the next key can be pinned
before a certificate is renewed. With pins set, a server whose key is not one of them fails
every lookup with `ServerKeyNotPinned`; there is no fallback. An empty list is refused.

A private instance behind a private CA works: add its root with `add_root_certificates_pem`,
on top of the operating system's trust store.

## Online or mirror

By default the client asks the instance origin itself. `online(url)` sends the lookups to
another address of the same instance. `mirror(url)` sends them only to a mirror
(`sigillr serve --mirror`): the online service is then never asked, and an answer
without a `mirror` block is refused with `NotAMirror`.

```rust,no_run
# use sigillr_client::Client;
let client = Client::builder("https://sigillr.provr.dev")
    .mirror("https://sigillr-mirror.example.org")
    .accept_stale_mirror(false)
    .build()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Plain `http` is refused except on a loopback address.

## The cache rule

An answer is served from the cache for its lifetime: the smaller of the server's
`cache_max_age` and your own cap (`max_lifetime`, 60 s by default). You can lower the cap but
not raise it past the server's value, so a revocation reaches every verifier within the
server's bound. The cache holds up to 8 MiB by default (`max_cache_bytes`) and lives in memory
only.

When the registry cannot answer and the cached answer is past its lifetime, the lookup fails
with `Stale`. A stale answer is never returned. `clear_cache` drops every cached answer.

## Stale mirrors

A mirror marks its answers `mirror.stale` once it has not synced for its limit (24 h by
default). Such answers are returned, with `mirror.stale` set, unless you build the client with
`accept_stale_mirror(false)`, which refuses them with `MirrorStale`.

## What each error means

| Error | Meaning |
|---|---|
| `InvalidQuery` | The query failed the local check, or the server answered 400. |
| `Unreachable` | No response (connection, timeout, TLS, a body over 1 MiB), and no cached answer to speak of. |
| `Unavailable` | The server answered 503, and no cached answer to speak of. |
| `Stale` | The registry could not answer, and the cached answer is past its lifetime. |
| `WrongInstance` | The answer names another instance than the pinned one. |
| `NotAMirror` | Mirror mode, and the answer has no `mirror` block. |
| `MirrorStale` | The mirror is stale and `accept_stale_mirror(false)` is set. |
| `ServerKeyNotPinned` | Server keys are pinned and the server's TLS key is not one of them. |
| `Protocol` | Bad JSON, a bad commit id, or an unexpected status, a redirect included: no redirect is followed. |

A key that is not registered is not an error: the answer is `Lookup::NotFound`, cached for
the lifetime the server gives it. An unknown status or key type is never valid.

## Calling the crate from async code

The client is blocking. From async code, run each call with `spawn_blocking`:

```rust,ignore
let c = client.clone(); // clones share one cache
let answer = tokio::task::spawn_blocking(move || c.key(&fingerprint)).await??;
```

## Testing your program

The `testing` feature exports `testing::FakeTransport`, which plays back canned answers, and
`testing::FakeClock`, which moves only when told, so your tests need no network:

```toml
[dev-dependencies]
sigillr-client = { version = "0.1", features = ["testing"] }
```

## Logging privacy

The crate logs nothing itself and sends only the queried fingerprint or user_id, with a
generic User-Agent. Its HTTP library, `ureq`, emits `log` records at debug level that can
include the lookup address. Keep that level off in production: a record of who checked whom
is personal data about your users.

## The semver promise

- **Covered:** every public item, the behaviour (never an answer past its lifetime, never a
  stale answer on failure, never the online service when a mirror is set, never an answer from
  another instance, unknown statuses never valid), and the `/v1` wire contract the client reads.
- **Not covered:** the wording of `Display`, `Debug` output, and the versions of `ureq` and
  `rustls`.
- Structs and enums are `#[non_exhaustive]`, so a new wire field or status is a minor release.
  Removing or renaming a public item, or reading `/v2`, is a breaking release: before 1.0 that
  is `0.x` to `0.(x+1)`, and the CHANGELOG names it. Depend on `sigillr-client = "0.x"`.

## Supported targets

Linux, macOS and Windows on x86_64 and aarch64: the TLS provider, graviola, builds on those two
architectures only.
