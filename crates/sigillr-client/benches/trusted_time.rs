//! The trusted-time checks' cost (FTR-036 R-15). Budgets on the instance's ARM nodes, p95: an
//! RFC 3161 token at most 2 ms; a Sigstore bundle (promise, inclusion proof, checkpoint) at most
//! 3 ms; a forge statement's signature check (offline part, its key lookup a cache hit) at most
//! 1 ms; `member_at_spans` over 1,000 spans at most 50 µs.
//!
//! The fixtures are those of `tests/all/trusted_time.rs`; the bundle's proof is the fixture's (a
//! 5-leaf tree), shorter than the budget's 40 hashes. Written in T13; measured once at the
//! release's consolidation. Compile under `heavy`, run outside it:
//! `nice -n 19 timeout 30m cargo bench -p sigillr-client --features trusted-time,testing --bench trusted_time`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;
use sigillr_client::testing::{FakeClock, FakeTransport};
use sigillr_client::trusted_time::FORGE_NAMESPACE;
use sigillr_client::{
    Client, HttpResponse, MembershipSpans, TimeAnchors, TrustedTime, member_at_spans,
};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};

const INSTANCE: &str = "https://sigillr.example.org";
const SUBJECT: &[u8] = include_bytes!("../tests/all/fixtures/trusted-time/subject.bin");
const ROOT: &[u8] = include_bytes!("../tests/all/fixtures/trusted-time/tsa-root.pem");
const TOKEN: &[u8] = include_bytes!("../tests/all/fixtures/trusted-time/good.tsr");
const BUNDLE: &[u8] = include_bytes!("../tests/all/fixtures/trusted-time/bundle-v1.json");
const LOG: &[u8] = include_bytes!("../tests/all/fixtures/trusted-time/rekor-log.pem");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn trusted_time_verify_bench(c: &mut Criterion) {
    let tsa = TimeAnchors::new().with_tsa_roots_pem(ROOT).expect("root");
    let log = TimeAnchors::new().with_log_key_pem(LOG).expect("log key");
    let mut group = c.benchmark_group("trusted_time_verify_bench");
    group.bench_function("rfc3161", |b| {
        b.iter(|| black_box(TrustedTime::from_rfc3161(TOKEN, SUBJECT, &tsa).expect("ok")))
    });
    group.bench_function("sigstore_bundle_rekor_v1", |b| {
        b.iter(|| black_box(TrustedTime::from_sigstore_bundle(BUNDLE, SUBJECT, &log).expect("ok")))
    });

    // A forge statement, its key answer cached after the first call.
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
    let blob = ssh_key::encoding::Encode::encode_vec(key.public_key().key_data()).unwrap();
    let fp = sigillr_model::Fingerprint::of_ssh_blob(&blob).to_string();
    let line = PublicKey::new(key.public_key().key_data().clone(), "")
        .to_openssh()
        .unwrap();
    let digest: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(SUBJECT).into()
    };
    let statement = serde_json::to_vec(&json!({
        "v": 1, "org": "acme", "key": fp, "forge": "https://git.example.org",
        "repo": "acme/site", "ref": "refs/heads/main", "event": "push",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "object_sha256": hex(&digest), "at": "2026-11-20T10:00:00Z",
    }))
    .unwrap();
    let signature = key
        .sign(FORGE_NAMESPACE, HashAlg::Sha512, &statement)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    let answer = json!({
        "fingerprint": fp, "key_type": "ssh", "algorithm": "ssh-ed25519", "usage": "signing",
        "status": "active", "not_before": "2026-01-01T00:00:00Z", "not_after": null,
        "revoked": null, "issuer": "self-signed", "public_key": line, "user_id": "acme",
        "identity": {"user_id": "acme", "kind": "organisation", "pseudonym": null,
                     "proofing": "self-asserted", "status": "active", "pending_recovery": null},
        "registry_commit": "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a",
        "checked_at": "2026-12-01T00:00:00Z", "cache_max_age": 3600, "instance": INSTANCE,
        "memberships": [], "forge_attestation": true,
    });
    let t = FakeTransport::new();
    t.push(Ok(HttpResponse::new(
        200,
        vec![],
        serde_json::to_vec(&answer).unwrap(),
    )));
    let client = Client::builder(INSTANCE)
        .transport(t)
        .clock(FakeClock::new())
        .max_lifetime(std::time::Duration::from_secs(3600))
        .build()
        .unwrap();
    group.bench_function("forge_statement_cached_key", |b| {
        b.iter(|| {
            black_box(
                client
                    .trusted_time_from_forge(&statement, &signature, SUBJECT)
                    .expect("ok"),
            )
        })
    });

    // member_at_spans over 1,000 spans.
    let spans: Vec<serde_json::Value> = (0..1000)
        .map(|i| {
            let from = 1_700_000_000_i64 + i * 86_400;
            let at = |s: i64| {
                time::OffsetDateTime::from_unix_timestamp(s)
                    .unwrap()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            };
            json!({"from": at(from), "to": at(from + 43_200), "how": "removed",
                   "reason": "removed", "vouched_until": at(from + 43_200)})
        })
        .rev()
        .collect();
    let s: MembershipSpans = serde_json::from_value(json!({
        "org_user_id": "acme", "org_status": "active", "user_id": "alice", "current": null,
        "spans": spans, "truncated": false,
        "registry_commit": "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a",
        "checked_at": "2026-12-01T00:00:00Z", "cache_max_age": 60, "instance": INSTANCE
    }))
    .unwrap();
    let time = TrustedTime::from_rfc3161(TOKEN, SUBJECT, &tsa).expect("ok");
    group.bench_function("member_at_spans_1000", |b| {
        b.iter(|| black_box(member_at_spans(&s, &time)))
    });
    group.finish();
}

criterion_group!(benches, trusted_time_verify_bench);
criterion_main!(benches);
