//! The delegation check's cost (FTR-028). Budgets, for Ed25519 or P-256 keys: the offline
//! checks (parse, cap, audience, window, two signature verifications) p95 at most 1 ms; a full
//! check whose lookups are cache hits p95 at most 1.2 ms. RSA-3072 is measured and reported,
//! not budgeted.
//!
//! The offline benches end at the first lookup, which the fake transport fails at once, so
//! they measure the offline checks and one failed fake request. Keys come from fixed seeds.
//!
//! Written and compiled in T5; measured once at the release's consolidation. Compile under
//! `heavy`, run outside it:
//! `nice -n 19 timeout 30m cargo bench -p sigillr-client --features delegation --bench delegation`.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::{Value, json};
use sigillr_client::delegation::NAMESPACE;
use sigillr_client::testing::{FakeClock, FakeTransport};
use sigillr_client::{
    Client, DelegationError, Envelope, HttpResponse, Policy, TransportError, TransportErrorKind,
};
use ssh_key::private::{Ed25519Keypair, RsaKeypair};
use ssh_key::rand_core::{TryCryptoRng, TryRng};
use ssh_key::sha2::{Digest, Sha256};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const INSTANCE: &str = "https://sigillr.example.org";
const AUDIENCE: &str = "verifier:bench";
const COMMIT: &str = "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a";
const WORK: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nthe delegate's work\n";

/// SHA-256 in counter mode over a seed: a deterministic generator for the benchmark's keys.
struct SeededRng {
    seed: [u8; 32],
    counter: u64,
}

impl TryRng for SeededRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            let block = Sha256::new()
                .chain_update(self.seed)
                .chain_update(self.counter.to_le_bytes())
                .finalize();
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededRng {}

fn rng(seed: u8) -> SeededRng {
    SeededRng {
        seed: [seed; 32],
        counter: 0,
    }
}

fn ed25519(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn p256(seed: u8) -> PrivateKey {
    let curve = EcdsaCurve::NistP256;
    PrivateKey::random(&mut rng(seed), Algorithm::Ecdsa { curve }).expect("p256 key")
}

fn rsa3072(seed: u8) -> PrivateKey {
    PrivateKey::from(RsaKeypair::random(&mut rng(seed), 3072).expect("rsa key"))
}

fn fp(key: &PrivateKey) -> String {
    let digest = Sha256::digest(
        ssh_key::encoding::Encode::encode_vec(key.public_key().key_data()).expect("blob"),
    );
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("ssh:{hex}")
}

fn at(secs: i64) -> String {
    (OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(secs))
        .format(&Rfc3339)
        .expect("time")
}

fn sign(key: &PrivateKey, ns: &str, msg: &[u8]) -> String {
    key.sign(ns, HashAlg::Sha512, msg)
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("armour")
}

/// A statement by `signer` for `delegator`, to `delegate`, and the delegate's work signature.
fn delegation(delegator: &str, signer: &PrivateKey, delegate: &PrivateKey) -> (Envelope, String) {
    let line = PublicKey::new(delegate.public_key().key_data().clone(), "")
        .to_openssh()
        .expect("line");
    let statement = serde_json::to_vec(&json!({
        "v": 1, "id": "bench-1",
        "delegator": {"user_id": delegator, "key": fp(signer)},
        "delegate": {"key": line},
        "purpose": "benchmark", "audience": AUDIENCE,
        "not_before": at(500), "not_after": at(4100),
    }))
    .expect("statement");
    let sig = sign(signer, NAMESPACE, &statement);
    (Envelope::new(statement, sig), sign(delegate, "git", WORK))
}

fn key_answer(key: &PrivateKey, user_id: &str, kind: &str, memberships: Value) -> Value {
    json!({
        "fingerprint": fp(key), "key_type": "ssh", "usage": "signing", "status": "active",
        "not_before": at(0), "not_after": null, "revoked": null, "issuer": "self-signed",
        "user_id": user_id,
        "identity": {"user_id": user_id, "kind": kind, "pseudonym": null,
                     "proofing": "self-asserted", "status": "active", "pending_recovery": null},
        "registry_commit": COMMIT, "checked_at": at(990), "cache_max_age": 3600,
        "instance": INSTANCE, "memberships": memberships,
    })
}

fn ok(v: &Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse::new(
        200,
        vec![],
        serde_json::to_vec(v).expect("json"),
    ))
}

fn client(transport: &Arc<FakeTransport>) -> Client {
    Client::builder(INSTANCE)
        .transport(transport.clone())
        .clock(FakeClock::new())
        .build()
        .expect("client")
}

fn offline(c: &mut Criterion, name: &str, delegator: &PrivateKey, delegate: &PrivateKey) {
    let transport = FakeTransport::new();
    transport.push(Err(TransportError::new(
        TransportErrorKind::Connect,
        "no network in the benchmark",
    )));
    let client = client(&transport);
    let (env, work_sig) = delegation("alice", delegator, delegate);
    let policy = Policy::new(AUDIENCE);
    let r = client.verify_delegation(&env, WORK, &work_sig, &policy);
    assert!(matches!(r, Err(DelegationError::Lookup(_))), "{r:?}");
    c.bench_function(name, |b| {
        b.iter(|| {
            black_box(client.verify_delegation(
                black_box(&env),
                black_box(WORK),
                black_box(&work_sig),
                &policy,
            ))
        })
    });
}

fn offline_ed25519(c: &mut Criterion) {
    offline(c, "offline_ed25519", &ed25519(1), &ed25519(2));
}

fn offline_p256(c: &mut Criterion) {
    offline(c, "offline_p256", &p256(1), &p256(2));
}

fn offline_rsa3072(c: &mut Criterion) {
    offline(c, "offline_rsa3072", &rsa3072(1), &rsa3072(2));
}

fn full_cached_person(c: &mut Criterion) {
    let (alice, agent) = (ed25519(1), ed25519(2));
    let transport = FakeTransport::new();
    transport.push(ok(&key_answer(&alice, "alice", "person", json!([]))));
    let client = client(&transport);
    let (env, work_sig) = delegation("alice", &alice, &agent);
    let policy = Policy::new(AUDIENCE);
    client
        .verify_delegation(&env, WORK, &work_sig, &policy)
        .expect("accepted");
    let before = transport.calls();
    c.bench_function("full_cached_person", |b| {
        b.iter(|| {
            black_box(
                client
                    .verify_delegation(black_box(&env), WORK, &work_sig, &policy)
                    .expect("accepted"),
            )
        })
    });
    assert_eq!(transport.calls(), before, "every lookup was a cache hit");
}

fn full_cached_admin(c: &mut Criterion) {
    let (bob, carol) = (ed25519(10), ed25519(11));
    let transport = FakeTransport::new();
    let membership = |admin: bool| json!([{"org_user_id": "acme", "org_pseudonym": "acme", "since": at(0), "admin": admin}]);
    transport.push(ok(&key_answer(&bob, "bob", "person", membership(true))));
    transport.push(ok(&json!({
        "identity": {"user_id": "acme", "kind": "organisation", "pseudonym": null,
                     "proofing": "self-asserted", "status": "active", "pending_recovery": null},
        "keys": [], "instance": INSTANCE, "registry_commit": COMMIT, "checked_at": at(990),
        "cache_max_age": 3600, "memberships": [],
    })));
    transport.push(ok(&key_answer(
        &carol,
        "carol",
        "person",
        membership(false),
    )));
    let client = client(&transport);
    let (env, work_sig) = delegation("acme", &bob, &carol);
    let policy = Policy::new(AUDIENCE);
    client
        .verify_delegation(&env, WORK, &work_sig, &policy)
        .expect("accepted");
    let before = transport.calls();
    c.bench_function("full_cached_admin", |b| {
        b.iter(|| {
            black_box(
                client
                    .verify_delegation(black_box(&env), WORK, &work_sig, &policy)
                    .expect("accepted"),
            )
        })
    });
    assert_eq!(transport.calls(), before, "every lookup was a cache hit");
}

criterion_group!(
    benches,
    offline_ed25519,
    offline_p256,
    offline_rsa3072,
    full_cached_person,
    full_cached_admin
);
criterion_main!(benches);
