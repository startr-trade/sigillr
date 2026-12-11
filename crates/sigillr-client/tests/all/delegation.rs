//! FTR-028: a verifier accepts work signed by an agent or a member on someone's behalf.
//! Keys come from fixed seeds; the registry is `FakeTransport`, the clock `FakeClock`
//! (1000 s after the Unix epoch).
#![cfg(feature = "delegation")]

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sigillr_client::delegation::NAMESPACE;
use sigillr_client::testing::{FakeClock, FakeTransport};
use sigillr_client::{
    Accepted, Client, DelegationError, Envelope, Error, HttpResponse, KeyStatus, OnBehalf, Policy,
    TransportError, TransportErrorKind,
};
use ssh_key::private::Ed25519Keypair;
use ssh_key::rand_core::{TryCryptoRng, TryRng};
use ssh_key::sha2::{Digest, Sha256};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const INSTANCE: &str = "https://sigillr.example.org";
const AUDIENCE: &str = "verifier:test";
const COMMIT: &str = "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a";
const WORK: &[u8] = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nthe delegate's work\n";

/// A deterministic generator (SHA-256 in counter mode over a seed), for keys that need one.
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

fn ed25519(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn p256(seed: u8) -> PrivateKey {
    let mut rng = SeededRng {
        seed: [seed; 32],
        counter: 0,
    };
    PrivateKey::random(
        &mut rng,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    )
    .unwrap()
}

/// The registry fingerprint, computed as the registry does.
fn fp(key: &PrivateKey) -> String {
    let blob = ssh_key::encoding::Encode::encode_vec(key.public_key().key_data()).unwrap();
    sigillr_model::Fingerprint::of_ssh_blob(&blob).to_string()
}

/// The comment-free OpenSSH line of `key`'s public half.
fn line(key: &PrivateKey) -> String {
    PublicKey::new(key.public_key().key_data().clone(), "")
        .to_openssh()
        .unwrap()
}

fn at(secs: i64) -> String {
    (OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(secs))
        .format(&Rfc3339)
        .unwrap()
}

/// A statement by `delegator_key` for `delegator`, to `delegate`, from `nb` to `na` seconds
/// after the epoch.
fn statement(
    delegator: &str,
    delegator_key: &PrivateKey,
    delegate: &PrivateKey,
    nb: i64,
    na: i64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1, "id": "d-1",
        "delegator": {"user_id": delegator, "key": fp(delegator_key)},
        "delegate": {"key": line(delegate)},
        "purpose": "push to the site", "audience": AUDIENCE,
        "not_before": at(nb), "not_after": at(na),
    }))
    .unwrap()
}

fn sign_statement(key: &PrivateKey, bytes: &[u8]) -> String {
    sign_work(key, NAMESPACE, bytes)
}

fn sign_work(key: &PrivateKey, ns: &str, bytes: &[u8]) -> String {
    key.sign(ns, HashAlg::Sha512, bytes)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
}

/// A key answer in the server's shape: an SSH signing key of `user_id`.
fn key_answer(
    fp: &str,
    user_id: &str,
    kind: &str,
    key_status: &str,
    identity_status: &str,
    memberships: Value,
) -> Value {
    json!({
        "fingerprint": fp, "key_type": "ssh", "algorithm": "ssh-ed25519", "usage": "signing",
        "status": key_status, "not_before": at(0), "not_after": null, "revoked": null,
        "issuer": "self-signed", "user_id": user_id,
        "identity": {"user_id": user_id, "kind": kind, "pseudonym": null,
                     "proofing": "self-asserted", "status": identity_status,
                     "pending_recovery": null},
        "registry_commit": COMMIT, "checked_at": at(990), "cache_max_age": 60,
        "instance": INSTANCE, "memberships": memberships,
    })
}

fn identity_answer(user_id: &str, kind: &str, status: &str) -> Value {
    json!({
        "identity": {"user_id": user_id, "kind": kind, "pseudonym": null,
                     "proofing": "self-asserted", "status": status, "pending_recovery": null},
        "keys": [], "instance": INSTANCE, "registry_commit": COMMIT, "checked_at": at(990),
        "cache_max_age": 60, "memberships": [],
    })
}

fn membership(org: &str, admin: bool) -> Value {
    json!({"org_user_id": org, "org_pseudonym": org, "since": at(0), "admin": admin})
}

fn ok(v: Value) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse::new(
        200,
        vec![("Cache-Control".into(), "public, max-age=60".into())],
        serde_json::to_vec(&v).unwrap(),
    ))
}

fn not_found(code: &str) -> Result<HttpResponse, TransportError> {
    let body = json!({"type": "about:blank", "title": "Not Found", "status": 404,
        "detail": "not registered", "code": code, "cache_max_age": 30,
        "registry_commit": COMMIT});
    Ok(HttpResponse::new(
        404,
        vec![],
        serde_json::to_vec(&body).unwrap(),
    ))
}

struct Fixture {
    transport: Arc<FakeTransport>,
    clock: Arc<FakeClock>,
    client: Client,
}

fn fixture() -> Fixture {
    let transport = FakeTransport::new();
    let clock = FakeClock::new();
    let client = Client::builder(INSTANCE)
        .transport(transport.clone())
        .clock(clock.clone())
        .build()
        .unwrap();
    Fixture {
        transport,
        clock,
        client,
    }
}

/// A person's delegation: `delegator` signs a 1 h window around the clock's 1000 s for `agent`,
/// and `agent` signs `WORK` in `git`.
fn person_delegation(delegator: &PrivateKey, agent: &PrivateKey) -> (Envelope, String) {
    let bytes = statement("alice", delegator, agent, 500, 4100);
    let sig = sign_statement(delegator, &bytes);
    (Envelope::new(bytes, sig), sign_work(agent, "git", WORK))
}

fn verify(f: &Fixture, env: &Envelope, work_sig: &str) -> Result<Accepted, DelegationError> {
    f.client
        .verify_delegation(env, WORK, work_sig, &Policy::new(AUDIENCE))
}

// R-1

#[test]
fn delegation_valid_accepted() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    let a = verify(&f, &env, &work_sig).unwrap();
    assert_eq!(a.on_behalf, OnBehalf::Person);
    assert_eq!(a.delegator, "alice");
    assert_eq!(a.id, "d-1");
    assert_eq!(a.delegate_fingerprint, fp(&agent));
    assert_eq!(a.delegate_user_id, None);
    assert_eq!(a.registry_commits, vec![COMMIT.to_owned()]);
    assert_eq!(
        a.checked_at,
        OffsetDateTime::UNIX_EPOCH + Duration::from_secs(1000)
    );
    assert_eq!(f.transport.calls(), 1);
    assert!(f.transport.urls()[0].contains(&fp(&alice)));
}

#[test]
fn delegation_expired_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 100, 1000);
    let env = Envelope::new(bytes.clone(), sign_statement(&alice, &bytes));
    let r = verify(&f, &env, &sign_work(&agent, "git", WORK));
    assert!(matches!(r, Err(DelegationError::Expired { .. })), "{r:?}");
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_revoked_key_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let mut answer = key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    );
    answer["revoked"] = json!({"at": at(900), "by": "user", "reason": "user"});
    f.transport.push(ok(answer));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegatorKeyNotValid(KeyStatus::Revoked))
    );
}

#[test]
fn delegation_tampered_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 500, 4100);
    let sig = sign_statement(&alice, &bytes);
    let tampered = String::from_utf8(bytes)
        .unwrap()
        .replace("push to the site", "push to the sitf")
        .into_bytes();
    let env = Envelope::new(tampered, sig);
    assert_eq!(
        verify(&f, &env, &sign_work(&agent, "git", WORK)),
        Err(DelegationError::StatementSignatureInvalid)
    );
    assert_eq!(f.transport.calls(), 0);
}

// R-1, supporting

#[test]
fn delegation_not_yet_valid_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 1001, 2000);
    let env = Envelope::new(bytes.clone(), sign_statement(&alice, &bytes));
    let r = verify(&f, &env, &sign_work(&agent, "git", WORK));
    assert!(
        matches!(r, Err(DelegationError::NotYetValid { .. })),
        "{r:?}"
    );
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_wrong_audience_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let (env, work_sig) = person_delegation(&alice, &agent);
    let r = f
        .client
        .verify_delegation(&env, WORK, &work_sig, &Policy::new("verifier:other"));
    assert_eq!(r, Err(DelegationError::WrongAudience));
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_wrong_delegate_key_refused() {
    let f = fixture();
    let (alice, agent, other) = (ed25519(1), ed25519(2), ed25519(3));
    let (env, _) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &sign_work(&other, "git", WORK)),
        Err(DelegationError::WorkNotByDelegate)
    );
    // The right key over other bytes does not verify.
    let r = f.client.verify_delegation(
        &env,
        b"other work",
        &sign_work(&agent, "git", WORK),
        &Policy::new(AUDIENCE),
    );
    assert_eq!(r, Err(DelegationError::WorkSignatureInvalid));
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_fingerprint_mismatch_refused() {
    let f = fixture();
    let (alice, mallory, agent) = (ed25519(1), ed25519(4), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 500, 4100);
    let env = Envelope::new(bytes.clone(), sign_statement(&mallory, &bytes));
    assert_eq!(
        verify(&f, &env, &sign_work(&agent, "git", WORK)),
        Err(DelegationError::DelegatorKeyMismatch)
    );
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_unknown_key_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(not_found("key_not_found"));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::UnknownDelegatorKey)
    );
}

#[test]
fn delegation_disabled_identity_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "disabled",
        json!([]),
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegatorIdentityNotActive(
            sigillr_client::IdentityStatus::Disabled
        ))
    );
}

#[test]
fn delegation_disabling_identity_accepted() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "disabling",
        json!([]),
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig).unwrap().on_behalf,
        OnBehalf::Person
    );
}

#[test]
fn delegation_login_key_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let mut answer = key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    );
    answer["usage"] = "login".into();
    f.transport.push(ok(answer));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegatorKeyNotAllowed)
    );
}

#[test]
fn delegation_statement_wrong_namespace_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 500, 4100);
    let env = Envelope::new(bytes.clone(), sign_work(&alice, "git", &bytes));
    assert_eq!(
        verify(&f, &env, &sign_work(&agent, "git", WORK)),
        Err(DelegationError::StatementSignatureInvalid)
    );
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_work_namespace_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let (env, _) = person_delegation(&alice, &agent);
    for ns in [NAMESPACE, "sigillr-op", "sigillr"] {
        let work_sig = sign_work(&agent, ns, WORK);
        let r = f.client.verify_delegation(
            &env,
            WORK,
            &work_sig,
            &Policy::new(AUDIENCE).work_namespace(ns),
        );
        assert_eq!(
            r,
            Err(DelegationError::WorkNamespaceNotAllowed {
                namespace: ns.to_owned()
            })
        );
    }
    // Work signed in another namespace than the policy's.
    assert_eq!(
        verify(&f, &env, &sign_work(&agent, "file", WORK)),
        Err(DelegationError::WorkSignatureInvalid)
    );
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_unreachable_registry_is_not_a_verdict() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(Err(TransportError::new(
        TransportErrorKind::Connect,
        "connection refused",
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    let e = verify(&f, &env, &work_sig).unwrap_err();
    assert!(
        matches!(e, DelegationError::Lookup(Error::Unreachable { .. })),
        "{e:?}"
    );
    assert!(!e.is_refusal());
    assert!(DelegationError::WrongAudience.is_refusal());
}

#[test]
fn delegation_p256_delegator_accepted() {
    let f = fixture();
    let (alice, agent) = (p256(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig).unwrap().on_behalf,
        OnBehalf::Person
    );
    // A P-256 delegate works as well.
    let f = fixture();
    let agent = p256(2);
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let (env, work_sig) = person_delegation(&alice, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig).unwrap().delegate_fingerprint,
        fp(&agent)
    );
}

// R-3

#[test]
fn delegation_window_over_cap_refused() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    let bytes = statement("alice", &alice, &agent, 500, 500 + 24 * 3600 + 1);
    let env = Envelope::new(bytes.clone(), sign_statement(&alice, &bytes));
    assert_eq!(
        verify(&f, &env, &sign_work(&agent, "git", WORK)),
        Err(DelegationError::WindowOverCap {
            window: Duration::from_secs(24 * 3600 + 1),
            cap: Duration::from_secs(24 * 3600),
        })
    );
    assert_eq!(f.transport.calls(), 0);
}

#[test]
fn delegation_window_at_cap_accepted() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let bytes = statement("alice", &alice, &agent, 500, 500 + 24 * 3600);
    let env = Envelope::new(bytes.clone(), sign_statement(&alice, &bytes));
    assert!(verify(&f, &env, &sign_work(&agent, "git", WORK)).is_ok());
}

#[test]
fn delegation_window_cap_configurable() {
    let f = fixture();
    let (alice, agent) = (ed25519(1), ed25519(2));
    f.transport.push(ok(key_answer(
        &fp(&alice),
        "alice",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let bytes = statement("alice", &alice, &agent, 500, 500 + 2 * 3600);
    let env = Envelope::new(bytes.clone(), sign_statement(&alice, &bytes));
    let work_sig = sign_work(&agent, "git", WORK);
    let one_hour = Policy::new(AUDIENCE).max_window(Duration::from_secs(3600));
    assert!(matches!(
        f.client.verify_delegation(&env, WORK, &work_sig, &one_hour),
        Err(DelegationError::WindowOverCap { .. })
    ));
    assert_eq!(f.transport.calls(), 0);
    assert!(verify(&f, &env, &work_sig).is_ok());
    // The clock decides, never a time the delegate supplies.
    f.clock.advance(Duration::from_secs(2 * 3600));
    assert!(matches!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::Expired { .. })
    ));
}

// R-2

/// An organisation's delegation: `signer` signs for `org`, and `member` signs `WORK` in `git`.
fn org_delegation(org: &str, signer: &PrivateKey, member: &PrivateKey) -> (Envelope, String) {
    let bytes = statement(org, signer, member, 500, 4100);
    let sig = sign_statement(signer, &bytes);
    (Envelope::new(bytes, sig), sign_work(member, "git", WORK))
}

/// Bob's key, an admin (or not) of acme.
fn admin_answer(bob: &PrivateKey, admin: bool) -> Value {
    key_answer(
        &fp(bob),
        "bob",
        "person",
        "active",
        "active",
        json!([membership("acme", admin)]),
    )
}

/// Carol's key, listing `memberships`.
fn member_answer(carol: &PrivateKey, memberships: Value) -> Value {
    key_answer(
        &fp(carol),
        "carol",
        "person",
        "active",
        "active",
        memberships,
    )
}

#[test]
fn org_delegation_by_admin_to_member_accepted() {
    let f = fixture();
    let (bob, carol) = (ed25519(10), ed25519(11));
    f.transport.push(ok(admin_answer(&bob, true)));
    f.transport
        .push(ok(identity_answer("acme", "organisation", "active")));
    f.transport.push(ok(member_answer(
        &carol,
        json!([membership("acme", false)]),
    )));
    let (env, work_sig) = org_delegation("ACME", &bob, &carol);
    let a = verify(&f, &env, &work_sig).unwrap();
    assert_eq!(a.on_behalf, OnBehalf::OrganisationByAdmin);
    assert_eq!(a.delegator, "acme");
    assert_eq!(a.delegate_user_id.as_deref(), Some("carol"));
    assert_eq!(a.delegate_fingerprint, fp(&carol));
    assert_eq!(a.registry_commits.len(), 3);
    assert_eq!(f.transport.calls(), 3);
    let urls = f.transport.urls();
    assert!(urls[0].contains(&fp(&bob)));
    assert!(urls[1].contains("/v1/identities/"));
    assert!(urls[2].contains(&fp(&carol)));
}

#[test]
fn org_delegation_to_non_member_refused() {
    let f = fixture();
    let (bob, carol) = (ed25519(10), ed25519(11));
    f.transport.push(ok(admin_answer(&bob, true)));
    f.transport
        .push(ok(identity_answer("acme", "organisation", "active")));
    f.transport.push(ok(member_answer(
        &carol,
        json!([membership("other-org", false)]),
    )));
    let (env, work_sig) = org_delegation("acme", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegateNotMember)
    );

    // An unregistered delegate key.
    let f = fixture();
    let agent = ed25519(12);
    f.transport.push(ok(admin_answer(&bob, true)));
    f.transport
        .push(ok(identity_answer("acme", "organisation", "active")));
    f.transport.push(not_found("key_not_found"));
    let (env, work_sig) = org_delegation("acme", &bob, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegateNotMember)
    );
}

#[test]
fn org_delegation_by_non_admin_refused() {
    let f = fixture();
    let (bob, carol) = (ed25519(10), ed25519(11));
    f.transport.push(ok(admin_answer(&bob, false)));
    let (env, work_sig) = org_delegation("acme", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::NotOnBehalfOf)
    );
    assert_eq!(f.transport.calls(), 1);

    // A person naming another person.
    let f = fixture();
    f.transport.push(ok(key_answer(
        &fp(&bob),
        "bob",
        "person",
        "active",
        "active",
        json!([]),
    )));
    let (env, work_sig) = org_delegation("alice", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::NotOnBehalfOf)
    );
}

// R-2, supporting

#[test]
fn org_delegation_by_org_key_to_member_accepted() {
    let f = fixture();
    let (acme, carol) = (ed25519(20), ed25519(11));
    f.transport.push(ok(key_answer(
        &fp(&acme),
        "acme",
        "organisation",
        "active",
        "active",
        json!([]),
    )));
    f.transport.push(ok(member_answer(
        &carol,
        json!([membership("acme", false)]),
    )));
    let (env, work_sig) = org_delegation("acme", &acme, &carol);
    let a = verify(&f, &env, &work_sig).unwrap();
    assert_eq!(a.on_behalf, OnBehalf::Organisation);
    assert_eq!(a.delegator, "acme");
    assert_eq!(a.delegate_user_id.as_deref(), Some("carol"));
    assert_eq!(f.transport.calls(), 2);
}

#[test]
fn org_delegation_by_org_key_to_agent_refused() {
    let f = fixture();
    let (acme, agent) = (ed25519(20), ed25519(12));
    f.transport.push(ok(key_answer(
        &fp(&acme),
        "acme",
        "organisation",
        "active",
        "active",
        json!([]),
    )));
    f.transport.push(not_found("key_not_found"));
    let (env, work_sig) = org_delegation("acme", &acme, &agent);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegateNotMember)
    );
    assert_eq!(f.transport.calls(), 2);
}

#[test]
fn org_delegation_org_not_active_refused() {
    let f = fixture();
    let (bob, carol) = (ed25519(10), ed25519(11));
    f.transport.push(ok(admin_answer(&bob, true)));
    f.transport
        .push(ok(identity_answer("acme", "organisation", "disabled")));
    let (env, work_sig) = org_delegation("acme", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegatorIdentityNotActive(
            sigillr_client::IdentityStatus::Disabled
        ))
    );
    assert_eq!(f.transport.calls(), 2);

    // The organisation's own key, its identity disabled.
    let f = fixture();
    let acme = ed25519(20);
    f.transport.push(ok(key_answer(
        &fp(&acme),
        "acme",
        "organisation",
        "active",
        "disabled",
        json!([]),
    )));
    let (env, work_sig) = org_delegation("acme", &acme, &carol);
    assert!(matches!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegatorIdentityNotActive(_))
    ));

    // A member whose own key is revoked.
    let f = fixture();
    f.transport.push(ok(admin_answer(&bob, true)));
    f.transport
        .push(ok(identity_answer("acme", "organisation", "active")));
    let mut member = member_answer(&carol, json!([membership("acme", false)]));
    member["revoked"] = json!({"at": at(900), "by": "user", "reason": "user"});
    f.transport.push(ok(member));
    let (env, work_sig) = org_delegation("acme", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::DelegateKeyNotValid(KeyStatus::Revoked))
    );
}

#[test]
fn org_delegation_named_person_refused() {
    let f = fixture();
    let (bob, carol) = (ed25519(10), ed25519(11));
    f.transport.push(ok(key_answer(
        &fp(&bob),
        "bob",
        "person",
        "active",
        "active",
        json!([membership("dave", true)]),
    )));
    f.transport
        .push(ok(identity_answer("dave", "person", "active")));
    let (env, work_sig) = org_delegation("dave", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::NotAnOrganisation)
    );

    // A user_id the registry does not hold.
    let f = fixture();
    f.transport.push(ok(key_answer(
        &fp(&bob),
        "bob",
        "person",
        "active",
        "active",
        json!([membership("dave", true)]),
    )));
    f.transport.push(not_found("identity_not_found"));
    let (env, work_sig) = org_delegation("dave", &bob, &carol);
    assert_eq!(
        verify(&f, &env, &work_sig),
        Err(DelegationError::NotAnOrganisation)
    );
}

// Docs

/// The guide's example statement is the built form (R-1 support).
#[test]
fn guide_statement_example_parses() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/delegation.md");
    let bytes = std::fs::read(path).expect("docs/guide/delegation.md");
    let text = String::from_utf8(bytes).expect("UTF-8");
    let block: String = text
        .lines()
        .skip_while(|l| l.trim() != "```json")
        .skip(1)
        .take_while(|l| l.trim() != "```")
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!block.is_empty(), "the page has a JSON block");
    let s = sigillr_client::Statement::parse(block.as_bytes()).expect("the example parses");
    assert_eq!(s.delegator_user_id, "alice");
    assert_eq!(s.not_after - s.not_before, time::Duration::hours(8));
}
