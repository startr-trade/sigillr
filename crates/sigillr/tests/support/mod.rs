//! The integration-test harness (FEAT-016 T9): [`TestServer`] runs the binary's `Service` and
//! `serve::run` on an ephemeral port over a temporary registry, PostgreSQL and a fixed clock;
//! [`TestCa`] is the committed test PKI; [`CertClient`] is an HTTPS client presenting one of its
//! certificates. Each test file uses only part of it.
#![allow(dead_code)]

pub mod ca;
pub mod client;
pub mod oidc;
pub mod public;
pub mod server;
pub mod sigstore;
pub mod transit;

pub use ca::TestCa;
#[allow(unused_imports)]
pub use client::CertClient;
#[allow(unused_imports)]
pub use public::PublicClient;
#[allow(unused_imports)]
pub use server::{Options, Setup, TestServer};

/// `body` with the acknowledgement of the current permanence notice added (FEAT-037), as a
/// client sends it to `POST /signup` after reading `GET /notice/permanence`.
pub fn with_ack(mut body: serde_json::Value) -> serde_json::Value {
    use sigillr_account::notice::{CURRENT, sha256_hex};
    body["notice_version"] = CURRENT.version.into();
    body["notice_sha256"] = sha256_hex(&CURRENT).into();
    body
}

/// Signs up with `body` (the acknowledgement added) and logs in again, which publishes the
/// provisional registration under `SIGILLR_PROVISIONAL_CONFIRM_AFTER=0s` (FTR-022). Returns the
/// sign-up's answer; the identity is in the registry and the index when it returns.
pub async fn sign_up_published(client: &CertClient, body: serde_json::Value) -> client::Answer {
    let res = client.post_json("/signup", with_ack(body)).await;
    if res.status == 201 {
        let me = client.get("/me").await;
        assert_eq!(
            me.status, 200,
            "the login after sign-up publishes: {}",
            me.body
        );
    }
    res
}
