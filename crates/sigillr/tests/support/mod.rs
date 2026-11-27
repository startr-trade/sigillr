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
pub mod transit;

pub use ca::TestCa;
#[allow(unused_imports)]
pub use client::CertClient;
#[allow(unused_imports)]
pub use public::PublicClient;
#[allow(unused_imports)]
pub use server::{Options, TestServer};
