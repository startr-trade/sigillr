//! The second factor (FEAT-032): TOTP enrolment shown once, recovery codes issued once and kept
//! only as Argon2id hashes, and one attempt counter with a lockout shared by every check.
//!
//! Recovery codes: 10 per identity. Each is a slot digit (`0`–`9`) followed by 15 random Crockford
//! base32 characters (75 bits), shown as `4K7Q-M2XZ-9TRP-WD3H`. The slot names the stored row, so
//! a check costs one hash. The stored value is the Argon2id PHC string of the 15 random characters
//! with a random 16-byte salt; the code itself is never stored or logged.

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// How many recovery codes an identity gets (Q-33).
pub const RECOVERY_CODES: usize = 10;

/// Random characters in a recovery code after its slot digit (75 bits).
pub const RECOVERY_CODE_RANDOM_CHARS: usize = 15;

/// Crockford base32: no `I`, `L`, `O` or `U`.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The Argon2id cost of a recovery-code hash (`SIGILLR_ARGON2_M_KIB`, `_T`, `_P`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryHashParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for RecoveryHashParams {
    /// `19456`, `2`, `1`: the OWASP minimum, a placeholder until `benches/recovery_hash.rs`
    /// picks the largest memory cost with one verify at p95 ≤ 100 ms on the production node class.
    fn default() -> Self {
        Self {
            m_kib: 19456,
            t: 2,
            p: 1,
        }
    }
}

impl RecoveryHashParams {
    fn argon2(&self) -> Argon2<'static> {
        let params =
            Params::new(self.m_kib, self.t, self.p, None).expect("the Argon2 parameters are valid");
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }
}

/// The Argon2id PHC string of `body` (a code's 15 random characters) with a random 16-byte salt.
fn hash_code_body(params: &RecoveryHashParams, body: &str) -> String {
    let salt_bytes = sigillr_pki::crypto::random_bytes::<16>();
    let salt = SaltString::encode_b64(&salt_bytes).expect("16 bytes make a valid salt");
    params
        .argon2()
        .hash_password(body.as_bytes(), &salt)
        .expect("Argon2id hashing does not fail with valid parameters")
        .to_string()
}

/// Whether `body` (15 canonical characters) matches the PHC string `phc`. The cost is read from
/// the PHC string, so codes hashed under earlier parameters still verify.
#[cfg_attr(not(test), allow(dead_code))] // until verify_recovery_code (T4)
pub(crate) fn verify_code_body(phc: &str, body: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(body.as_bytes(), &parsed)
        .is_ok()
}

/// `slot` and 15 random characters, grouped by four with hyphens: `4K7Q-M2XZ-9TRP-WD3H`.
fn display_code(slot: u8, body: &str) -> String {
    let mut all = String::with_capacity(1 + body.len());
    all.push(char::from(b'0' + slot));
    all.push_str(body);
    let mut out = String::with_capacity(all.len() + 3);
    for (i, c) in all.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    all.clear();
    out
}

/// 15 random Crockford base32 characters (each from 5 random bits).
fn random_body() -> Zeroizing<String> {
    let bytes = Zeroizing::new(sigillr_pki::crypto::random_bytes::<
        RECOVERY_CODE_RANDOM_CHARS,
    >());
    Zeroizing::new(
        bytes
            .iter()
            .map(|b| char::from(CROCKFORD[usize::from(b & 0x1f)]))
            .collect(),
    )
}

/// 10 fresh recovery codes with the default Argon2id cost: the codes to show once, and the
/// `(slot, PHC)` rows to store.
pub fn generate_recovery_codes() -> (Zeroizing<Vec<String>>, Vec<(i16, String)>) {
    generate_recovery_codes_with(&RecoveryHashParams::default())
}

/// [`generate_recovery_codes`] with an explicit Argon2id cost.
pub fn generate_recovery_codes_with(
    params: &RecoveryHashParams,
) -> (Zeroizing<Vec<String>>, Vec<(i16, String)>) {
    let mut codes = Zeroizing::new(Vec::with_capacity(RECOVERY_CODES));
    let mut rows = Vec::with_capacity(RECOVERY_CODES);
    for slot in 0..RECOVERY_CODES as u8 {
        let body = random_body();
        rows.push((i16::from(slot), hash_code_body(params, &body)));
        codes.push(display_code(slot, &body));
    }
    (codes, rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shown code's 15 random characters (slot and hyphens dropped).
    fn body_of(code: &str) -> String {
        code.chars().filter(|c| *c != '-').skip(1).collect()
    }

    #[test]
    fn recovery_codes_slow_hashed() {
        let (codes, rows) = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert_eq!(rows.len(), RECOVERY_CODES);
        for (i, (code, (slot, phc))) in codes.iter().zip(rows.iter()).enumerate() {
            assert_eq!(usize::try_from(*slot).unwrap(), i);
            assert_eq!(code.len(), 19, "{code}");
            assert!(code.starts_with(char::from(b'0' + i as u8)));
            let body = body_of(code);
            assert_eq!(body.len(), RECOVERY_CODE_RANDOM_CHARS);
            assert!(body.bytes().all(|b| CROCKFORD.contains(&b)));
            assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
            assert!(!phc.contains(&body), "the hash does not hold its code");
            assert!(!phc.contains(code.as_str()));
            assert!(
                verify_code_body(phc, &body),
                "a code verifies against its own hash"
            );
        }
        // And not against another's.
        for (i, code) in codes.iter().enumerate() {
            let other = &rows[(i + 1) % RECOVERY_CODES].1;
            assert!(!verify_code_body(other, &body_of(code)));
        }
        // Salts differ, so equal bodies would still hash differently.
        let p = RecoveryHashParams::default();
        assert_ne!(
            hash_code_body(&p, "AAAAAAAAAAAAAAA"),
            hash_code_body(&p, "AAAAAAAAAAAAAAA")
        );
    }

    #[test]
    fn recovery_code_display_groups_by_four() {
        assert_eq!(display_code(4, "K7QM2XZ9TRPWD3H"), "4K7Q-M2XZ-9TRP-WD3H");
    }
}
