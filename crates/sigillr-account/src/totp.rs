//! RFC 4226 (HOTP) and RFC 6238 (TOTP) primitives for the second factor (FEAT-032).
//!
//! SHA-1, 6 digits, a 30 s step, one step either side, a 160-bit secret: the parameters every
//! common authenticator app accepts. Replay is refused by the caller, which accepts each step
//! once per identity (`second_factor.totp_last_step`).

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sigillr_model::UserId;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// The step length in seconds.
pub const STEP_SECONDS: i64 = 30;

/// The number of digits of a code.
pub const DIGITS: u32 = 6;

/// HOTP of `secret` at `counter` with `digits` digits (RFC 4226 §5.3).
fn hotp_digits(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = usize::from(h[19] & 0x0f);
    let bin = (u32::from(h[offset]) & 0x7f) << 24
        | u32::from(h[offset + 1]) << 16
        | u32::from(h[offset + 2]) << 8
        | u32::from(h[offset + 3]);
    bin % 10u32.pow(digits)
}

/// RFC 4226 HOTP with HMAC-SHA-1 and 6 digits.
pub fn hotp(secret: &[u8], counter: u64) -> u32 {
    hotp_digits(secret, counter, DIGITS)
}

/// The time step of `now`: `floor(unix / 30)` (0 before the epoch).
pub fn step(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp().div_euclid(STEP_SECONDS)).unwrap_or(0)
}

/// The step at which `code` is valid for `secret`, trying steps T-1, T and T+1 around `now`:
/// the earliest of [`matching_steps`].
pub fn matching_step(secret: &[u8], code: &str, now: OffsetDateTime) -> Option<u64> {
    matching_steps(secret, code, now).into_iter().next()
}

/// Every step at which `code` is valid for `secret`, among T-1, T and T+1 around `now`, in
/// ascending order. Two adjacent steps can share a code; a caller that refuses a used step tries
/// the next one. `code` must be exactly 6 ASCII digits. Every candidate is compared in constant
/// time.
pub fn matching_steps(secret: &[u8], code: &str, now: OffsetDateTime) -> Vec<u64> {
    let mut found = Vec::new();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return found;
    }
    let t = step(now);
    for s in [t.checked_sub(1), Some(t), t.checked_add(1)]
        .into_iter()
        .flatten()
    {
        let expected = Zeroizing::new(format!("{:06}", hotp(secret, s)));
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            found.push(s);
        }
    }
    found
}

fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://totp/…` URI authenticator apps read from the QR code. It carries the secret:
/// it lives only in the page, never in a URL the browser requests, a log or a cache.
pub fn otpauth_uri(issuer: &str, user: &UserId, secret_b32: &str) -> Zeroizing<String> {
    let issuer = pct(issuer);
    Zeroizing::new(format!(
        "otpauth://totp/{issuer}:{user}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        user = pct(user.as_str()),
        secret = pct(secret_b32),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    #[test]
    fn hotp_rfc4226_vectors() {
        let expected = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (counter, want) in expected.into_iter().enumerate() {
            assert_eq!(hotp(RFC_SECRET, counter as u64), want, "counter {counter}");
        }
    }

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA-1 (8 digits; the 6-digit code is its last six).
        let vectors: [(i64, u64, u32); 6] = [
            (59, 0x1, 94287082),
            (1111111109, 0x23523EC, 7081804),
            (1111111111, 0x23523ED, 14050471),
            (1234567890, 0x273EF07, 89005924),
            (2000000000, 0x3F940AA, 69279037),
            (20000000000, 0x27BC86AA, 65353130),
        ];
        for (unix, t, want8) in vectors {
            assert_eq!(step(at(unix)), t, "step at {unix}");
            assert_eq!(hotp_digits(RFC_SECRET, t, 8), want8, "8 digits at {unix}");
            assert_eq!(hotp(RFC_SECRET, t), want8 % 1_000_000, "6 digits at {unix}");
            let code = format!("{:06}", want8 % 1_000_000);
            assert_eq!(matching_step(RFC_SECRET, &code, at(unix)), Some(t));
        }
    }

    #[test]
    fn totp_window_is_one_step_either_side() {
        let now = at(1234567890);
        let t = step(now);
        for (s, ok) in [
            (t - 2, false),
            (t - 1, true),
            (t, true),
            (t + 1, true),
            (t + 2, false),
        ] {
            let code = format!("{:06}", hotp(RFC_SECRET, s));
            assert_eq!(
                matching_step(RFC_SECRET, &code, now).is_some(),
                ok,
                "step {s}"
            );
        }
    }

    #[test]
    fn totp_refuses_malformed_codes() {
        let now = at(59);
        let good = format!("{:06}", hotp(RFC_SECRET, step(now)));
        assert!(matching_step(RFC_SECRET, &good, now).is_some());
        for bad in [
            "",
            "28708",
            "2870822",
            "28708a",
            " 87082",
            "２８７０８２",
            "-28708",
        ] {
            assert_eq!(matching_step(RFC_SECRET, bad, now), None, "{bad:?}");
        }
    }

    #[test]
    fn totp_step_not_replayed() {
        // A code names its step, so a caller accepting each step once (`totp_last_step < step`)
        // refuses the same code later in its own step and in the next step's window.
        let now = at(1111111111);
        let code = format!("{:06}", hotp(RFC_SECRET, step(now)));
        let accepted = matching_step(RFC_SECRET, &code, now).unwrap();
        let mut last_step = Some(accepted);
        let fresh = |last: Option<u64>, s: u64| last.is_none_or(|l| l < s);
        for later in [
            now + time::Duration::seconds(5),
            now + time::Duration::seconds(30),
        ] {
            let again = matching_step(RFC_SECRET, &code, later).expect("still in the window");
            assert_eq!(again, accepted, "the same code always names the same step");
            assert!(!fresh(last_step, again), "replay refused");
        }
        // The next step's own code is fresh.
        let next = now + time::Duration::seconds(30);
        let code2 = format!("{:06}", hotp(RFC_SECRET, step(next)));
        let s2 = matching_step(RFC_SECRET, &code2, next).unwrap();
        assert!(fresh(last_step, s2));
        last_step = Some(s2);
        assert_eq!(last_step, Some(accepted + 1));
    }

    #[test]
    fn otpauth_uri_carries_the_parameters() {
        let user = UserId::from_registry("alice").unwrap();
        let uri = otpauth_uri("Sigillr Test", &user, "JBSWY3DPEHPK3PXP");
        assert_eq!(
            uri.as_str(),
            "otpauth://totp/Sigillr%20Test:alice?secret=JBSWY3DPEHPK3PXP&issuer=Sigillr%20Test&algorithm=SHA1&digits=6&period=30"
        );
    }
}
