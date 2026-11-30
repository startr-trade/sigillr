//! The processor features the TLS library needs, checked once at start.
//!
//! graviola, the crypto backend under rustls, asserts its CPU features at its first use and panics
//! when one is missing. [`check`] asks the same question before anything is opened, so a node
//! without them gets a refusal that names what it lacks instead of a crash at the first handshake.

use std::fmt;

/// The graviola version whose `verify_cpu_features` the lists in [`required`] were read from
/// (`src/low/aarch64/cpu.rs` and `src/low/x86_64/cpu.rs`). A test compares it with `Cargo.lock`,
/// so an upgrade fails until the lists are read again.
pub const GRAVIOLA_CHECKED: &str = "0.4.5";

/// The CPU features graviola requires on this processor architecture, in name order.
///
/// Empty on an architecture graviola does not build for.
pub fn required() -> &'static [&'static str] {
    #[cfg(target_arch = "aarch64")]
    {
        &["aes", "neon", "pmull", "sha2"]
    }
    #[cfg(target_arch = "x86_64")]
    {
        &["adx", "aes", "avx", "avx2", "bmi1", "pclmulqdq"]
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        &[]
    }
}

/// The entries of [`required`] for which `has` is false, in that order.
pub fn missing_with(has: impl Fn(&str) -> bool) -> Vec<&'static str> {
    required().iter().copied().filter(|f| !has(f)).collect()
}

/// Whether this processor has the feature `name`; an unknown name is `false`.
fn detected(name: &str) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        match name {
            "aes" => std::arch::is_aarch64_feature_detected!("aes"),
            "neon" => std::arch::is_aarch64_feature_detected!("neon"),
            "pmull" => std::arch::is_aarch64_feature_detected!("pmull"),
            "sha2" => std::arch::is_aarch64_feature_detected!("sha2"),
            _ => false,
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        match name {
            "adx" => std::arch::is_x86_feature_detected!("adx"),
            "aes" => std::arch::is_x86_feature_detected!("aes"),
            "avx" => std::arch::is_x86_feature_detected!("avx"),
            "avx2" => std::arch::is_x86_feature_detected!("avx2"),
            "bmi1" => std::arch::is_x86_feature_detected!("bmi1"),
            "pclmulqdq" => std::arch::is_x86_feature_detected!("pclmulqdq"),
            _ => false,
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _ = name;
        false
    }
}

/// The processor lacks CPU features the TLS library needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingCpuFeatures {
    /// The missing features, in the order of [`required`].
    pub missing: Vec<&'static str>,
}

impl fmt::Display for MissingCpuFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sigillr cannot run on this processor: its TLS library (graviola) needs the CPU \
             features {}, and this processor lacks {}. Run it on a machine whose processor has \
             them; on Kubernetes, choose such nodes with a node selector.",
            required().join(", "),
            self.missing.join(", ")
        )
    }
}

impl std::error::Error for MissingCpuFeatures {}

/// Checks this processor for every feature in [`required`].
pub fn check() -> Result<(), MissingCpuFeatures> {
    let missing = missing_with(detected);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(MissingCpuFeatures { missing })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_check_names_each_missing_feature() {
        let req = required();
        if req.len() < 2 {
            // No list on this architecture: nothing can be missing.
            assert!(missing_with(|_| false).is_empty());
            return;
        }
        let second = req[1];
        let last = req[req.len() - 1];
        let missing = missing_with(|f| f != second && f != last);
        assert_eq!(missing, vec![second, last]);

        let text = MissingCpuFeatures {
            missing: missing.clone(),
        }
        .to_string();
        assert!(text.contains("graviola"), "{text}");
        for f in req {
            assert!(text.contains(f), "{text} lacks {f}");
        }
        assert!(text.contains(&format!("lacks {second}, {last}")), "{text}");
        assert!(text.contains("node selector"), "{text}");

        assert!(missing_with(|_| true).is_empty());
    }

    #[test]
    fn cpu_check_passes_on_this_processor() {
        assert_eq!(check(), Ok(()));
    }
}
