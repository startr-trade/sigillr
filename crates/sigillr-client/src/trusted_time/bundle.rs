//! Sigstore bundles (FTR-036 R-9, decision 7). With an integrated time (Rekor v1): the
//! `hashedrekord` body names the subject's SHA-256, the signed entry timestamp is signed by a
//! configured log key, and the inclusion proof leads to a checkpoint signed by the same log.
//! Without one (Rekor v2), or when no key of that log is configured: the bundle's message
//! signature must verify over the subject with its certificate's key, and the bundle's first
//! RFC 3161 timestamp over that signature gives the time.

use base64ct::{Base64, Encoding};
use rustls_pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::anchors::LogKey;
use super::{TimeAnchors, TimeError, TimeSource, TrustedTime, merkle, rfc3161};

/// The largest bundle accepted, in bytes.
pub(crate) const BUNDLE_MAX: usize = 128 * 1024;
/// The most hashes an inclusion proof may hold.
pub(crate) const PROOF_HASHES_MAX: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    verification_material: Material,
    #[serde(default)]
    message_signature: Option<MessageSignature>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Material {
    #[serde(default)]
    certificate: Option<Raw>,
    #[serde(default)]
    x509_certificate_chain: Option<Chain>,
    #[serde(default)]
    tlog_entries: Vec<TlogEntry>,
    #[serde(default)]
    timestamp_verification_data: Option<TimestampData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    raw_bytes: String,
}

#[derive(Deserialize)]
struct Chain {
    certificates: Vec<Raw>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimestampData {
    #[serde(default)]
    rfc3161_timestamps: Vec<SignedTimestamp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedTimestamp {
    signed_timestamp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogEntry {
    log_index: StrNum,
    log_id: LogId,
    #[serde(default)]
    integrated_time: Option<StrNum>,
    #[serde(default)]
    inclusion_promise: Option<Promise>,
    #[serde(default)]
    inclusion_proof: Option<Proof>,
    canonicalized_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogId {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Promise {
    signed_entry_timestamp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    log_index: StrNum,
    root_hash: String,
    tree_size: StrNum,
    hashes: Vec<String>,
    checkpoint: Checkpoint,
}

#[derive(Deserialize)]
struct Checkpoint {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageSignature {
    signature: String,
}

/// A JSON number written as a string (protobuf JSON's int64) or as a number.
#[derive(Deserialize)]
#[serde(untagged)]
enum StrNum {
    S(String),
    N(u64),
}

impl StrNum {
    fn get(&self) -> Result<u64, TimeError> {
        match self {
            StrNum::N(n) => Ok(*n),
            StrNum::S(s) => s
                .parse()
                .map_err(|_| TimeError::Malformed("a bundle number is not a number")),
        }
    }
}

fn b64(s: &str) -> Result<Vec<u8>, TimeError> {
    Base64::decode_vec(s.trim()).map_err(|_| TimeError::Malformed("bad base64 in the bundle"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether `sig` over `msg` verifies with the log key `key` (ECDSA P-256 SHA-256 or Ed25519).
fn log_signed(key: &LogKey, msg: &[u8], sig: &[u8]) -> bool {
    let spki = SubjectPublicKeyInfoDer::from(key.0.as_slice());
    let Ok(rpk) = webpki::RawPublicKeyEntity::try_from(&spki) else {
        return false;
    };
    rustls_graviola::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|alg| rpk.verify_signature(*alg, msg, sig).is_ok())
}

/// Path (a): the entry's integrated time, after the body, promise, proof and checkpoint
/// checks; `Ok(None)` when no key of the entry's log is configured.
fn rekor_v1(
    e: &TlogEntry,
    subject: &[u8],
    anchors: &TimeAnchors,
) -> Result<Option<TrustedTime>, TimeError> {
    let Some(it) = e.integrated_time.as_ref().map(StrNum::get).transpose()? else {
        return Ok(None);
    };
    if it == 0 {
        return Ok(None);
    }
    let log_id: [u8; 32] = b64(&e.log_id.key_id)?
        .try_into()
        .map_err(|_| TimeError::Malformed("a log id is not 32 bytes"))?;
    let Some(key) = anchors.log_keys.get(&log_id) else {
        return Ok(None);
    };
    // The body names the subject's digest.
    let body = b64(&e.canonicalized_body)?;
    let v: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| TimeError::Malformed("the entry body is not JSON"))?;
    if v["kind"] != "hashedrekord" {
        return Err(TimeError::Malformed(
            "only hashedrekord entries give a time",
        ));
    }
    let hash = &v["spec"]["data"]["hash"];
    if hash["algorithm"] != "sha256" {
        return Err(TimeError::UnsupportedHash);
    }
    if hash["value"].as_str() != Some(hex(&Sha256::digest(subject)).as_str()) {
        return Err(TimeError::ImprintMismatch);
    }
    // The signed entry timestamp.
    let log_index = e.log_index.get()?;
    let payload = serde_json::json!({
        "body": e.canonicalized_body.trim(),
        "integratedTime": it,
        "logID": hex(&log_id),
        "logIndex": log_index,
    });
    let payload = serde_json::to_vec(&payload).map_err(|_| TimeError::BadPromise)?;
    let set = e.inclusion_promise.as_ref().ok_or(TimeError::BadPromise)?;
    if !log_signed(key, &payload, &b64(&set.signed_entry_timestamp)?) {
        return Err(TimeError::BadPromise);
    }
    // The inclusion proof and its checkpoint.
    let p = e
        .inclusion_proof
        .as_ref()
        .ok_or(TimeError::BadInclusionProof)?;
    if p.hashes.len() > PROOF_HASHES_MAX {
        return Err(TimeError::TooLarge {
            what: "inclusion proof",
            max: PROOF_HASHES_MAX,
        });
    }
    let hashes = p
        .hashes
        .iter()
        .map(|h| {
            b64(h)?
                .try_into()
                .map_err(|_| TimeError::Malformed("a proof hash is not 32 bytes"))
        })
        .collect::<Result<Vec<[u8; 32]>, TimeError>>()?;
    let root: [u8; 32] = b64(&p.root_hash)?
        .try_into()
        .map_err(|_| TimeError::Malformed("the root hash is not 32 bytes"))?;
    let size = p.tree_size.get()?;
    if !merkle::verify_inclusion(
        p.log_index.get()?,
        size,
        merkle::leaf_hash(&body),
        &hashes,
        &root,
    ) {
        return Err(TimeError::BadInclusionProof);
    }
    checkpoint(&p.checkpoint.envelope, key, size, &root)?;
    Ok(Some(TrustedTime::verified(
        OffsetDateTime::from_unix_timestamp(i64::try_from(it).unwrap_or(i64::MAX))
            .map_err(|_| TimeError::Malformed("the integrated time is out of range"))?,
        OffsetDateTime::from_unix_timestamp(i64::try_from(it).unwrap_or(i64::MAX))
            .map_err(|_| TimeError::Malformed("the integrated time is out of range"))?,
        TimeSource::Rekor {
            log_id: hex(&log_id),
            log_index,
        },
        subject,
    )))
}

/// A signed note: `origin\nsize\nb64(root)\n[more lines]\n\n` then signature lines
/// `— <name> b64(keyhint || signature)`; one must verify with `key` over the text before the
/// blank line, and the note must name `size` and `root`.
fn checkpoint(env: &str, key: &LogKey, size: u64, root: &[u8; 32]) -> Result<(), TimeError> {
    let (text, sigs) = env.split_once("\n\n").ok_or(TimeError::BadCheckpoint)?;
    let text = format!("{text}\n");
    let mut lines = text.lines();
    let _origin = lines.next().ok_or(TimeError::BadCheckpoint)?;
    let n: u64 = lines
        .next()
        .and_then(|l| l.parse().ok())
        .ok_or(TimeError::BadCheckpoint)?;
    let r = lines
        .next()
        .and_then(|l| Base64::decode_vec(l).ok())
        .ok_or(TimeError::BadCheckpoint)?;
    if n != size || r.as_slice() != root {
        return Err(TimeError::BadCheckpoint);
    }
    let signed = sigs
        .lines()
        .filter_map(|l| l.strip_prefix("\u{2014} "))
        .any(|l| {
            let Some((_, sig)) = l.rsplit_once(' ') else {
                return false;
            };
            match Base64::decode_vec(sig) {
                Ok(raw) if raw.len() > 4 => log_signed(key, text.as_bytes(), &raw[4..]),
                _ => false,
            }
        });
    if signed {
        Ok(())
    } else {
        Err(TimeError::BadCheckpoint)
    }
}

/// Path (b): the message signature over the subject with the bundle's certificate key, then
/// the first RFC 3161 timestamp over that signature.
fn bundle_timestamp(
    b: &Bundle,
    token: &str,
    subject: &[u8],
    anchors: &TimeAnchors,
) -> Result<TrustedTime, TimeError> {
    let cert = match (
        &b.verification_material.certificate,
        &b.verification_material.x509_certificate_chain,
    ) {
        (Some(c), _) => b64(&c.raw_bytes)?,
        (None, Some(ch)) => b64(&ch
            .certificates
            .first()
            .ok_or(TimeError::Malformed("the bundle has no certificate"))?
            .raw_bytes)?,
        (None, None) => return Err(TimeError::Malformed("the bundle has no certificate")),
    };
    let sig = b64(&b
        .message_signature
        .as_ref()
        .ok_or(TimeError::Malformed("the bundle has no message signature"))?
        .signature)?;
    let der = CertificateDer::from(cert.as_slice());
    let ee = webpki::EndEntityCert::try_from(&der)
        .map_err(|_| TimeError::Malformed("the bundle certificate does not parse"))?;
    let signed = rustls_graviola::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .any(|alg| ee.verify_signature(*alg, subject, &sig).is_ok());
    if !signed {
        return Err(TimeError::BadSignature);
    }
    let v = rfc3161::verify(&b64(token)?, &sig, anchors)?;
    Ok(TrustedTime::verified(
        v.earliest,
        v.latest,
        TimeSource::BundleRfc3161 { tsa: v.tsa },
        subject,
    ))
}

/// Verifies the Sigstore bundle JSON `bundle` over `subject` (decision 7).
pub(crate) fn verify(
    bundle: &[u8],
    subject: &[u8],
    anchors: &TimeAnchors,
) -> Result<TrustedTime, TimeError> {
    if bundle.len() > BUNDLE_MAX {
        return Err(TimeError::TooLarge {
            what: "Sigstore bundle",
            max: BUNDLE_MAX,
        });
    }
    let b: Bundle = serde_json::from_slice(bundle)
        .map_err(|_| TimeError::Malformed("not a Sigstore bundle"))?;
    if !b
        .media_type
        .starts_with("application/vnd.dev.sigstore.bundle")
        || !["0.1", "0.2", "0.3"].iter().any(|v| {
            b.media_type.contains(&format!("v{v}"))
                || b.media_type.ends_with(&format!("version={v}"))
        })
    {
        return Err(TimeError::Malformed("an unsupported bundle media type"));
    }
    let mut unknown_log = false;
    if let Some(e) = b.verification_material.tlog_entries.first() {
        match rekor_v1(e, subject, anchors)? {
            Some(t) => return Ok(t),
            None => {
                unknown_log = e
                    .integrated_time
                    .as_ref()
                    .is_some_and(|t| !matches!(t.get(), Ok(0)))
            }
        }
    }
    let token = b
        .verification_material
        .timestamp_verification_data
        .as_ref()
        .and_then(|t| t.rfc3161_timestamps.first());
    match token {
        Some(t) => bundle_timestamp(&b, &t.signed_timestamp, subject, anchors),
        None if unknown_log && anchors.log_keys.is_empty() => Err(TimeError::NoLogKeyConfigured),
        None if unknown_log => Err(TimeError::UnknownLog),
        None => Err(TimeError::NoTimeInBundle),
    }
}
