//! Git pack deltas, computed in the process (FTR-025).
//!
//! `gix-pack` writes offset-delta entries it is handed but cannot compute them, so the packer
//! computes them here. The format is git's pack delta: the base size and the target size as
//! little-endian base-128 varints, then copy instructions (`1oooossss`: up to four offset bytes
//! and three size bytes, a size of 0 meaning 0x10000) and insert instructions (`0nnnnnnn`, 1 to
//! 127 literal bytes). `apply` is the checking decoder the planner runs on every delta before it
//! writes one.

use std::collections::HashMap;

/// The block the encoder indexes the base by.
const BLOCK: usize = 16;
/// The longest copy one instruction can carry.
const MAX_COPY: usize = 0x10000;
/// The longest insert one instruction can carry.
const MAX_INSERT: usize = 127;

/// Why `apply` refused a delta.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum DeltaError {
    /// The delta ends inside a header or an instruction.
    #[error("the delta is truncated")]
    Truncated,
    /// A copy reads outside the base, or an instruction is not a git delta instruction.
    #[error("the delta reads outside its base")]
    OutOfBounds,
    /// A size in the header does not match the base, or the delta writes more or less than its
    /// stated target size.
    #[error("the delta's sizes do not match")]
    SizeMismatch,
}

/// A git delta that rebuilds `target` from `base`, or `None` when it would be `limit` bytes or more.
pub(crate) fn encode(base: &[u8], target: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(target.len() / 4 + 16));
    put_varint(&mut out, base.len() as u64);
    put_varint(&mut out, target.len() as u64);
    if out.len() >= limit {
        return None;
    }

    // Index the base by each aligned block; the first offset with a given hash wins.
    let mut index: HashMap<u64, usize> = HashMap::with_capacity(base.len() / BLOCK + 1);
    let mut off = 0;
    while off + BLOCK <= base.len() && off <= u32::MAX as usize {
        index
            .entry(block_hash(&base[off..off + BLOCK]))
            .or_insert(off);
        off += BLOCK;
    }

    let mut lit_start = 0;
    let mut i = 0;
    while i + BLOCK <= target.len() {
        let window = &target[i..i + BLOCK];
        let found = index
            .get(&block_hash(window))
            .copied()
            .filter(|&o| &base[o..o + BLOCK] == window);
        let Some(mut boff) = found else {
            i += 1;
            continue;
        };
        // Extend backwards into the pending literal, then forwards as far as both agree.
        let mut start = i;
        while start > lit_start && boff > 0 && base[boff - 1] == target[start - 1] {
            start -= 1;
            boff -= 1;
        }
        let mut len = i + BLOCK - start;
        while boff + len < base.len()
            && start + len < target.len()
            && base[boff + len] == target[start + len]
        {
            len += 1;
        }
        put_insert(&mut out, &target[lit_start..start]);
        put_copy(&mut out, boff, len)?;
        if out.len() >= limit {
            return None;
        }
        i = start + len;
        lit_start = i;
    }
    put_insert(&mut out, &target[lit_start..]);
    (out.len() < limit).then_some(out)
}

/// Applies `delta` to `base`; refuses (never panics on) a delta that reads outside `base`,
/// writes more or less than its stated size, or is truncated.
pub(crate) fn apply(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, DeltaError> {
    let mut pos = 0;
    let base_size = get_varint(delta, &mut pos)?;
    if base_size != base.len() as u64 {
        return Err(DeltaError::SizeMismatch);
    }
    let target_size = get_varint(delta, &mut pos)?;
    let target_size = usize::try_from(target_size).map_err(|_| DeltaError::SizeMismatch)?;
    // Never trust the stated size for an allocation larger than the delta could write.
    let mut out = Vec::with_capacity(target_size.min(delta.len().saturating_mul(MAX_COPY)));
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        if op & 0x80 != 0 {
            let mut offset = 0usize;
            for bit in 0..4 {
                if op & (1 << bit) != 0 {
                    let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                    pos += 1;
                    offset |= usize::from(b) << (8 * bit);
                }
            }
            let mut size = 0usize;
            for bit in 0..3 {
                if op & (0x10 << bit) != 0 {
                    let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                    pos += 1;
                    size |= usize::from(b) << (8 * bit);
                }
            }
            if size == 0 {
                size = MAX_COPY;
            }
            let end = offset.checked_add(size).ok_or(DeltaError::OutOfBounds)?;
            if end > base.len() {
                return Err(DeltaError::OutOfBounds);
            }
            if out.len() + size > target_size {
                return Err(DeltaError::SizeMismatch);
            }
            out.extend_from_slice(&base[offset..end]);
        } else if op != 0 {
            let n = usize::from(op);
            let lit = delta.get(pos..pos + n).ok_or(DeltaError::Truncated)?;
            pos += n;
            if out.len() + n > target_size {
                return Err(DeltaError::SizeMismatch);
            }
            out.extend_from_slice(lit);
        } else {
            // Opcode 0 is reserved in git's format.
            return Err(DeltaError::OutOfBounds);
        }
    }
    if out.len() != target_size {
        return Err(DeltaError::SizeMismatch);
    }
    Ok(out)
}

/// FNV-1a over one block.
fn block_hash(block: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in block {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn get_varint(delta: &[u8], pos: &mut usize) -> Result<u64, DeltaError> {
    let mut v: u64 = 0;
    let mut shift = 0;
    loop {
        let b = *delta.get(*pos).ok_or(DeltaError::Truncated)?;
        *pos += 1;
        if shift > 63 {
            return Err(DeltaError::SizeMismatch);
        }
        v |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
    }
}

fn put_insert(out: &mut Vec<u8>, mut lit: &[u8]) {
    while !lit.is_empty() {
        let n = lit.len().min(MAX_INSERT);
        out.push(n as u8);
        out.extend_from_slice(&lit[..n]);
        lit = &lit[n..];
    }
}

/// Copies longer than 0x10000 are split; an offset beyond four bytes cannot be encoded.
fn put_copy(out: &mut Vec<u8>, mut offset: usize, mut len: usize) -> Option<()> {
    while len > 0 {
        let size = len.min(MAX_COPY);
        let off = u32::try_from(offset).ok()?;
        let op_at = out.len();
        out.push(0x80);
        let mut op = 0x80u8;
        for bit in 0..4 {
            let b = (off >> (8 * bit)) as u8;
            if b != 0 {
                op |= 1 << bit;
                out.push(b);
            }
        }
        // A size of 0x10000 is written as no size bytes.
        if size != MAX_COPY {
            for bit in 0..3 {
                let b = (size >> (8 * bit)) as u8;
                if b != 0 {
                    op |= 0x10 << bit;
                    out.push(b);
                }
            }
        }
        out[op_at] = op;
        offset += size;
        len -= size;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(seed: &mut u64, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                (*seed >> 24) as u8
            })
            .collect()
    }

    /// A git tree of `n` blob entries, with entry `changed` given a different id.
    fn tree(n: usize, changed: Option<usize>) -> Vec<u8> {
        let mut t = Vec::new();
        for i in 0..n {
            t.extend_from_slice(format!("100644 entry-{i:03}.yaml\0").as_bytes());
            let fill = if Some(i) == changed { 0xee } else { i as u8 };
            t.extend_from_slice(&[fill; 20]);
        }
        t
    }

    fn round_trip(base: &[u8], target: &[u8]) -> Vec<u8> {
        let d = encode(base, target, usize::MAX).expect("a delta under no limit");
        assert_eq!(apply(base, &d).expect("the delta applies"), target);
        d
    }

    #[test]
    fn delta_round_trips() {
        // A tree before and after one entry changes: the delta is a few instructions.
        let before = tree(256, None);
        let after = tree(256, Some(100));
        let d = round_trip(&before, &after);
        assert!(d.len() < 64, "one-entry tree change took {} bytes", d.len());
        round_trip(&after, &before);

        // Two YAML files that share most lines.
        let a = b"user_id: alice-0001\nstatus: active\nproofing: self-asserted\nkeys:\n  - kind: ed25519\n    fingerprint: SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".to_vec();
        let b = b"user_id: alice-0002\nstatus: active\nproofing: self-asserted\nkeys:\n  - kind: ed25519\n    fingerprint: SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n".to_vec();
        round_trip(&a, &b);

        // Random bytes, against random and against themselves with an edit.
        let mut seed = 0x9e37_79b9_7f4a_7c15;
        let r1 = random(&mut seed, 5000);
        let r2 = random(&mut seed, 3000);
        round_trip(&r1, &r2);
        let mut r3 = r1.clone();
        r3[2500] ^= 0xff;
        r3.splice(100..100, random(&mut seed, 333));
        round_trip(&r1, &r3);

        // Empty and 1-byte inputs.
        round_trip(&[], &[]);
        round_trip(&[], b"x");
        round_trip(b"x", &[]);
        round_trip(b"x", b"y");

        // A target longer than 0x10000 copied from its base: copies are split, and a copy of
        // exactly 0x10000 is written with no size bytes.
        let big = random(&mut seed, 3 * MAX_COPY + 77);
        let d = round_trip(&big, &big);
        assert!(
            d.len() < 32,
            "a copy of the whole base took {} bytes",
            d.len()
        );
        let exact = random(&mut seed, MAX_COPY);
        round_trip(&exact, &exact);

        // The limit: `None` once the delta would be `limit` bytes or more.
        let d = encode(&before, &after, usize::MAX).unwrap();
        assert!(encode(&before, &after, d.len()).is_none());
        assert_eq!(encode(&before, &after, d.len() + 1), Some(d));
        assert!(encode(&r1, &r2, r2.len() / 2).is_none());

        // The checking decoder refuses, never panics.
        let d = encode(&before, &after, usize::MAX).unwrap();
        assert_eq!(
            apply(&before, &d[..d.len() - 1]).unwrap_err(),
            DeltaError::Truncated
        );
        assert_eq!(apply(&before[1..], &d), Err(DeltaError::SizeMismatch));
        assert_eq!(
            apply(&[], &[0, 1, 0x91, 0, 1]),
            Err(DeltaError::OutOfBounds)
        );
        assert_eq!(apply(&[], &[0, 2, 1, b'a']), Err(DeltaError::SizeMismatch));
        assert_eq!(apply(&[], &[0, 1, 0]), Err(DeltaError::OutOfBounds));
        for cut in 0..d.len() {
            let _ = apply(&before, &d[..cut]);
        }
    }
}
