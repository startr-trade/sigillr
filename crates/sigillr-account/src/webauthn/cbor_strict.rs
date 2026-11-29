//! A strict, allocation-free pre-scan of one CBOR data item (§3b), run before ciborium sees the
//! bytes: definite lengths only; no tags, no floats, no simple values except `true` and `false`;
//! every declared length within the remaining input; bounded nesting and item count. It returns
//! the item's length in bytes, so the caller can tell the item's extent and find trailing bytes.

use super::ShapeError;

/// The length of the CBOR data item at the start of `bytes`, if it passes the strict rules
/// within `max_depth` nesting and `max_items` data items (all levels).
pub fn cbor_strict(bytes: &[u8], max_depth: usize, max_items: usize) -> Result<usize, ShapeError> {
    let mut items = 0usize;
    item(bytes, 0, 1, max_depth, &mut items, max_items)
}

/// The head at `pos`: (major type, argument, position after the head).
fn head(b: &[u8], pos: usize) -> Result<(u8, u64, usize), ShapeError> {
    let first = *b.get(pos).ok_or(ShapeError::Cbor("truncated"))?;
    let major = first >> 5;
    let ai = first & 0x1f;
    if major == 7 {
        // Only false (20) and true (21); floats, null, undefined, other simple values refused.
        return match ai {
            20 | 21 => Ok((7, u64::from(ai), pos + 1)),
            _ => Err(ShapeError::Cbor("simple")),
        };
    }
    let (len, arg_bytes) = match ai {
        0..=23 => return Ok((major, u64::from(ai), pos + 1)),
        24 => (1, 1usize),
        25 => (2, 2),
        26 => (4, 4),
        27 => (8, 8),
        31 => return Err(ShapeError::Cbor("indefinite")),
        _ => return Err(ShapeError::Cbor("reserved")),
    };
    let _ = len;
    let end = pos + 1 + arg_bytes;
    let arg = b.get(pos + 1..end).ok_or(ShapeError::Cbor("truncated"))?;
    let v = arg.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x));
    Ok((major, v, end))
}

fn item(
    b: &[u8],
    pos: usize,
    depth: usize,
    max_depth: usize,
    items: &mut usize,
    max_items: usize,
) -> Result<usize, ShapeError> {
    if depth > max_depth {
        return Err(ShapeError::Cbor("depth"));
    }
    *items += 1;
    if *items > max_items {
        return Err(ShapeError::Cbor("items"));
    }
    let (major, arg, mut p) = head(b, pos)?;
    let remaining = (b.len() - p) as u64;
    match major {
        0 | 1 | 7 => Ok(p),
        2 | 3 => {
            if arg > remaining {
                return Err(ShapeError::Cbor("length"));
            }
            Ok(p + arg as usize)
        }
        4 | 5 => {
            let children = if major == 5 {
                arg.saturating_mul(2)
            } else {
                arg
            };
            // Every child takes at least one byte, and counts against the item budget.
            if children > remaining || children > (max_items - *items) as u64 {
                return Err(if children > remaining {
                    ShapeError::Cbor("length")
                } else {
                    ShapeError::Cbor("items")
                });
            }
            for _ in 0..children {
                p = item(b, p, depth + 1, max_depth, items, max_items)?;
            }
            Ok(p)
        }
        6 => Err(ShapeError::Cbor("tag")),
        _ => unreachable!("major types are 3 bits"),
    }
}

/// Pre-scans `bytes` strictly, then decodes that one item with ciborium. Returns the value and
/// the item's length; the caller decides about the bytes after it.
pub(crate) fn decode_prefix(bytes: &[u8]) -> Result<(ciborium::Value, usize), ShapeError> {
    let len = cbor_strict(
        bytes,
        super::limits::CBOR_MAX_DEPTH,
        super::limits::CBOR_MAX_ITEMS,
    )?;
    let mut slice = &bytes[..len];
    let v: ciborium::Value =
        ciborium::de::from_reader(&mut slice).map_err(|_| ShapeError::Cbor("decode"))?;
    if !slice.is_empty() {
        return Err(ShapeError::Cbor("decode"));
    }
    Ok((v, len))
}

/// [`decode_prefix`] for input that must be exactly one item.
pub(crate) fn decode_exact(bytes: &[u8]) -> Result<ciborium::Value, ShapeError> {
    let (v, len) = decode_prefix(bytes)?;
    if len != bytes.len() {
        return Err(ShapeError::Cbor("trailing"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_forms() {
        let ok = |b: &[u8]| cbor_strict(b, 4, 64);
        assert_eq!(ok(&[0xf5]), Ok(1), "true");
        assert_eq!(ok(&[0x19, 0x01, 0x00]), Ok(3));
        assert!(
            matches!(ok(&[0xf6]), Err(ShapeError::Cbor("simple"))),
            "null"
        );
        assert!(
            matches!(ok(&[0xf9, 0, 0]), Err(ShapeError::Cbor("simple"))),
            "half float"
        );
        assert!(matches!(ok(&[0xc1, 0x00]), Err(ShapeError::Cbor("tag"))));
        assert!(matches!(
            ok(&[0x5f, 0xff]),
            Err(ShapeError::Cbor("indefinite"))
        ));
        assert!(matches!(
            ok(&[0xbf, 0xff]),
            Err(ShapeError::Cbor("indefinite"))
        ));
        assert!(matches!(ok(&[0x1c]), Err(ShapeError::Cbor("reserved"))));
        assert!(matches!(ok(&[]), Err(ShapeError::Cbor("truncated"))));
        assert!(matches!(
            ok(&[0x1b, 0, 0]),
            Err(ShapeError::Cbor("truncated"))
        ));
        assert!(matches!(
            decode_exact(&[0x00, 0x00]),
            Err(ShapeError::Cbor("trailing"))
        ));
        assert!(
            matches!(
                decode_exact(&[0x62, 0xff, 0xfe]),
                Err(ShapeError::Cbor("decode"))
            ),
            "not UTF-8"
        );
    }
}
