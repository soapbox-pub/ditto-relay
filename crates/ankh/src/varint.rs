//! Unsigned varints, minimal and of at most 9 bytes (05 §2).

pub(crate) const MAX_BYTES: usize = 9;

pub(crate) fn encode(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

/// The number that these bytes start with, and what follows it.
pub(crate) fn decode(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut n = 0;
    for (i, &byte) in bytes.iter().take(MAX_BYTES).enumerate() {
        n |= u64::from(byte & 0x7f) << (7 * i);
        if byte < 0x80 {
            // A last byte of 0 adds nothing: a shorter one says the same.
            return (byte != 0 || i == 0).then_some((n, &bytes[i + 1..]));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_other_forms() {
        for n in [0, 1, 0x7f, 0x80, 0x1220, 0xa000, (1 << 63) - 1] {
            assert_eq!(decode(&encode(n)), Some((n, &[][..])));
        }
        for bytes in [&[][..], &[0x80], &[0x80, 0x00], &[0xff; 10], &encode(1 << 63)] {
            assert_eq!(decode(bytes), None, "{bytes:x?}");
        }
    }
}
