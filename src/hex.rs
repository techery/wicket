//! Hexadecimal representation used by cache keys, audit records and trial manifests.
use anyhow::{Context, Result, ensure};

pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

pub fn decode(input: &str) -> Result<Vec<u8>> {
    let pairs = input.as_bytes().chunks_exact(2);
    ensure!(pairs.remainder().is_empty(), "odd number of hex digits");
    pairs
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            Some(((high << 4) | low) as u8)
        })
        .collect::<Option<Vec<_>>>()
        .context("invalid hex digit")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_standard_hex_for_every_byte_and_accepts_mixed_case() {
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        let expected: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(encode(&bytes), expected);
        assert_eq!(decode(&expected).unwrap(), bytes);
        assert_eq!(decode(&expected.to_ascii_uppercase()).unwrap(), bytes);
        assert_eq!(decode("DeAd00").unwrap(), [0xde, 0xad, 0x00]);
        assert_eq!(encode([]), "");
        assert!(decode("").unwrap().is_empty());
    }

    #[test]
    fn rejects_incomplete_pairs_and_non_hex_input() {
        for input in [
            "0", "abc", "xy", "0g", "+1", "-0", "0x12", " 0", "0\n", "é", "００",
        ] {
            assert!(decode(input).is_err(), "{input:?}");
        }
    }
}
