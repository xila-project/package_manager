//! Canonical Ed25519 public key encoding for package and registry metadata.

/// Encode a raw Ed25519 public key as 44 characters of standard Base64 with padding.
pub fn encode_public_key<'buffer>(key: &[u8; 32], buffer: &'buffer mut [u8; 44]) -> &'buffer str {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (chunk, output) in key.chunks(3).zip(buffer.chunks_exact_mut(4)) {
        let mut block = [0; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let value = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = if index <= chunk.len() {
                ALPHABET[(value >> (18 - 6 * index) & 63) as usize]
            } else {
                b'='
            };
        }
    }
    core::str::from_utf8(buffer).expect("Base64 uses only ASCII")
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode the canonical 44-character base64 form of 32 bytes.
pub(crate) fn decode_key(encoded: &str) -> Option<[u8; 32]> {
    let bytes = encoded.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return None;
    }
    let mut output = [0u8; 33];
    for (chunk_index, (chunk, out)) in bytes.chunks_exact(4).zip(output.chunks_mut(3)).enumerate() {
        let mut accumulator = 0u32;
        for (index, &byte) in chunk.iter().enumerate() {
            let value = if chunk_index * 4 + index == 43 {
                0
            } else {
                base64_value(byte)?
            };
            accumulator = (accumulator << 6) | u32::from(value);
        }
        out.copy_from_slice(&accumulator.to_be_bytes()[1..]);
    }
    // Reject non-canonical encodings: the unused low bits must be zero.
    if base64_value(bytes[42])? & 0b11 != 0 || output[32] != 0 {
        return None;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&output[..32]);
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn canonical_public_key_round_trips() {
        let key = core::array::from_fn(|index| index as u8);
        let mut buffer = [0; 44];
        let encoded = encode_public_key(&key, &mut buffer);
        assert_eq!(encoded, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        assert_eq!(decode_key(encoded), Some(key));
    }

    #[test]
    fn rejects_padding_before_the_last_character() {
        let mut buffer = [0; 44];
        let encoded = encode_public_key(&[0; 32], &mut buffer);
        for index in (3..43).step_by(4) {
            let mut alias = encoded.to_string();
            alias.replace_range(index..=index, "=");
            assert_eq!(decode_key(&alias), None, "padding at offset {index}");
        }
    }

    #[test]
    fn rejects_nonzero_padding_bits() {
        let mut buffer = [0; 44];
        let mut encoded = encode_public_key(&[0; 32], &mut buffer).to_string();
        for character in ["B", "C", "D"] {
            encoded.replace_range(42..43, character);
            assert_eq!(decode_key(&encoded), None);
        }
    }
}
