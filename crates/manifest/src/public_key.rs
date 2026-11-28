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
    for (chunk, out) in bytes[..44].chunks(4).zip(output.chunks_mut(3)) {
        let mut accumulator = 0u32;
        for (index, &byte) in chunk.iter().enumerate() {
            let value = if byte == b'=' && index == 3 {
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
