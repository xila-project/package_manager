//! Canonical tagged public key encoding for package and registry metadata.

use alloc::string::String;

use xila_package_verification::MAX_PUBLIC_KEY_BYTES;

pub use xila_package_verification::{Suite, SuitePublicKey};

const MAX_KEY_PAYLOAD_BYTES: usize = MAX_PUBLIC_KEY_BYTES - 1;

fn base64_byte(value: u8) -> u8 {
    match value {
        0..=25 => b'A' + value,
        26..=51 => b'a' + (value - 26),
        52..=61 => b'0' + (value - 52),
        62 => b'+',
        _ => b'/',
    }
}

/// Encode the suite name followed by standard padded Base64 of the key payload.
pub fn encode_public_key(key: &SuitePublicKey) -> String {
    let payload = key.as_bytes().get(1..).unwrap_or(&[]);
    let name = key.suite().name();
    let encoded_length = 1 + payload.len().div_ceil(3) * 4;
    let mut output = String::with_capacity(name.len() + encoded_length);
    output.push_str(name);
    let mut buffer = [b'='; 1 + MAX_KEY_PAYLOAD_BYTES.div_ceil(3) * 4];
    buffer[0] = b':';
    let mut position = 1;
    for chunk in payload.chunks(3) {
        let Some(&b0) = chunk.first() else {
            continue;
        };
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let value = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        if let Some(slot) = buffer.get_mut(position..position + 4) {
            slot[0] = base64_byte(((value >> 18) & 63) as u8);
            slot[1] = base64_byte(((value >> 12) & 63) as u8);
            if chunk.len() > 1 {
                slot[2] = base64_byte(((value >> 6) & 63) as u8);
            }
            if chunk.len() > 2 {
                slot[3] = base64_byte((value & 63) as u8);
            }
        }
        position += 4;
    }
    if let Some(encoded) = buffer.get(..position)
        && let Ok(text) = core::str::from_utf8(encoded)
    {
        output.push_str(text);
    }
    output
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

/// Decode a public key with an exact suite name, length and canonical padding.
pub fn decode_public_key(encoded: &str) -> Option<SuitePublicKey> {
    let (name, encoded) = encoded.split_once(':')?;
    let suite = Suite::from_name(name).ok()?;
    let length = suite.public_key_bytes().ok()? - 1;
    if encoded.len() != length.div_ceil(3) * 4 {
        return None;
    }
    let mut output = [0; MAX_KEY_PAYLOAD_BYTES];
    for (chunk, out) in encoded
        .as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .zip(output[..length].chunks_mut(3))
    {
        let mut accumulator = 0u32;
        for (index, &byte) in chunk.iter().enumerate() {
            let value = if index > out.len() {
                if byte != b'=' {
                    return None;
                }
                0
            } else {
                base64_value(byte)?
            };
            accumulator = (accumulator << 6) | u32::from(value);
        }
        let block = accumulator.to_be_bytes();
        if block[1 + out.len()..].iter().any(|&byte| byte != 0) {
            return None;
        }
        out.copy_from_slice(&block[1..1 + out.len()]);
    }
    SuitePublicKey::from_payload(suite, &output[..length]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_public_key_round_trips() {
        let payload = core::array::from_fn::<_, 32, _>(|index| index as u8);
        let key = SuitePublicKey::from_payload(Suite::Ed25519, &payload).unwrap();
        let encoded = encode_public_key(&key);
        assert_eq!(
            encoded,
            "ed25519:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        );
        assert_eq!(decode_public_key(&encoded), Some(key));
        assert_eq!(decode_public_key(&encoded[8..]), None);
        let key = SuitePublicKey::from_payload(Suite::Ed25519SlhDsaSha2_128s, &[1; 64]).unwrap();
        assert_eq!(decode_public_key(&encode_public_key(&key)), Some(key));
    }

    #[test]
    fn rejects_noncanonical_padding() {
        let key = SuitePublicKey::from_payload(Suite::Ed25519, &[0; 32]).unwrap();
        let encoded = encode_public_key(&key);
        for index in (11..51).step_by(4) {
            let mut alias = encoded.clone();
            alias.replace_range(index..=index, "=");
            assert_eq!(decode_public_key(&alias), None);
        }
        for character in ["B", "C", "D"] {
            let mut alias = encoded.clone();
            alias.replace_range(50..51, character);
            assert_eq!(decode_public_key(&alias), None);
        }
    }

    #[test]
    fn rejects_noncanonical_hybrid_padding() {
        let key = SuitePublicKey::from_payload(Suite::Ed25519SlhDsaSha2_128s, &[0; 64]).unwrap();
        let encoded = encode_public_key(&key);
        let last_digit = encoded.len() - 3;
        assert!(encoded.ends_with("AA=="));
        for (start, end, replacement) in [
            (last_digit, last_digit + 1, "B"),
            (last_digit, last_digit + 1, "="),
            (last_digit + 1, last_digit + 2, "A"),
            (last_digit + 2, last_digit + 3, ""),
        ] {
            let mut alias = encoded.clone();
            alias.replace_range(start..end, replacement);
            assert_eq!(decode_public_key(&alias), None);
        }
    }
}
