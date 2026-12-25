//! SLH-DSA-SHA2-128s verification from minisign-verify 0.3.2, src/crypto/slh_dsa.rs.
//! Adapted for borrowed message parts and RustCrypto SHA-256 (package_manager#145).
//! <https://github.com/jedisct1/rust-minisign-verify/tree/98b672329991efbed8714b3ca8850670faaeddd8>

/* MIT License
Copyright (c) 2019-2026 Frank Denis

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
*/

use sha2::{Digest, Sha256};

const N: usize = 16;
const LAYERS: usize = 7;
const XMSS_HEIGHT: u32 = 9;
const FORS_TREES: usize = 14;
const FORS_HEIGHT: u32 = 12;
const WOTS_CHAINS: usize = 35;
const WOTS_MAX: u32 = 15;
const CONTEXT_MAX_BYTES: usize = 255;

const FORS_SIGNATURE_BYTES: usize = (1 + FORS_HEIGHT as usize) * N;
const XMSS_SIGNATURE_BYTES: usize = (WOTS_CHAINS + XMSS_HEIGHT as usize) * N;
const HYPERTREE_OFFSET: usize = N + FORS_TREES * FORS_SIGNATURE_BYTES;
const XMSS_LEAF_MASK: u64 = (1 << XMSS_HEIGHT) - 1;
const TREE_MASK: u64 = (1 << ((LAYERS - 1) * XMSS_HEIGHT as usize)) - 1;

const PUBLIC_KEY_BYTES: usize = 2 * N;
pub(super) const SIGNATURE_BYTES: usize = HYPERTREE_OFFSET + LAYERS * XMSS_SIGNATURE_BYTES;

const WOTS_HASH: u8 = 0;
const WOTS_PUBLIC_KEY: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;

// The last two fields of the compressed address depend on the hash operation.
#[derive(Clone, Copy)]
struct Address([u8; 22]);

impl Address {
    fn new(layer: usize, tree: u64) -> Self {
        let mut address = [0u8; 22];
        address[0] = layer as u8;
        address[1..9].copy_from_slice(&tree.to_be_bytes());
        Address(address)
    }

    fn with_type(&self, kind: u8, key_pair: u32) -> Self {
        let mut address = self.0;
        address[9] = kind;
        address[10..14].copy_from_slice(&key_pair.to_be_bytes());
        Address(address)
    }
}

// FIPS 205, section 11.2. Cache the first block, which contains the public seed.
struct Hasher(Sha256);

impl Hasher {
    fn new(public_seed: &[u8]) -> Self {
        Self(Sha256::new_with_prefix(public_seed).chain_update([0; 64 - N]))
    }

    fn hash(&self, address: &Address, first: u32, second: u32, input: &[&[u8]]) -> [u8; N] {
        let mut compressed = address.0;
        compressed[14..18].copy_from_slice(&first.to_be_bytes());
        compressed[18..22].copy_from_slice(&second.to_be_bytes());
        let mut hash = self.0.clone().chain_update(compressed);
        for part in input {
            hash.update(part);
        }
        hash.finalize()[..N].try_into().unwrap()
    }
}

struct State {
    hasher: Hasher,
    chains: [[u8; N]; WOTS_CHAINS],
    roots: [[u8; N]; FORS_TREES],
}

impl State {
    fn new(public_seed: &[u8]) -> Self {
        State {
            hasher: Hasher::new(public_seed),
            chains: [[0; N]; WOTS_CHAINS],
            roots: [[0; N]; FORS_TREES],
        }
    }

    // Each chain starts at the step that its message digit specifies.
    fn wots_public_key(
        &mut self,
        base: &Address,
        key_pair: u32,
        start: &[u32; WOTS_CHAINS],
    ) -> [u8; N] {
        let address = base.with_type(WOTS_HASH, key_pair);
        // Process independent chains at the same step together.
        for step in 0..WOTS_MAX {
            for (i, node) in self.chains.iter_mut().enumerate() {
                if step >= start[i] {
                    *node = self.hasher.hash(&address, i as u32, step, &[&node[..]]);
                }
            }
        }
        let address = base.with_type(WOTS_PUBLIC_KEY, key_pair);
        self.hasher
            .hash(&address, 0, 0, &[self.chains.as_flattened()])
    }
}

fn root_from_path(
    hasher: &Hasher,
    mut node: [u8; N],
    address: &Address,
    mut index: u32,
    path: &[u8],
) -> [u8; N] {
    for (height, sibling) in path.as_chunks::<N>().0.iter().enumerate() {
        let (left, right): (&[u8], &[u8]) = if index & 1 == 1 {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        index >>= 1;
        node = hasher.hash(address, height as u32 + 1, index, &[left, right]);
    }
    node
}

fn wots_digits(node: &[u8; N]) -> [u32; WOTS_CHAINS] {
    let mut digits = [0u32; WOTS_CHAINS];
    let mut checksum = 0u32;
    for (i, &b) in node.iter().enumerate() {
        digits[2 * i] = (b >> 4) as u32;
        digits[2 * i + 1] = (b & 0x0f) as u32;
        checksum += 2 * WOTS_MAX - digits[2 * i] - digits[2 * i + 1];
    }
    digits[2 * N] = (checksum >> 8) & 0x0f;
    digits[2 * N + 1] = (checksum >> 4) & 0x0f;
    digits[2 * N + 2] = checksum & 0x0f;
    digits
}

// A single MGF1 block supplies all 30 bytes of H_msg (FIPS 205, section 11.2.1).
fn select_keys(randomizer: &[u8], key: &[u8], message: Sha256) -> ([u32; FORS_TREES], u64, u32) {
    let digest = Sha256::new_with_prefix(randomizer)
        .chain_update(&key[..N])
        .chain_update(message.finalize())
        .chain_update([0u8; 4])
        .finalize();
    let mut fors_leaves = [0u32; FORS_TREES];
    for i in (0..FORS_TREES).step_by(2) {
        let b = &digest[i / 2 * 3..];
        fors_leaves[i] = (i as u32) << FORS_HEIGHT | (b[0] as u32) << 4 | (b[1] as u32) >> 4;
        fors_leaves[i + 1] =
            (i as u32 + 1) << FORS_HEIGHT | ((b[1] & 0x0f) as u32) << 8 | b[2] as u32;
    }
    // Bytes 21-27 select a 54-bit tree. The mask discards byte 20 and two more bits.
    let mut tree = [0u8; 8];
    tree.copy_from_slice(&digest[20..28]);
    let tree = u64::from_be_bytes(tree) & TREE_MASK;
    let key_pair = (u16::from_be_bytes([digest[28], digest[29]]) as u64 & XMSS_LEAF_MASK) as u32;
    (fors_leaves, tree, key_pair)
}

/// Start the hash of a message. The caller adds the message in chunks, then
/// gives the state to [`verify_slh_dsa`]. `None` for a context that is too long.
pub(super) fn start_message(
    key: &[u8; PUBLIC_KEY_BYTES],
    signature: &[u8; SIGNATURE_BYTES],
    context: &[u8],
) -> Option<Sha256> {
    if context.len() > CONTEXT_MAX_BYTES {
        return None;
    }
    Some(
        Sha256::new_with_prefix(&signature[..N])
            .chain_update(key)
            .chain_update([0, context.len() as u8])
            .chain_update(context),
    )
}

// Keep the SLH-DSA frame separate from the Ed25519 check in a hybrid signature.
#[inline(never)]
pub(super) fn verify_slh_dsa(
    key: &[u8; PUBLIC_KEY_BYTES],
    signature: &[u8; SIGNATURE_BYTES],
    message: Sha256,
) -> bool {
    let mut state = State::new(&key[..N]);
    let (fors_leaves, mut tree, mut key_pair) = select_keys(&signature[..N], key, message);

    let address = Address::new(0, tree);
    let tree_address = address.with_type(FORS_TREE, key_pair);
    for (i, &leaf) in fors_leaves.iter().enumerate() {
        let tree_signature =
            &signature[N + i * FORS_SIGNATURE_BYTES..N + (i + 1) * FORS_SIGNATURE_BYTES];
        let leaf_node = state
            .hasher
            .hash(&tree_address, 0, leaf, &[&tree_signature[..N]]);
        state.roots[i] = root_from_path(
            &state.hasher,
            leaf_node,
            &tree_address,
            leaf,
            &tree_signature[N..],
        );
    }
    let roots_address = address.with_type(FORS_ROOTS, key_pair);
    let mut node = state
        .hasher
        .hash(&roots_address, 0, 0, &[state.roots.as_flattened()]);

    for layer in 0..LAYERS {
        let layer_signature =
            &signature[HYPERTREE_OFFSET + layer * XMSS_SIGNATURE_BYTES..][..XMSS_SIGNATURE_BYTES];
        let address = Address::new(layer, tree);
        let digits = wots_digits(&node);
        state
            .chains
            .as_flattened_mut()
            .copy_from_slice(&layer_signature[..WOTS_CHAINS * N]);
        node = state.wots_public_key(&address, key_pair, &digits);
        let tree_address = address.with_type(TREE, 0);
        node = root_from_path(
            &state.hasher,
            node,
            &tree_address,
            key_pair,
            &layer_signature[WOTS_CHAINS * N..],
        );
        key_pair = (tree & XMSS_LEAF_MASK) as u32;
        tree >>= XMSS_HEIGHT;
    }
    node[..] == key[N..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify(
        key: &[u8; PUBLIC_KEY_BYTES],
        signature: &[u8; SIGNATURE_BYTES],
        parts: &[&[u8]],
        context: &[u8],
    ) -> bool {
        start_message(key, signature, context).is_some_and(|mut message| {
            for part in parts {
                message.update(part);
            }
            verify_slh_dsa(key, signature, message)
        })
    }

    #[test]
    fn verifies_nist_vector_in_parts_and_rejects_modified_signatures() {
        // NIST ACVP SLH-DSA-sigVer-FIPS205, group 19, test 258 (pure with context).
        let vector = include_bytes!("../../tests/fixtures/slh-dsa-sha2-128s-nist.bin");
        let (key, vector) = vector.split_first_chunk().unwrap();
        let (signature, vector) = vector.split_first_chunk().unwrap();
        let (message, context) = vector.split_at(762);
        let parts: &[&[u8]] = &[&message[..63], b"", &message[63..]];
        assert!(verify(key, signature, parts, context));
        // Upstream negative cases: a changed message and a changed public key
        // must both fail verification.
        let mut changed_message = [0u8; 762];
        changed_message.copy_from_slice(message);
        changed_message[0] ^= 1;
        assert!(!verify(key, signature, &[&changed_message], context));

        let mut changed_key = *key;
        changed_key[PUBLIC_KEY_BYTES - 1] ^= 1;
        assert!(!verify(&changed_key, signature, parts, context));

        assert!(!verify(key, signature, parts, b""));
        // Truncating the context length to one byte would preserve the signed bytes.
        let mut long_context = [0; 216 + 256];
        long_context[..216].copy_from_slice(context);
        long_context[216..].copy_from_slice(&message[..256]);
        assert!(!verify(key, signature, &[&message[256..]], &long_context));

        // Change the randomizer, a secret value and a sibling in each FORS tree,
        // then a chain and a sibling in every XMSS layer.
        let mut changed = *signature;
        let mut reject_change = |offset: usize| {
            changed[offset] ^= 1;
            assert!(!verify(key, &changed, parts, context), "byte {offset}");
            changed[offset] ^= 1;
        };
        reject_change(0);
        for start in (N..HYPERTREE_OFFSET).step_by(FORS_SIGNATURE_BYTES) {
            reject_change(start);
            reject_change(start + FORS_SIGNATURE_BYTES - 1);
        }
        for start in (HYPERTREE_OFFSET..SIGNATURE_BYTES).step_by(XMSS_SIGNATURE_BYTES) {
            reject_change(start);
            reject_change(start + XMSS_SIGNATURE_BYTES - 1);
        }
    }
}
