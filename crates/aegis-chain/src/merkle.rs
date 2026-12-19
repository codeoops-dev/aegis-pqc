//! Domain-separated SHA3-256 Merkle State Tree and Light-Client Proof Verifier.
//!
//! Allows any online or air-gapped node to verify an algorithm's status at a
//! given `policy_epoch` directly against a block header's `state_root` without
//! trusting any RPC provider.

use alloc::vec::Vec;
use aegis_policy_sys::{AlgoId, AlgoStatus, ALGO_COUNT};
use sha3::{Digest, Sha3_256};

const LEAF_DOMAIN: u8 = 0x00;
const NODE_DOMAIN: u8 = 0x01;
const TREE_LEAVES: usize = 16; // Next power of 2 >= ALGO_COUNT (9)

/// Computes the domain-separated leaf hash for `(epoch, algo_idx, status_byte)`.
pub fn hash_leaf(epoch: u64, algo_idx: u8, status_byte: u8) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update([LEAF_DOMAIN]);
    hasher.update(epoch.to_be_bytes());
    hasher.update([algo_idx, status_byte]);
    hasher.finalize().into()
}

/// Computes the domain-separated internal Merkle node hash.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update([NODE_DOMAIN]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Merkle inclusion proof for a single algorithm's status at `epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleInclusionProof {
    pub epoch: u64,
    pub algo: AlgoId,
    pub status: AlgoStatus,
    pub leaf_index: usize,
    pub siblings: Vec<[u8; 32]>,
}

/// Complete fixed-depth (depth 4, 16-leaf) binary Merkle tree over the
/// 9-algorithm policy status table.
#[derive(Debug, Clone)]
pub struct PolicyMerkleTree {
    epoch: u64,
    statuses: [AlgoStatus; ALGO_COUNT],
    levels: Vec<Vec<[u8; 32]>>,
}

impl PolicyMerkleTree {
    /// Builds the deterministic Merkle tree for `(epoch, statuses)`.
    pub fn from_statuses(epoch: u64, statuses: &[AlgoStatus; ALGO_COUNT]) -> Self {
        let mut leaves = Vec::with_capacity(TREE_LEAVES);
        for (i, st) in statuses.iter().enumerate() {
            leaves.push(hash_leaf(epoch, i as u8, *st as u8));
        }
        // Deterministic padding leaves for indices 9..16
        for i in ALGO_COUNT..TREE_LEAVES {
            leaves.push(hash_leaf(epoch, i as u8, 0xFF));
        }

        let mut levels = Vec::with_capacity(5);
        levels.push(leaves);

        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(hash_node(&pair[0], &pair[1]));
            }
            levels.push(next);
        }

        Self {
            epoch,
            statuses: *statuses,
            levels,
        }
    }

    /// Returns the 32-byte Merkle state root committed in the block header.
    #[inline]
    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// Generates an inclusion proof for `algo`.
    pub fn prove(&self, algo: AlgoId) -> MerkleInclusionProof {
        let mut idx = algo as usize;
        let mut siblings = Vec::with_capacity(4);

        for level in &self.levels[..self.levels.len() - 1] {
            let sibling_idx = idx ^ 1;
            siblings.push(level[sibling_idx]);
            idx >>= 1;
        }

        MerkleInclusionProof {
            epoch: self.epoch,
            algo,
            status: self.statuses[algo as usize],
            leaf_index: algo as usize,
            siblings,
        }
    }
}

/// Trustless light-client verification of a [`MerkleInclusionProof`] against
/// a block header's `expected_root`.
pub fn verify_inclusion_proof(expected_root: &[u8; 32], proof: &MerkleInclusionProof) -> bool {
    if proof.leaf_index >= ALGO_COUNT || proof.leaf_index != proof.algo as usize {
        return false;
    }
    if proof.siblings.len() != 4 {
        return false;
    }

    let mut current = hash_leaf(proof.epoch, proof.algo as u8, proof.status as u8);
    let mut idx = proof.leaf_index;

    for sibling in &proof.siblings {
        current = if idx & 1 == 0 {
            hash_node(&current, sibling)
        } else {
            hash_node(sibling, &current)
        };
        idx >>= 1;
    }

    &current == expected_root
}
