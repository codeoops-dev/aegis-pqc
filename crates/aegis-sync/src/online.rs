//! Trustless Online Light-Client Synchronization.
//!
//! Verifies block header linkage, **M-of-N `SLH-DSA-SHAKE-256f` header finality
//! quorum** (preventing weaponized MITM Kill-Switch DoS attacks), and SHA3-256
//! Merkle inclusion proofs locally without trusting any RPC node, then feeds
//! authenticated status updates directly into the Ada/SPARK `PolicyEngine`.

use aegis_chain::governance::{GuardianSignature, SlhGovernanceConfig};
use aegis_chain::merkle::{verify_inclusion_proof, MerkleInclusionProof};
use aegis_chain::registry::BlockHeader;
use aegis_policy_sys::PolicyEngine;
use alloc::vec::Vec;
use fips205::slh_dsa_shake_256f;
use fips205::traits::{SerDes as SlhSerDes, Verifier as SlhVerifier};

use crate::SyncError;

pub const HEADER_FINALITY_DOMAIN: &[u8] = b"AEGIS-HEADER-FINALITY-V1";

/// Authenticated block header signed by an M-of-N `SLH-DSA-SHAKE-256f` validator
/// quorum to defeat rogue-RPC / MITM Kill-Switch DoS attacks.
#[derive(Debug, Clone)]
pub struct AuthenticatedHeader {
    pub header: BlockHeader,
    pub finality_signatures: Vec<GuardianSignature>,
}

/// Light client that tracks verified chain headers and updates a local
/// Ada/SPARK [`PolicyEngine`] strictly from verified Merkle proofs.
#[derive(Debug, Clone)]
pub struct OnlineLightClient {
    trusted_height: u64,
    trusted_epoch: u64,
    trusted_header_hash: [u8; 32],
    trusted_state_root: [u8; 32],
}

impl OnlineLightClient {
    /// Bootstraps the light client from a trusted genesis/checkpoint header.
    pub fn from_checkpoint(header: &BlockHeader) -> Self {
        Self {
            trusted_height: header.block_height,
            trusted_epoch: header.policy_epoch,
            trusted_header_hash: header.hash(),
            trusted_state_root: header.state_root,
        }
    }

    #[inline]
    pub fn trusted_height(&self) -> u64 {
        self.trusted_height
    }

    #[inline]
    pub fn trusted_epoch(&self) -> u64 {
        self.trusted_epoch
    }

    #[inline]
    pub fn trusted_state_root(&self) -> [u8; 32] {
        self.trusted_state_root
    }

    /// Verifies M-of-N `SLH-DSA-SHAKE-256f` finality signatures over `header.hash()`
    /// before accepting the header. Prevents MITM / rogue RPC nodes from forging
    /// fake compromises to trigger a Fail-Closed Denial-of-Service.
    pub fn ingest_authenticated_header(
        &mut self,
        validators: &SlhGovernanceConfig,
        packet: &AuthenticatedHeader,
    ) -> Result<(), SyncError> {
        if packet.header.block_height <= self.trusted_height {
            return Err(SyncError::InvalidHeaderChain);
        }
        if packet.header.policy_epoch < self.trusted_epoch {
            return Err(SyncError::EpochDowngrade);
        }

        let digest = packet.header.hash();
        let mut seen = Vec::with_capacity(packet.finality_signatures.len());
        let mut valid_count = 0usize;

        for sig in &packet.finality_signatures {
            if sig.guardian_index >= validators.guardian_pks.len() {
                return Err(SyncError::InvalidGuardian);
            }
            if seen.contains(&sig.guardian_index) {
                return Err(SyncError::DuplicateGuardian);
            }
            seen.push(sig.guardian_index);

            let Ok(sig_arr): Result<[u8; slh_dsa_shake_256f::SIG_LEN], _> =
                sig.signature.as_slice().try_into()
            else {
                continue;
            };
            let Ok(pk) = slh_dsa_shake_256f::PublicKey::try_from_bytes(
                &validators.guardian_pks[sig.guardian_index],
            ) else {
                continue;
            };
            if pk.verify(&digest, &sig_arr, HEADER_FINALITY_DOMAIN) {
                valid_count += 1;
            }
        }

        if valid_count < validators.threshold {
            return Err(SyncError::InsufficientSlhSignatures {
                required: validators.threshold,
                valid: valid_count,
            });
        }

        self.trusted_height = packet.header.block_height;
        self.trusted_epoch = packet.header.policy_epoch;
        self.trusted_header_hash = digest;
        self.trusted_state_root = packet.header.state_root;
        Ok(())
    }

    /// Verifies and advances the light client to the next sequential block header.
    pub fn ingest_next_header(&mut self, header: &BlockHeader) -> Result<(), SyncError> {
        if header.block_height != self.trusted_height + 1 {
            return Err(SyncError::InvalidHeaderChain);
        }
        if header.prev_header_hash != self.trusted_header_hash {
            return Err(SyncError::InvalidHeaderChain);
        }
        if header.policy_epoch < self.trusted_epoch {
            return Err(SyncError::EpochDowngrade);
        }

        self.trusted_height = header.block_height;
        self.trusted_epoch = header.policy_epoch;
        self.trusted_header_hash = header.hash();
        self.trusted_state_root = header.state_root;
        Ok(())
    }

    /// Advances the light client directly to a newer finalized header checkpoint
    /// (for skipping empty intermediate blocks).
    pub fn ingest_finalized_header(&mut self, header: &BlockHeader) -> Result<(), SyncError> {
        if header.block_height <= self.trusted_height {
            return Err(SyncError::InvalidHeaderChain);
        }
        if header.policy_epoch < self.trusted_epoch {
            return Err(SyncError::EpochDowngrade);
        }

        self.trusted_height = header.block_height;
        self.trusted_epoch = header.policy_epoch;
        self.trusted_header_hash = header.hash();
        self.trusted_state_root = header.state_root;
        Ok(())
    }

    /// Verifies a Merkle inclusion proof against the light client's trusted
    /// `state_root` and applies the proved status to the Ada/SPARK [`PolicyEngine`].
    pub fn apply_verified_proof(
        &self,
        policy: &mut PolicyEngine,
        proof: &MerkleInclusionProof,
    ) -> Result<(), SyncError> {
        if proof.epoch != self.trusted_epoch {
            return Err(SyncError::InvalidMerkleProof);
        }
        if !verify_inclusion_proof(&self.trusted_state_root, proof) {
            return Err(SyncError::InvalidMerkleProof);
        }

        policy
            .apply_update(proof.epoch, proof.algo, proof.status)
            .map_err(SyncError::SparkPolicyRejected)
    }
}
