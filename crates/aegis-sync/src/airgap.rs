//! Air-Gapped / Offline Policy Snapshot Bundles (`SLH-DSA-SHAKE-256f` Multi-Sig).
//!
//! Designed for banking, defense, and air-gapped HSM environments with zero
//! internet access. An online exporter seals the on-chain policy state + Merkle
//! root into a canonical binary [`PolicySnapshotBundle`] signed by M-of-N
//! `SLH-DSA-SHAKE-256f` guardians. The air-gapped node ingests the raw bytes
//! (via USB/cartridge/QR/file), verifies both the Merkle root and the SLH-DSA
//! quorum offline, and atomically updates its local Ada/SPARK [`PolicyEngine`].

use alloc::vec::Vec;
use aegis_chain::governance::{GuardianSignature, SlhGovernanceConfig};
use aegis_chain::merkle::PolicyMerkleTree;
use aegis_policy_sys::{AlgoStatus, PolicyEngine, ALGO_COUNT};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{SerDes as SlhSerDes, Verifier as SlhVerifier};
use sha3::{Digest, Sha3_256};

use crate::SyncError;

pub const BUNDLE_MAGIC: [u8; 4] = *b"AGSB";
pub const BUNDLE_VERSION: u8 = 1;
pub const AIRGAP_SNAPSHOT_DOMAIN: &[u8] = b"AEGIS-AIRGAP-SNAPSHOT-V1";

fn status_from_u8(v: u8) -> Result<AlgoStatus, SyncError> {
    match v {
        0 => Ok(AlgoStatus::Active),
        1 => Ok(AlgoStatus::Deprecated),
        2 => Ok(AlgoStatus::Compromised),
        3 => Ok(AlgoStatus::Revoked),
        _ => Err(SyncError::MalformedBundle),
    }
}

/// Self-contained, canonical, offline-verifiable policy snapshot bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshotBundle {
    pub policy_epoch: u64,
    pub block_height: u64,
    pub statuses: [AlgoStatus; ALGO_COUNT],
    pub merkle_root: [u8; 32],
    pub guardian_signatures: Vec<GuardianSignature>,
}

impl PolicySnapshotBundle {
    /// Computes the canonical 32-byte digest signed by `SLH-DSA-SHAKE-256f`
    /// guardians for this snapshot bundle.
    pub fn signing_digest(
        policy_epoch: u64,
        block_height: u64,
        statuses: &[AlgoStatus; ALGO_COUNT],
        merkle_root: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(AIRGAP_SNAPSHOT_DOMAIN);
        hasher.update(policy_epoch.to_be_bytes());
        hasher.update(block_height.to_be_bytes());
        for s in statuses {
            hasher.update([*s as u8]);
        }
        hasher.update(merkle_root);
        hasher.finalize().into()
    }

    /// Constructs a bundle from chain state and guardian signatures.
    pub fn build(
        policy_epoch: u64,
        block_height: u64,
        statuses: [AlgoStatus; ALGO_COUNT],
        guardian_signatures: Vec<GuardianSignature>,
    ) -> Self {
        let merkle_root = PolicyMerkleTree::from_statuses(policy_epoch, &statuses).root();
        Self {
            policy_epoch,
            block_height,
            statuses,
            merkle_root,
            guardian_signatures,
        }
    }

    /// Serializes the bundle into a deterministic binary format suitable for
    /// air-gapped transfer (file, optical media, or chunked QR codes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.guardian_signatures.len() * 50_000);
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.extend_from_slice(&self.policy_epoch.to_be_bytes());
        out.extend_from_slice(&self.block_height.to_be_bytes());
        for s in &self.statuses {
            out.push(*s as u8);
        }
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(&(self.guardian_signatures.len() as u16).to_be_bytes());

        for sig in &self.guardian_signatures {
            out.extend_from_slice(&(sig.guardian_index as u16).to_be_bytes());
            out.extend_from_slice(&(sig.signature.len() as u32).to_be_bytes());
            out.extend_from_slice(&sig.signature);
        }
        out
    }

    /// Strictly decodes a canonical binary snapshot bundle, rejecting malformed
    /// headers, invalid enum tags, truncation, or trailing bytes.
    pub fn from_bytes(input: &[u8]) -> Result<Self, SyncError> {
        // Fixed header: 4 (magic) + 1 (ver) + 8 (epoch) + 8 (height) + 9 (statuses) + 32 (root) + 2 (sig_count) = 64
        if input.len() < 64 {
            return Err(SyncError::MalformedBundle);
        }
        if input[0..4] != BUNDLE_MAGIC || input[4] != BUNDLE_VERSION {
            return Err(SyncError::MalformedBundle);
        }

        let policy_epoch = u64::from_be_bytes(
            input[5..13]
                .try_into()
                .map_err(|_| SyncError::MalformedBundle)?,
        );
        let block_height = u64::from_be_bytes(
            input[13..21]
                .try_into()
                .map_err(|_| SyncError::MalformedBundle)?,
        );

        let mut statuses = [AlgoStatus::Active; ALGO_COUNT];
        for i in 0..ALGO_COUNT {
            statuses[i] = status_from_u8(input[21 + i])?;
        }

        let merkle_root: [u8; 32] = input[30..62]
            .try_into()
            .map_err(|_| SyncError::MalformedBundle)?;

        let sig_count = u16::from_be_bytes(
            input[62..64]
                .try_into()
                .map_err(|_| SyncError::MalformedBundle)?,
        ) as usize;

        let mut cursor = 64usize;
        let mut guardian_signatures = Vec::with_capacity(sig_count);

        for _ in 0..sig_count {
            if input.len().saturating_sub(cursor) < 6 {
                return Err(SyncError::MalformedBundle);
            }
            let guardian_index = u16::from_be_bytes(
                input[cursor..cursor + 2]
                    .try_into()
                    .map_err(|_| SyncError::MalformedBundle)?,
            ) as usize;
            cursor += 2;

            let sig_len = u32::from_be_bytes(
                input[cursor..cursor + 4]
                    .try_into()
                    .map_err(|_| SyncError::MalformedBundle)?,
            ) as usize;
            cursor += 4;

            if input.len().saturating_sub(cursor) < sig_len {
                return Err(SyncError::MalformedBundle);
            }
            let signature = input[cursor..cursor + sig_len].to_vec();
            cursor += sig_len;

            guardian_signatures.push(GuardianSignature {
                guardian_index,
                signature,
            });
        }

        if cursor != input.len() {
            // Strict canonical decoding: reject trailing garbage bytes.
            return Err(SyncError::MalformedBundle);
        }

        Ok(Self {
            policy_epoch,
            block_height,
            statuses,
            merkle_root,
            guardian_signatures,
        })
    }
}

/// Offline / Air-Gapped verifier that updates a local Ada/SPARK [`PolicyEngine`]
/// solely from `SLH-DSA-SHAKE-256f`-signed [`PolicySnapshotBundle`] bytes.
#[derive(Debug, Clone)]
pub struct AirGapVerifier {
    guardians: SlhGovernanceConfig,
}

impl AirGapVerifier {
    pub fn new(guardians: SlhGovernanceConfig) -> Self {
        Self { guardians }
    }

    /// Verifies raw snapshot bundle bytes completely offline and atomically
    /// applies the snapshot to the local Ada/SPARK [`PolicyEngine`].
    pub fn ingest_bundle_bytes(
        &self,
        policy: &mut PolicyEngine,
        bundle_bytes: &[u8],
    ) -> Result<PolicySnapshotBundle, SyncError> {
        let bundle = PolicySnapshotBundle::from_bytes(bundle_bytes)?;

        // 1. Verify internal Merkle root consistency.
        let recomputed_root =
            PolicyMerkleTree::from_statuses(bundle.policy_epoch, &bundle.statuses).root();
        if recomputed_root != bundle.merkle_root {
            return Err(SyncError::MerkleRootMismatch);
        }

        // 2. Verify M-of-N distinct SLH-DSA-SHAKE-256f guardian signatures.
        let digest = PolicySnapshotBundle::signing_digest(
            bundle.policy_epoch,
            bundle.block_height,
            &bundle.statuses,
            &bundle.merkle_root,
        );

        let mut seen = Vec::with_capacity(bundle.guardian_signatures.len());
        let mut valid_count = 0usize;

        for sig in &bundle.guardian_signatures {
            if sig.guardian_index >= self.guardians.guardian_pks.len() {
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
                &self.guardians.guardian_pks[sig.guardian_index],
            ) else {
                continue;
            };
            if pk.verify(&digest, &sig_arr, AIRGAP_SNAPSHOT_DOMAIN) {
                valid_count += 1;
            }
        }

        if valid_count < self.guardians.threshold {
            return Err(SyncError::InsufficientSlhSignatures {
                required: self.guardians.threshold,
                valid: valid_count,
            });
        }

        // 3. Atomically ingest into Ada/SPARK PolicyEngine (enforces monotonic lattice).
        policy
            .apply_snapshot(bundle.policy_epoch, bundle.statuses)
            .map_err(SyncError::SparkPolicyRejected)?;

        Ok(bundle)
    }
}
