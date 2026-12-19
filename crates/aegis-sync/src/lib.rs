//! Multi-path Policy Synchronization for AEGIS-PQC (`#![no_std]` + `alloc`):
//!
//! 1. **Online Trustless Light Client (`online`):**
//!    Verifies sequential block headers and SHA3-256 Merkle inclusion proofs
//!    with ZERO trust in RPC providers, then feeds verified updates into SPARK.
//! 2. **Air-Gapped Offline Snapshot Bundles (`airgap`):**
//!    Produces and verifies self-contained binary `PolicySnapshotBundle`s
//!    signed by M-of-N `SLH-DSA-SHAKE-256f` guardians for banking/military
//!    air-gapped environments (transferable via file, cartridge, or QR).
//! 3. **Ready-to-Use Node Profiles (`profiles`):**
//!    `CryptoWeb`, `BankingCritical`, and `SingularityEmergency`.

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod airgap;
pub mod online;
pub mod persistence;
pub mod profiles;
pub mod transport;

use aegis_policy_sys::UpdateResult;
use core::fmt;

/// Unified error type for online light-client and air-gapped synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// Block header height did not advance monotonically or prev_header_hash mismatched.
    InvalidHeaderChain,
    /// Block header policy_epoch attempted a downgrade.
    EpochDowngrade,
    /// Merkle inclusion proof failed cryptographic verification against the header state_root.
    InvalidMerkleProof,
    /// Air-gapped snapshot bundle bytes were malformed, truncated, or had trailing garbage.
    MalformedBundle,
    /// Recomputed Merkle root of the bundle's status table did not match `bundle.merkle_root`.
    MerkleRootMismatch,
    /// Fewer than `threshold` valid distinct SLH-DSA-SHAKE-256f guardian signatures.
    InsufficientSlhSignatures {
        required: usize,
        valid: usize,
    },
    /// Duplicate guardian index in snapshot bundle.
    DuplicateGuardian,
    /// Invalid guardian index or configuration.
    InvalidGuardian,
    /// Ada/SPARK policy core rejected the update (e.g., non-monotonic rollback).
    SparkPolicyRejected(UpdateResult),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
