//! AEGIS-PQC On-Chain Canary Registry, Commit-Reveal Proof-of-Break,
//! SLH-DSA M-of-N Governance, and Trustless Merkle State Proof Verifier.
//!
//! Designed as `#![no_std]` + `alloc` so the exact same deterministic contract
//! logic compiles natively for local simulation/testing AND to
//! `wasm32-unknown-unknown` for CosmWasm / Substrate deployment.

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod canary;
pub mod governance;
pub mod merkle;
pub mod registry;
pub mod wasm_api;

use core::fmt;

/// Unified error type for on-chain canary, governance, and Merkle verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// No canary is registered for the requested algorithm.
    CanaryNotRegistered,
    /// Canary for this algorithm has already been triggered/claimed.
    CanaryAlreadyTriggered,
    /// No prior commit exists for this `(breaker, algo)` pair.
    CommitNotFound,
    /// Reveal was attempted before `min_reveal_delay_blocks` elapsed (anti-front-running).
    RevealTooEarly {
        earliest_block: u64,
        current_block: u64,
    },
    /// Reveal window has expired.
    RevealExpired {
        latest_block: u64,
        current_block: u64,
    },
    /// Revealed `(proof, salt, breaker, algo)` does not match the on-chain commitment hash.
    CommitmentMismatch,
    /// Submitted cryptographic Proof-of-Break failed verification against the decoy key.
    InvalidProofOfBreak,
    /// Governance attempted an illegal non-monotonic transition (e.g., reviving Compromised).
    NonMonotonicGovernanceTransition,
    /// Governance proposal epoch does not match current chain policy_epoch (replay protection).
    StaleGovernanceEpoch {
        expected: u64,
        got: u64,
    },
    /// Fewer than `threshold` valid distinct SLH-DSA guardian signatures provided.
    InsufficientGuardianSignatures {
        required: usize,
        valid: usize,
    },
    /// Duplicate guardian index in governance submission.
    DuplicateGuardianSignature,
    /// Invalid guardian index or malformed key/signature.
    InvalidGovernanceInput,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
