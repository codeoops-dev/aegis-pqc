//! AEGIS-PQC Hybrid Post-Quantum Cryptographic Engine (`#![no_std]`).
//!
//! Every cryptographic operation in this crate is strictly gated by the
//! formally verified Ada/SPARK policy core (`aegis-policy-sys`).

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod audit;
pub mod combiner;
pub mod envelope;
pub mod integrity;
pub mod keystore;
pub mod memory;
pub mod selftest;
pub mod suites;

use aegis_policy_sys::{SuiteId, SystemMode};
use core::fmt;

/// Unified error type for AEGIS-PQC cryptographic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Operation was rejected by the formally verified Ada/SPARK policy core.
    PolicyDenied {
        suite: SuiteId,
        mode: SystemMode,
    },
    /// Envelope suite_id did not match the expected keypair or operation.
    SuiteMismatch {
        expected: SuiteId,
        actual: SuiteId,
    },
    /// Envelope policy_epoch is older than the local minimum policy epoch.
    StalePolicyEpoch {
        envelope_epoch: u64,
        current_epoch: u64,
    },
    /// Canonical binary envelope parsing failed (bad magic, version, length, or trailing bytes).
    MalformedEnvelope,
    /// Underlying PQC or classical primitive failed (key generation, encapsulation, or signing).
    PrimitiveFailure,
    /// Hybrid signature verification failed (constant-time combined check).
    VerificationFailed,
    /// AEAD authenticated decryption failed.
    DecryptionFailed,
    /// Forward-secrecy ratchet counter exhausted.
    RatchetExhausted,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyDenied { suite, mode } => {
                write!(f, "SPARK policy denied suite {:?} in mode {:?}", suite, mode)
            }
            Self::SuiteMismatch { expected, actual } => {
                write!(f, "suite mismatch: expected {:?}, got {:?}", expected, actual)
            }
            Self::StalePolicyEpoch {
                envelope_epoch,
                current_epoch,
            } => write!(
                f,
                "stale policy epoch: envelope={}, local={}",
                envelope_epoch, current_epoch
            ),
            Self::MalformedEnvelope => write!(f, "malformed canonical envelope"),
            Self::PrimitiveFailure => write!(f, "cryptographic primitive failure"),
            Self::VerificationFailed => write!(f, "hybrid signature verification failed"),
            Self::DecryptionFailed => write!(f, "AEAD decryption failed"),
            Self::RatchetExhausted => write!(f, "session ratchet counter exhausted"),
        }
    }
}
