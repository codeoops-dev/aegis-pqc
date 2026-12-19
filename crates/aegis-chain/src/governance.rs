//! M-of-N SLH-DSA-SHAKE-256f Multi-Sig Governance.
//!
//! **Critical Security Invariant:**
//! Governance guardians are strictly restricted to monotonic forward
//! deprecation/revocation (`Active -> Deprecated`, or `Compromised -> Revoked`).
//! Even a unanimous N-of-N guardian quorum can **NEVER** revert a `Compromised`
//! or `Revoked` algorithm back to `Active` or `Deprecated`.

use alloc::vec::Vec;
use aegis_policy_sys::{AlgoId, AlgoStatus};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{SerDes as SlhSerDes, Verifier as SlhVerifier};
use sha3::{Digest, Sha3_256};

use crate::ChainError;

pub const GOV_PROPOSAL_DOMAIN: &[u8] = b"AEGIS-GOV-PROPOSAL-V1";

/// Governance guardian set backed by stateless hash-based `SLH-DSA-SHAKE-256f`.
#[derive(Debug, Clone)]
pub struct SlhGovernanceConfig {
    pub guardian_pks: Vec<[u8; slh_dsa_shake_256f::PK_LEN]>,
    pub threshold: usize,
}

/// A single guardian's `SLH-DSA-SHAKE-256f` signature on a governance proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianSignature {
    pub guardian_index: usize,
    pub signature: Vec<u8>,
}

/// Computes the canonical 32-byte digest signed by governance guardians.
pub fn governance_proposal_digest(
    expected_epoch: u64,
    algo: AlgoId,
    target_status: AlgoStatus,
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(GOV_PROPOSAL_DOMAIN);
    hasher.update(expected_epoch.to_be_bytes());
    hasher.update([algo as u8, target_status as u8]);
    hasher.finalize().into()
}

impl SlhGovernanceConfig {
    pub fn new(
        guardian_pks: Vec<[u8; slh_dsa_shake_256f::PK_LEN]>,
        threshold: usize,
    ) -> Result<Self, ChainError> {
        if threshold == 0 || threshold > guardian_pks.len() {
            return Err(ChainError::InvalidGovernanceInput);
        }
        Ok(Self {
            guardian_pks,
            threshold,
        })
    }

    /// Verifies that at least `threshold` distinct guardians signed the
    /// proposal digest using `SLH-DSA-SHAKE-256f`.
    pub fn verify_quorum(
        &self,
        expected_epoch: u64,
        algo: AlgoId,
        target_status: AlgoStatus,
        signatures: &[GuardianSignature],
    ) -> Result<(), ChainError> {
        let digest = governance_proposal_digest(expected_epoch, algo, target_status);
        let mut seen = Vec::with_capacity(signatures.len());
        let mut valid_count = 0usize;

        for sig in signatures {
            if sig.guardian_index >= self.guardian_pks.len() {
                return Err(ChainError::InvalidGovernanceInput);
            }
            if seen.contains(&sig.guardian_index) {
                return Err(ChainError::DuplicateGuardianSignature);
            }
            seen.push(sig.guardian_index);

            let Ok(sig_arr): Result<[u8; slh_dsa_shake_256f::SIG_LEN], _> =
                sig.signature.as_slice().try_into()
            else {
                continue;
            };
            let Ok(pk) =
                slh_dsa_shake_256f::PublicKey::try_from_bytes(&self.guardian_pks[sig.guardian_index])
            else {
                continue;
            };
            if pk.verify(&digest, &sig_arr, GOV_PROPOSAL_DOMAIN) {
                valid_count += 1;
            }
        }

        if valid_count >= self.threshold {
            Ok(())
        } else {
            Err(ChainError::InsufficientGuardianSignatures {
                required: self.threshold,
                valid: valid_count,
            })
        }
    }
}
