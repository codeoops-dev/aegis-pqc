//! Cryptographic Canary (Bounty-Backed Commit-Reveal Proof-of-Break).
//!
//! Each active algorithm has a decoy public key (NUMS / MPC-generated with no
//! known private key) locked on-chain with a bounty. If an adversary breaks
//! the algorithm, they submit:
//! 1. **Commit:** `SHA3-256(DOMAIN || breaker || algo || proof_bytes || salt)`
//! 2. **Reveal (after `min_reveal_delay_blocks`):** `(proof_bytes, salt)`
//!
//! Because the commitment binds `breaker`'s address and requires a block delay,
//! mempool front-runners cannot steal the proof and claim the bounty.

use alloc::vec::Vec;
use aegis_policy_sys::AlgoId;
use ed25519_dalek::{Signature as EdSig, Verifier as _, VerifyingKey as EdPk};
use fips203::traits::{Decaps, SerDes as KemSerDes};
use fips203::{ml_kem_1024, ml_kem_768};
use fips204::traits::{SerDes as DsaSerDes, Verifier as DsaVerifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{SerDes as SlhSerDes, Verifier as SlhVerifier};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret as X25519Sk};

pub const CANARY_COMMIT_DOMAIN: &[u8] = b"AEGIS-CANARY-COMMIT-V1";
pub const CANARY_SIG_CONTEXT: &[u8] = b"AEGIS-CANARY-CHALLENGE-V1";

/// 32-byte on-chain account / breaker address.
pub type Address = [u8; 32];

/// On-chain configuration of a decoy canary for a specific algorithm.
#[derive(Debug, Clone)]
pub struct CanaryConfig {
    pub algo: AlgoId,
    /// Decoy public key (for signatures and X25519) or challenge ciphertext (for ML-KEM).
    pub decoy_public_key: Vec<u8>,
    /// Challenge message that must be forged (for signatures) or expected
    /// `SHA3-256(shared_secret)` (for ML-KEM).
    pub challenge: [u8; 32],
    /// Escrowed bounty paid atomically to the first valid breaker.
    pub bounty_amount: u128,
    /// Minimum block delay between Commit and Reveal (prevents same-block front-running).
    pub min_reveal_delay_blocks: u64,
    /// Maximum blocks after Commit during which Reveal is accepted.
    pub max_reveal_window_blocks: u64,
    /// Set to `true` atomically once broken.
    pub triggered: bool,
}

/// Stored commit record for a breaker attempting to claim a canary bounty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryCommit {
    pub breaker: Address,
    pub algo: AlgoId,
    pub commitment: [u8; 32],
    pub commit_block: u64,
}

/// Computes the anti-front-running commitment hash binding the breaker's address,
/// target algorithm, proof bytes, and 32-byte random salt.
pub fn compute_canary_commitment(
    breaker: &Address,
    algo: AlgoId,
    proof_bytes: &[u8],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(CANARY_COMMIT_DOMAIN);
    hasher.update(breaker);
    hasher.update([algo as u8]);
    hasher.update((proof_bytes.len() as u32).to_be_bytes());
    hasher.update(proof_bytes);
    hasher.update(salt);
    hasher.finalize().into()
}

/// Verifies a revealed cryptographic Proof-of-Break against the registered
/// [`CanaryConfig`].
///
/// - For Signature algos (`Ed25519`, `MlDsa65`, `MlDsa87`, `SlhDsaShake256f`):
///   `proof_bytes` must be a valid signature over `config.challenge` under `config.decoy_public_key`.
/// - For `X25519`:
///   `proof_bytes` must be the 32-byte secret key whose public key equals `config.decoy_public_key`.
/// - For `MlKem768` / `MlKem1024`:
///   `proof_bytes` must be the decapsulation key (`dk`) that decapsulates
///   `config.decoy_public_key` (challenge ciphertext) to a secret whose SHA3-256
///   equals `config.challenge`.
pub fn verify_proof_of_break(config: &CanaryConfig, proof_bytes: &[u8]) -> bool {
    match config.algo {
        AlgoId::Ed25519 => {
            let Ok(pk_arr): Result<[u8; 32], _> = config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; 64], _> = proof_bytes.try_into() else {
                return false;
            };
            let Ok(vk) = EdPk::from_bytes(&pk_arr) else {
                return false;
            };
            let sig = EdSig::from_bytes(&sig_arr);
            vk.verify(&config.challenge, &sig).is_ok()
        }
        AlgoId::MlDsa65 => {
            let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> =
                config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = proof_bytes.try_into() else {
                return false;
            };
            let Ok(vk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            vk.verify(&config.challenge, &sig_arr, CANARY_SIG_CONTEXT)
        }
        AlgoId::MlDsa87 => {
            let Ok(pk_arr): Result<[u8; ml_dsa_87::PK_LEN], _> =
                config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; ml_dsa_87::SIG_LEN], _> = proof_bytes.try_into() else {
                return false;
            };
            let Ok(vk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            vk.verify(&config.challenge, &sig_arr, CANARY_SIG_CONTEXT)
        }
        AlgoId::SlhDsaShake256f => {
            let Ok(pk_arr): Result<[u8; slh_dsa_shake_256f::PK_LEN], _> =
                config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(sig_arr): Result<[u8; slh_dsa_shake_256f::SIG_LEN], _> = proof_bytes.try_into()
            else {
                return false;
            };
            let Ok(vk) = slh_dsa_shake_256f::PublicKey::try_from_bytes(&pk_arr) else {
                return false;
            };
            vk.verify(&config.challenge, &sig_arr, CANARY_SIG_CONTEXT)
        }
        AlgoId::X25519 => {
            let Ok(sk_arr): Result<[u8; 32], _> = proof_bytes.try_into() else {
                return false;
            };
            let sk = X25519Sk::from(sk_arr);
            let derived_pk = X25519Pk::from(&sk).to_bytes();
            derived_pk.as_slice() == config.decoy_public_key.as_slice()
        }
        AlgoId::MlKem768 => {
            let Ok(ct_arr): Result<[u8; ml_kem_768::CT_LEN], _> =
                config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(dk_arr): Result<[u8; ml_kem_768::DK_LEN], _> = proof_bytes.try_into() else {
                return false;
            };
            let Ok(ct) = ml_kem_768::CipherText::try_from_bytes(ct_arr) else {
                return false;
            };
            let Ok(dk) = ml_kem_768::DecapsKey::try_from_bytes(dk_arr) else {
                return false;
            };
            let Ok(ss) = dk.try_decaps(&ct) else {
                return false;
            };
            let digest: [u8; 32] = Sha3_256::digest(ss.into_bytes()).into();
            digest == config.challenge
        }
        AlgoId::MlKem1024 => {
            let Ok(ct_arr): Result<[u8; ml_kem_1024::CT_LEN], _> =
                config.decoy_public_key.as_slice().try_into()
            else {
                return false;
            };
            let Ok(dk_arr): Result<[u8; ml_kem_1024::DK_LEN], _> = proof_bytes.try_into() else {
                return false;
            };
            let Ok(ct) = ml_kem_1024::CipherText::try_from_bytes(ct_arr) else {
                return false;
            };
            let Ok(dk) = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr) else {
                return false;
            };
            let Ok(ss) = dk.try_decaps(&ct) else {
                return false;
            };
            let digest: [u8; 32] = Sha3_256::digest(ss.into_bytes()).into();
            digest == config.challenge
        }
        AlgoId::Aes256Gcm | AlgoId::ChaCha20Poly1305 => {
            // Symmetric canary: preimage whose SHA3-256 matches `config.challenge`.
            if proof_bytes.len() != 32 {
                return false;
            }
            let digest: [u8; 32] = Sha3_256::digest(proof_bytes).into();
            digest == config.challenge
        }
    }
}
