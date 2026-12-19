//! Anti-Rollback Persistent Policy Store (`#![no_std]` + `alloc`, atomic file I/O under `std`).
//!
//! Solves the reboot-rollback problem: seals the Ada/SPARK `PolicyEngine` state
//! (`policy_epoch` + all 9 algorithm statuses) with `HKDF-SHA3-512` + `AES-256-GCM`
//! under a device/TPM KEK. On reboot, [`restore_policy_state`] verifies the AEAD
//! tag, enforces `stored_epoch >= min_monotonic_epoch` (e.g., from a TPM NV
//! monotonic counter), and restores all `Compromised`/`Revoked` locks into a
//! fresh `PolicyEngine` with a new 128-bit SipHash-2-4 boot seal key.

use alloc::vec::Vec;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use aegis_policy_sys::{AlgoStatus, PolicyEngine, ALGO_COUNT};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha3::Sha3_512;
use zeroize::Zeroize;

use crate::SyncError;

pub const PERSIST_MAGIC: [u8; 4] = *b"AGPS";
pub const PERSIST_VERSION: u8 = 1;
const PERSIST_DOMAIN: &[u8] = b"AEGIS-PQC-PERSIST-POLICY-V1";

fn status_from_u8(v: u8) -> Result<AlgoStatus, SyncError> {
    match v {
        0 => Ok(AlgoStatus::Active),
        1 => Ok(AlgoStatus::Deprecated),
        2 => Ok(AlgoStatus::Compromised),
        3 => Ok(AlgoStatus::Revoked),
        _ => Err(SyncError::MalformedBundle),
    }
}

fn derive_persist_key(device_kek: &[u8], salt: &[u8; 32]) -> Result<[u8; 32], SyncError> {
    if device_kek.len() < 32 {
        return Err(SyncError::MalformedBundle);
    }
    let hk = Hkdf::<Sha3_512>::new(Some(salt), device_kek);
    let mut key = [0u8; 32];
    hk.expand(PERSIST_DOMAIN, &mut key)
        .map_err(|_| SyncError::MalformedBundle)?;
    Ok(key)
}

/// Seals the current SPARK `PolicyEngine` epoch and statuses into an
/// authenticated binary blob (`AGPS`).
pub fn seal_policy_state<R: RngCore + CryptoRng>(
    device_kek: &[u8],
    policy: &PolicyEngine,
    rng: &mut R,
) -> Result<Vec<u8>, SyncError> {
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let mut key = derive_persist_key(device_kek, &salt)?;
    let cipher = Aes256Gcm::new((&key).into());
    key.zeroize();

    let epoch = policy.epoch();
    let raw_statuses = policy.raw_statuses();

    // Plaintext = epoch (8B BE) || statuses (9B)
    let mut pt = [0u8; 8 + ALGO_COUNT];
    pt[0..8].copy_from_slice(&epoch.to_be_bytes());
    pt[8..8 + ALGO_COUNT].copy_from_slice(&raw_statuses);

    // AAD = magic || version || epoch
    let mut aad = [0u8; 13];
    aad[0..4].copy_from_slice(&PERSIST_MAGIC);
    aad[4] = PERSIST_VERSION;
    aad[5..13].copy_from_slice(&epoch.to_be_bytes());

    let ct = cipher
        .encrypt(
            AesNonce::from_slice(&nonce_bytes),
            Payload { msg: &pt, aad: &aad },
        )
        .map_err(|_| SyncError::MalformedBundle)?;

    let mut blob = Vec::with_capacity(61 + ct.len());
    blob.extend_from_slice(&PERSIST_MAGIC);
    blob.push(PERSIST_VERSION);
    blob.extend_from_slice(&epoch.to_be_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Decrypts and verifies a persisted `AGPS` blob, enforces anti-rollback
/// (`stored_epoch >= min_monotonic_epoch`), and restores the state into a fresh
/// Ada/SPARK `PolicyEngine` (with a fresh CSPRNG 128-bit SipHash-2-4 boot key).
pub fn restore_policy_state(
    device_kek: &[u8],
    blob: &[u8],
    min_monotonic_epoch: u64,
) -> Result<PolicyEngine, SyncError> {
    // 4 magic + 1 ver + 8 epoch + 32 salt + 12 nonce + 4 ct_len = 61
    if blob.len() < 61 || blob[0..4] != PERSIST_MAGIC || blob[4] != PERSIST_VERSION {
        return Err(SyncError::MalformedBundle);
    }

    let header_epoch = u64::from_be_bytes(
        blob[5..13]
            .try_into()
            .map_err(|_| SyncError::MalformedBundle)?,
    );
    if header_epoch < min_monotonic_epoch {
        return Err(SyncError::EpochDowngrade);
    }

    let salt: [u8; 32] = blob[13..45]
        .try_into()
        .map_err(|_| SyncError::MalformedBundle)?;
    let nonce_bytes: [u8; 12] = blob[45..57]
        .try_into()
        .map_err(|_| SyncError::MalformedBundle)?;
    let ct_len = u32::from_be_bytes(
        blob[57..61]
            .try_into()
            .map_err(|_| SyncError::MalformedBundle)?,
    ) as usize;

    if blob.len() - 61 != ct_len {
        return Err(SyncError::MalformedBundle);
    }

    let mut key = derive_persist_key(device_kek, &salt)?;
    let cipher = Aes256Gcm::new((&key).into());
    key.zeroize();

    let mut aad = [0u8; 13];
    aad[0..4].copy_from_slice(&PERSIST_MAGIC);
    aad[4] = PERSIST_VERSION;
    aad[5..13].copy_from_slice(&header_epoch.to_be_bytes());

    let pt = cipher
        .decrypt(
            AesNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &blob[61..],
                aad: &aad,
            },
        )
        .map_err(|_| SyncError::MalformedBundle)?;

    if pt.len() != 8 + ALGO_COUNT {
        return Err(SyncError::MalformedBundle);
    }
    let pt_epoch = u64::from_be_bytes(
        pt[0..8]
            .try_into()
            .map_err(|_| SyncError::MalformedBundle)?,
    );
    if pt_epoch != header_epoch || pt_epoch < min_monotonic_epoch {
        return Err(SyncError::EpochDowngrade);
    }

    let mut statuses = [AlgoStatus::Active; ALGO_COUNT];
    for i in 0..ALGO_COUNT {
        statuses[i] = status_from_u8(pt[8 + i])?;
    }

    let mut engine = PolicyEngine::new();
    engine
        .apply_snapshot(pt_epoch, statuses)
        .map_err(SyncError::SparkPolicyRejected)?;

    Ok(engine)
}

/// Atomic on-disk persistence (refuses to overwrite a newer epoch on disk).
#[cfg(feature = "std")]
pub fn save_policy_file_atomic<R: RngCore + CryptoRng>(
    path: &std::path::Path,
    device_kek: &[u8],
    policy: &PolicyEngine,
    rng: &mut R,
) -> Result<(), SyncError> {
    if path.exists()
        && let Ok(existing_bytes) = std::fs::read(path)
        && let Ok(existing) = restore_policy_state(device_kek, &existing_bytes, 0)
        && policy.epoch() < existing.epoch()
    {
        return Err(SyncError::EpochDowngrade);
    }

    let blob = seal_policy_state(device_kek, policy, rng)?;
    let tmp_path = path.with_extension("agps.tmp");
    std::fs::write(&tmp_path, &blob).map_err(|_| SyncError::MalformedBundle)?;
    std::fs::rename(&tmp_path, path).map_err(|_| SyncError::MalformedBundle)?;
    Ok(())
}

#[cfg(feature = "std")]
pub fn load_policy_file(
    path: &std::path::Path,
    device_kek: &[u8],
    min_monotonic_epoch: u64,
) -> Result<PolicyEngine, SyncError> {
    let bytes = std::fs::read(path).map_err(|_| SyncError::MalformedBundle)?;
    restore_policy_state(device_kek, &bytes, min_monotonic_epoch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_policy_sys::{AlgoId, SecurityProfile, SuiteId};
    use rand::rngs::OsRng;

    #[test]
    fn persistence_survives_reboot_and_blocks_rollback_or_tamper() {
        let mut rng = OsRng;
        let device_kek = [0x99u8; 32];

        // 1. Pre-reboot: ML-DSA-87 compromised at epoch 42.
        let mut before_reboot = PolicyEngine::new();
        before_reboot
            .apply_update(42, AlgoId::MlDsa87, AlgoStatus::Compromised)
            .unwrap();

        let blob = seal_policy_state(&device_kek, &before_reboot, &mut rng).unwrap();

        // 2. Post-reboot: restore into fresh PolicyEngine with TPM min_epoch = 42.
        let after_reboot = restore_policy_state(&device_kek, &blob, 42).unwrap();
        assert_eq!(after_reboot.epoch(), 42);
        assert_eq!(
            after_reboot.select_best_sig_suite(SecurityProfile::BankingCritical),
            SuiteId::FallbackSigEccHash
        );
        assert!(!after_reboot.is_suite_authorized(
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid
        ));

        // 3. Rollback attack: restoring epoch 42 when TPM monotonic counter is 43 MUST fail!
        assert_eq!(
            restore_policy_state(&device_kek, &blob, 43),
            Err(SyncError::EpochDowngrade)
        );

        // 4. Tamper attack: flipping 1 byte of the persisted blob MUST fail!
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            restore_policy_state(&device_kek, &tampered, 0),
            Err(SyncError::MalformedBundle)
        );
    }
}
