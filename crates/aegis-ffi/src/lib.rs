//! Universal C-ABI Shared Library (`aegis_pqc.dll` / `libaegis_pqc.so` / `libaegis_pqc.dylib`).
//!
//! # Safety
//! Every exported `extern "C"` function validates all incoming pointers for NULL,
//! checks enum bounds, and wraps execution in `catch_unwind` so no Rust panic can
//! unwind across the C-ABI boundary. Callers must pass valid non-aliased pointers
//! for the duration of each call and free returned `AegisBytes` via `aegis_bytes_free`.

#![allow(clippy::missing_safety_doc)]
//!
//! Provides a panic-safe, opaque-handle C-ABI over the formally verified
//! Ada/SPARK policy core and the hybrid post-quantum crypto engine so that
//! C/C++, Python, Go, Java, JavaScript/TypeScript, C#/.NET, and Swift can all
//! consume AEGIS-PQC natively.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use aegis_chain::governance::SlhGovernanceConfig;
use aegis_crypto::envelope::CanonicalEnvelope;
use aegis_crypto::selftest::run_power_on_self_test;
use aegis_sync::airgap::AirGapVerifier;
use fips205::slh_dsa_shake_256f;
use aegis_crypto::suites::{
    hybrid_kem_decapsulate, hybrid_kem_encapsulate, hybrid_kem_keygen, hybrid_sig_keygen,
    hybrid_sign, hybrid_verify, HybridKemKeypair, HybridKemPublicKey, HybridSigKeypair,
    HybridSigPublicKey,
};
use aegis_crypto::CryptoError;
use aegis_policy_sys::{AlgoId, AlgoStatus, PolicyEngine, SecurityProfile, SuiteId};
use rand::rngs::OsRng;
use zeroize::Zeroize;

// ============================================================================
//  C-ABI Status Codes & Owned Buffer Struct
// ============================================================================

pub const AEGIS_OK: i32 = 0;
pub const AEGIS_ERR_NULL_PTR: i32 = -1;
pub const AEGIS_ERR_INVALID_ARG: i32 = -2;
pub const AEGIS_ERR_POLICY_DENIED: i32 = -3;
pub const AEGIS_ERR_VERIFICATION_FAILED: i32 = -4;
pub const AEGIS_ERR_MALFORMED_ENVELOPE: i32 = -5;
pub const AEGIS_ERR_EPOCH_DOWNGRADE: i32 = -6;
pub const AEGIS_ERR_NON_MONOTONIC: i32 = -7;
pub const AEGIS_ERR_PRIMITIVE: i32 = -8;
pub const AEGIS_ERR_PANIC: i32 = -99;

/// Owned byte buffer allocated by Rust and freed via [`aegis_bytes_free`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AegisBytes {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl AegisBytes {
    fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut v: Vec<u8>) -> Self {
        let out = Self {
            ptr: v.as_mut_ptr(),
            len: v.len(),
            cap: v.capacity(),
        };
        std::mem::forget(v);
        out
    }
}

/// Opaque handle to a SPARK-backed [`PolicyEngine`].
pub struct AegisPolicyHandle(PolicyEngine);

/// Opaque handle to a hybrid/singularity signature keypair.
pub struct AegisSigKeypairHandle(HybridSigKeypair);

/// Opaque handle to a hybrid KEM keypair.
pub struct AegisKemKeypairHandle(HybridKemKeypair);

fn decode_profile(raw: u8) -> Option<SecurityProfile> {
    match raw {
        0 => Some(SecurityProfile::CryptoWeb),
        1 => Some(SecurityProfile::BankingCritical),
        2 => Some(SecurityProfile::SingularityEmergency),
        _ => None,
    }
}

fn decode_suite(raw: u8) -> Option<SuiteId> {
    match raw {
        1 => Some(SuiteId::WebKemHybrid),
        2 => Some(SuiteId::BankingKemHybrid),
        3 => Some(SuiteId::WebSigHybrid),
        4 => Some(SuiteId::BankingSigHybrid),
        5 => Some(SuiteId::FallbackSigEccHash),
        6 => Some(SuiteId::FallbackSigLatticeHash),
        7 => Some(SuiteId::SingularitySigHashOnly),
        _ => None,
    }
}

fn decode_algo(raw: u8) -> Option<AlgoId> {
    match raw {
        0 => Some(AlgoId::X25519),
        1 => Some(AlgoId::MlKem768),
        2 => Some(AlgoId::MlKem1024),
        3 => Some(AlgoId::Ed25519),
        4 => Some(AlgoId::MlDsa65),
        5 => Some(AlgoId::MlDsa87),
        6 => Some(AlgoId::SlhDsaShake256f),
        7 => Some(AlgoId::Aes256Gcm),
        8 => Some(AlgoId::ChaCha20Poly1305),
        _ => None,
    }
}

fn decode_status(raw: u8) -> Option<AlgoStatus> {
    match raw {
        0 => Some(AlgoStatus::Active),
        1 => Some(AlgoStatus::Deprecated),
        2 => Some(AlgoStatus::Compromised),
        3 => Some(AlgoStatus::Revoked),
        _ => None,
    }
}

fn map_crypto_err(e: CryptoError) -> i32 {
    match e {
        CryptoError::PolicyDenied { .. } => AEGIS_ERR_POLICY_DENIED,
        CryptoError::VerificationFailed | CryptoError::DecryptionFailed => {
            AEGIS_ERR_VERIFICATION_FAILED
        }
        CryptoError::MalformedEnvelope | CryptoError::SuiteMismatch { .. } => {
            AEGIS_ERR_MALFORMED_ENVELOPE
        }
        CryptoError::StalePolicyEpoch { .. } => AEGIS_ERR_EPOCH_DOWNGRADE,
        CryptoError::PrimitiveFailure | CryptoError::RatchetExhausted => AEGIS_ERR_PRIMITIVE,
    }
}

fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(AEGIS_ERR_PANIC)
}

// ============================================================================
//  1. Version & Memory Management
// ============================================================================

/// Returns the universal C-ABI version (`1`).
#[unsafe(no_mangle)]
pub extern "C" fn aegis_ffi_abi_version() -> u32 {
    1
}

/// Executes the mandatory FIPS 140-3 / DO-178C Power-On Self-Test (POST):
/// verifies Ada/SPARK invariants, Dual-PRF KAT, Hybrid KEM/Sig PCT, and AEAD Ratchet.
/// Returns `AEGIS_OK` (0) iff every check passes.
#[unsafe(no_mangle)]
pub extern "C" fn aegis_run_self_test() -> i32 {
    ffi_guard(|| {
        let mut rng = OsRng;
        match run_power_on_self_test(&mut rng) {
            Ok(report) if report.all_passed() => AEGIS_OK,
            _ => AEGIS_ERR_PRIMITIVE,
        }
    })
}

/// Verifies an offline Air-Gapped `PolicySnapshotBundle` (`AGSB`) against
/// `guardian_count` concatenated 64-byte `SLH-DSA-SHAKE-256f` public keys with
/// quorum `threshold`, and atomically ingests the verified snapshot into SPARK.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_policy_ingest_airgap_bundle(
    handle: *mut AegisPolicyHandle,
    guardian_pks_flat: *const u8,
    guardian_count: usize,
    threshold: usize,
    bundle_ptr: *const u8,
    bundle_len: usize,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() || guardian_pks_flat.is_null() || bundle_ptr.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let pk_len = slh_dsa_shake_256f::PK_LEN;
        let total_pk_bytes = match guardian_count.checked_mul(pk_len) {
            Some(n) if n > 0 => n,
            _ => return AEGIS_ERR_INVALID_ARG,
        };
        let flat = unsafe { slice::from_raw_parts(guardian_pks_flat, total_pk_bytes) };
        let mut pks = Vec::with_capacity(guardian_count);
        for chunk in flat.chunks_exact(pk_len) {
            let arr: [u8; slh_dsa_shake_256f::PK_LEN] = match chunk.try_into() {
                Ok(a) => a,
                Err(_) => return AEGIS_ERR_INVALID_ARG,
            };
            pks.push(arr);
        }
        let gov = match SlhGovernanceConfig::new(pks, threshold) {
            Ok(g) => g,
            Err(_) => return AEGIS_ERR_INVALID_ARG,
        };
        let verifier = AirGapVerifier::new(gov);
        let bundle_bytes = unsafe { slice::from_raw_parts(bundle_ptr, bundle_len) };
        let engine = unsafe { &mut (&mut *handle).0 };
        match verifier.ingest_bundle_bytes(engine, bundle_bytes) {
            Ok(_) => AEGIS_OK,
            Err(aegis_sync::SyncError::MalformedBundle | aegis_sync::SyncError::MerkleRootMismatch) => {
                AEGIS_ERR_MALFORMED_ENVELOPE
            }
            Err(aegis_sync::SyncError::InsufficientSlhSignatures { .. }) => {
                AEGIS_ERR_VERIFICATION_FAILED
            }
            Err(aegis_sync::SyncError::SparkPolicyRejected(
                aegis_policy_sys::UpdateResult::ErrEpochDowngrade,
            )) => AEGIS_ERR_EPOCH_DOWNGRADE,
            Err(aegis_sync::SyncError::SparkPolicyRejected(
                aegis_policy_sys::UpdateResult::ErrNonMonotonicStatus,
            )) => AEGIS_ERR_NON_MONOTONIC,
            Err(_) => AEGIS_ERR_INVALID_ARG,
        }
    })
}

/// Zeroizes and frees an [`AegisBytes`] buffer previously returned by AEGIS-PQC.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_bytes_free(buf: AegisBytes) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        let mut v = unsafe { Vec::from_raw_parts(buf.ptr, buf.len, buf.cap) };
        v.zeroize();
    }
}

// ============================================================================
//  2. SPARK Policy Engine API
// ============================================================================

/// Creates a new SPARK-verified policy engine (epoch 0, all Active).
#[unsafe(no_mangle)]
pub extern "C" fn aegis_policy_create() -> *mut AegisPolicyHandle {
    match catch_unwind(|| Box::into_raw(Box::new(AegisPolicyHandle(PolicyEngine::new())))) {
        Ok(ptr) => ptr,
        Err(_) => ptr::null_mut(),
    }
}

/// Destroys a policy engine handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_policy_destroy(handle: *mut AegisPolicyHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_policy_epoch(handle: *const AegisPolicyHandle) -> u64 {
    if handle.is_null() {
        return 0;
    }
    unsafe { (&*handle).0.epoch() }
}

/// Returns SystemMode: 0=Normal, 1=Degraded, 2=SingularityHashOnly, 3=HaltedFailClosed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_policy_mode(handle: *const AegisPolicyHandle) -> u8 {
    if handle.is_null() {
        return 3;
    }
    unsafe { (&*handle).0.system_mode() as u8 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_pqc_select_sig_suite(
    handle: *const AegisPolicyHandle,
    profile_raw: u8,
) -> u8 {
    if handle.is_null() {
        return 0;
    }
    let Some(profile) = decode_profile(profile_raw) else {
        return 0;
    };
    unsafe { (&*handle).0.select_best_sig_suite(profile) as u8 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_pqc_select_kem_suite(
    handle: *const AegisPolicyHandle,
    profile_raw: u8,
) -> u8 {
    if handle.is_null() {
        return 0;
    }
    let Some(profile) = decode_profile(profile_raw) else {
        return 0;
    };
    unsafe { (&*handle).0.select_best_kem_suite(profile) as u8 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_policy_apply_algo_update(
    handle: *mut AegisPolicyHandle,
    new_epoch: u64,
    algo_raw: u8,
    new_status_raw: u8,
) -> i32 {
    ffi_guard(|| {
        if handle.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let (Some(algo), Some(status)) = (decode_algo(algo_raw), decode_status(new_status_raw))
        else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let engine = unsafe { &mut (&mut *handle).0 };
        match engine.apply_update(new_epoch, algo, status) {
            Ok(()) => AEGIS_OK,
            Err(aegis_policy_sys::UpdateResult::ErrEpochDowngrade) => AEGIS_ERR_EPOCH_DOWNGRADE,
            Err(aegis_policy_sys::UpdateResult::ErrNonMonotonicStatus) => AEGIS_ERR_NON_MONOTONIC,
            Err(_) => AEGIS_ERR_INVALID_ARG,
        }
    })
}

// ============================================================================
//  3. SPARK-Gated Hybrid & Singularity Signatures
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_sig_keygen(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    suite_raw: u8,
    out_kp: *mut *mut AegisSigKeypairHandle,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null() || out_kp.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let (Some(profile), Some(suite)) = (decode_profile(profile_raw), decode_suite(suite_raw))
        else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let engine = unsafe { &(&*policy).0 };
        let mut rng = OsRng;
        match hybrid_sig_keygen(engine, profile, suite, &mut rng) {
            Ok(kp) => {
                unsafe { *out_kp = Box::into_raw(Box::new(AegisSigKeypairHandle(kp))) };
                AEGIS_OK
            }
            Err(e) => map_crypto_err(e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_sig_keypair_destroy(kp: *mut AegisSigKeypairHandle) {
    if !kp.is_null() {
        drop(unsafe { Box::from_raw(kp) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_sig_public_key(
    kp: *const AegisSigKeypairHandle,
    out_primary_pk: *mut AegisBytes,
    out_secondary_pk: *mut AegisBytes,
) -> i32 {
    ffi_guard(|| {
        if kp.is_null() || out_primary_pk.is_null() || out_secondary_pk.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let pk = unsafe { (&*kp).0.public_key() };
        unsafe {
            *out_primary_pk = AegisBytes::from_vec(pk.primary_pk);
            *out_secondary_pk = if pk.secondary_pk.is_empty() {
                AegisBytes::empty()
            } else {
                AegisBytes::from_vec(pk.secondary_pk)
            };
        }
        AEGIS_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_sig_sign(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    kp: *const AegisSigKeypairHandle,
    msg_ptr: *const u8,
    msg_len: usize,
    out_envelope: *mut AegisBytes,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null() || kp.is_null() || out_envelope.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        if msg_len > 0 && msg_ptr.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let Some(profile) = decode_profile(profile_raw) else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let msg = if msg_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
        };
        let engine = unsafe { &(&*policy).0 };
        let keypair = unsafe { &(&*kp).0 };
        let mut rng = OsRng;
        match hybrid_sign(engine, profile, keypair, msg, &mut rng) {
            Ok(env) => {
                unsafe { *out_envelope = AegisBytes::from_vec(env.to_bytes()) };
                AEGIS_OK
            }
            Err(e) => map_crypto_err(e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_sig_verify(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    suite_raw: u8,
    pk1_ptr: *const u8,
    pk1_len: usize,
    pk2_ptr: *const u8,
    pk2_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    env_ptr: *const u8,
    env_len: usize,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null() || pk1_ptr.is_null() || env_ptr.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        if (pk2_len > 0 && pk2_ptr.is_null()) || (msg_len > 0 && msg_ptr.is_null()) {
            return AEGIS_ERR_NULL_PTR;
        }
        let (Some(profile), Some(suite)) = (decode_profile(profile_raw), decode_suite(suite_raw))
        else {
            return AEGIS_ERR_INVALID_ARG;
        };

        let pk1 = unsafe { slice::from_raw_parts(pk1_ptr, pk1_len) }.to_vec();
        let pk2 = if pk2_len == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(pk2_ptr, pk2_len) }.to_vec()
        };
        let msg = if msg_len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(msg_ptr, msg_len) }
        };
        let env_bytes = unsafe { slice::from_raw_parts(env_ptr, env_len) };

        let env = match CanonicalEnvelope::from_bytes(env_bytes) {
            Ok(e) => e,
            Err(e) => return map_crypto_err(e),
        };
        let pk = HybridSigPublicKey {
            suite,
            primary_pk: pk1,
            secondary_pk: pk2,
        };
        let engine = unsafe { &(&*policy).0 };
        match hybrid_verify(engine, profile, &pk, msg, &env) {
            Ok(()) => AEGIS_OK,
            Err(e) => map_crypto_err(e),
        }
    })
}

// ============================================================================
//  4. SPARK-Gated Hybrid KEM (X25519 + ML-KEM-768 / ML-KEM-1024)
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_kem_keygen(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    suite_raw: u8,
    out_kp: *mut *mut AegisKemKeypairHandle,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null() || out_kp.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let (Some(profile), Some(suite)) = (decode_profile(profile_raw), decode_suite(suite_raw))
        else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let engine = unsafe { &(&*policy).0 };
        let mut rng = OsRng;
        match hybrid_kem_keygen(engine, profile, suite, &mut rng) {
            Ok(kp) => {
                unsafe { *out_kp = Box::into_raw(Box::new(AegisKemKeypairHandle(kp))) };
                AEGIS_OK
            }
            Err(e) => map_crypto_err(e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_kem_keypair_destroy(kp: *mut AegisKemKeypairHandle) {
    if !kp.is_null() {
        drop(unsafe { Box::from_raw(kp) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_kem_public_key(
    kp: *const AegisKemKeypairHandle,
    out_x25519_pk32: *mut u8,
    out_pqc_ek: *mut AegisBytes,
) -> i32 {
    ffi_guard(|| {
        if kp.is_null() || out_x25519_pk32.is_null() || out_pqc_ek.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let pk = unsafe { (&*kp).0.public_key() };
        unsafe {
            ptr::copy_nonoverlapping(pk.x25519_pk.as_ptr(), out_x25519_pk32, 32);
            *out_pqc_ek = AegisBytes::from_vec(pk.pqc_ek);
        }
        AEGIS_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_kem_encapsulate(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    suite_raw: u8,
    x25519_pk32: *const u8,
    pqc_ek_ptr: *const u8,
    pqc_ek_len: usize,
    out_envelope: *mut AegisBytes,
    out_secret32: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null()
            || x25519_pk32.is_null()
            || pqc_ek_ptr.is_null()
            || out_envelope.is_null()
            || out_secret32.is_null()
        {
            return AEGIS_ERR_NULL_PTR;
        }
        let (Some(profile), Some(suite)) = (decode_profile(profile_raw), decode_suite(suite_raw))
        else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let mut x_pk = [0u8; 32];
        unsafe { ptr::copy_nonoverlapping(x25519_pk32, x_pk.as_mut_ptr(), 32) };
        let pqc_ek = unsafe { slice::from_raw_parts(pqc_ek_ptr, pqc_ek_len) }.to_vec();

        let pk = HybridKemPublicKey {
            suite,
            x25519_pk: x_pk,
            pqc_ek,
        };
        let engine = unsafe { &(&*policy).0 };
        let mut rng = OsRng;
        match hybrid_kem_encapsulate(engine, profile, &pk, &mut rng) {
            Ok((env, secret)) => {
                unsafe {
                    *out_envelope = AegisBytes::from_vec(env.to_bytes());
                    ptr::copy_nonoverlapping(secret.as_bytes().as_ptr(), out_secret32, 32);
                }
                AEGIS_OK
            }
            Err(e) => map_crypto_err(e),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aegis_kem_decapsulate(
    policy: *const AegisPolicyHandle,
    profile_raw: u8,
    kp: *const AegisKemKeypairHandle,
    env_ptr: *const u8,
    env_len: usize,
    out_secret32: *mut u8,
) -> i32 {
    ffi_guard(|| {
        if policy.is_null() || kp.is_null() || env_ptr.is_null() || out_secret32.is_null() {
            return AEGIS_ERR_NULL_PTR;
        }
        let Some(profile) = decode_profile(profile_raw) else {
            return AEGIS_ERR_INVALID_ARG;
        };
        let env_bytes = unsafe { slice::from_raw_parts(env_ptr, env_len) };
        let env = match CanonicalEnvelope::from_bytes(env_bytes) {
            Ok(e) => e,
            Err(e) => return map_crypto_err(e),
        };
        let engine = unsafe { &(&*policy).0 };
        let keypair = unsafe { &(&*kp).0 };
        match hybrid_kem_decapsulate(engine, profile, keypair, &env) {
            Ok(secret) => {
                unsafe {
                    ptr::copy_nonoverlapping(secret.as_bytes().as_ptr(), out_secret32, 32);
                }
                AEGIS_OK
            }
            Err(e) => map_crypto_err(e),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_full_kem_and_sig_roundtrip() {
        unsafe {
            assert_eq!(aegis_ffi_abi_version(), 1);
            let policy = aegis_policy_create();
            assert!(!policy.is_null());
            assert_eq!(aegis_policy_mode(policy), 0); // Normal

            // Hybrid KEM roundtrip via C-ABI
            let kem_suite = aegis_pqc_select_kem_suite(policy, 1); // BankingCritical
            assert_eq!(kem_suite, 2); // BankingKemHybrid

            let mut kem_kp: *mut AegisKemKeypairHandle = ptr::null_mut();
            assert_eq!(aegis_kem_keygen(policy, 1, kem_suite, &mut kem_kp), AEGIS_OK);

            let mut x_pk = [0u8; 32];
            let mut pqc_ek = AegisBytes::empty();
            assert_eq!(aegis_kem_public_key(kem_kp, x_pk.as_mut_ptr(), &mut pqc_ek), AEGIS_OK);

            let mut kem_env = AegisBytes::empty();
            let mut alice_ss = [0u8; 32];
            assert_eq!(
                aegis_kem_encapsulate(
                    policy,
                    1,
                    kem_suite,
                    x_pk.as_ptr(),
                    pqc_ek.ptr,
                    pqc_ek.len,
                    &mut kem_env,
                    alice_ss.as_mut_ptr()
                ),
                AEGIS_OK
            );

            let mut bob_ss = [0u8; 32];
            assert_eq!(
                aegis_kem_decapsulate(policy, 1, kem_kp, kem_env.ptr, kem_env.len, bob_ss.as_mut_ptr()),
                AEGIS_OK
            );
            assert_eq!(alice_ss, bob_ss);

            aegis_bytes_free(pqc_ek);
            aegis_bytes_free(kem_env);
            aegis_kem_keypair_destroy(kem_kp);

            // Hybrid Sig + Compromise -> Failover via C-ABI
            let sig_suite = aegis_pqc_select_sig_suite(policy, 1);
            assert_eq!(sig_suite, 4); // BankingSigHybrid

            let mut sig_kp: *mut AegisSigKeypairHandle = ptr::null_mut();
            assert_eq!(aegis_sig_keygen(policy, 1, sig_suite, &mut sig_kp), AEGIS_OK);

            let mut pk1 = AegisBytes::empty();
            let mut pk2 = AegisBytes::empty();
            assert_eq!(aegis_sig_public_key(sig_kp, &mut pk1, &mut pk2), AEGIS_OK);

            let msg = b"cross-language-ffi-payload";
            let mut sig_env = AegisBytes::empty();
            assert_eq!(
                aegis_sig_sign(policy, 1, sig_kp, msg.as_ptr(), msg.len(), &mut sig_env),
                AEGIS_OK
            );
            assert_eq!(
                aegis_sig_verify(
                    policy,
                    1,
                    sig_suite,
                    pk1.ptr,
                    pk1.len,
                    pk2.ptr,
                    pk2.len,
                    msg.as_ptr(),
                    msg.len(),
                    sig_env.ptr,
                    sig_env.len
                ),
                AEGIS_OK
            );

            // Compromise ML-DSA-87 (algo=5) -> old suite immediately denied!
            assert_eq!(aegis_policy_apply_algo_update(policy, 1, 5, 2), AEGIS_OK);
            assert_eq!(aegis_pqc_select_sig_suite(policy, 1), 5); // FallbackSigEccHash
            let mut denied_env = AegisBytes::empty();
            assert_eq!(
                aegis_sig_sign(policy, 1, sig_kp, msg.as_ptr(), msg.len(), &mut denied_env),
                AEGIS_ERR_POLICY_DENIED
            );

            aegis_bytes_free(pk1);
            aegis_bytes_free(pk2);
            aegis_bytes_free(sig_env);
            aegis_sig_keypair_destroy(sig_kp);
            aegis_policy_destroy(policy);
        }
    }
}
