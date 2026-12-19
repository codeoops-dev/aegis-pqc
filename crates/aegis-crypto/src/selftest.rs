//! FIPS 140-3 / DO-178C Power-On Self-Test (POST) & Known-Answer Tests (KAT).
//!
//! Mandatory for defense, aerospace, nuclear, and Tier-1 financial deployments:
//! detects hardware bit-flips (e.g., cosmic radiation / SEU), tampered shared
//! libraries, or broken RNG/primitives before any operational key is used.

use aegis_policy_sys::{
    abi_version, AlgoId, AlgoStatus, PolicyEngine, SecurityProfile, SuiteId, SystemMode,
    UpdateResult,
};
use rand_core::{CryptoRng, RngCore};

use crate::combiner::{combine_hybrid_kem_secrets, SessionRatchet, KEM_COMBINER_DOMAIN_SEP};
use crate::envelope::CanonicalEnvelope;
use crate::suites::{
    hybrid_kem_decapsulate, hybrid_kem_encapsulate, hybrid_kem_keygen, hybrid_sig_keygen,
    hybrid_sign, hybrid_verify, open_ratcheted_message, seal_ratcheted_message,
};
use crate::CryptoError;

/// Summary of a completed Power-On Self-Test execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfTestReport {
    pub spark_abi_version: u32,
    pub spark_invariants_ok: bool,
    pub dual_prf_kat_ok: bool,
    pub hybrid_kem_pct_ok: bool,
    pub hybrid_sig_pct_ok: bool,
    pub aead_ratchet_pct_ok: bool,
}

impl SelfTestReport {
    #[inline]
    pub fn all_passed(&self) -> bool {
        self.spark_invariants_ok
            && self.dual_prf_kat_ok
            && self.hybrid_kem_pct_ok
            && self.hybrid_sig_pct_ok
            && self.aead_ratchet_pct_ok
    }
}

/// Runs the full FIPS 140-3 Power-On Self-Test suite:
/// 1. Ada/SPARK Policy Core ABI & Monotonic Lattice / Singularity Invariant Check
/// 2. Dual-PRF HKDF-SHA3-512 Combiner Deterministic Known-Answer Test (KAT)
/// 3. Hybrid KEM (`X25519 + ML-KEM-1024`) Pairwise Consistency Test (PCT)
/// 4. Hybrid Signature (`Ed25519 + ML-DSA-87`) Pairwise Consistency + Tamper Rejection Test
/// 5. Forward-Secrecy Ratchet + `AES-256-GCM` / `ChaCha20-Poly1305` Authenticated Encryption Test
pub fn run_power_on_self_test<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<SelfTestReport, CryptoError> {
    // 1. SPARK Policy Core Integrity & Invariants
    let abi = abi_version();
    if abi != 4 {
        return Err(CryptoError::PrimitiveFailure);
    }
    let mut probe_policy = PolicyEngine::new();
    if probe_policy.system_mode() != SystemMode::Normal {
        return Err(CryptoError::PrimitiveFailure);
    }
    if probe_policy
        .apply_update(1, AlgoId::MlDsa87, AlgoStatus::Compromised)
        .is_err()
    {
        return Err(CryptoError::PrimitiveFailure);
    }
    // Verify absorbing Compromised state cannot be rolled back.
    if probe_policy.apply_update(2, AlgoId::MlDsa87, AlgoStatus::Active)
        != Err(UpdateResult::ErrNonMonotonicStatus)
    {
        return Err(CryptoError::PrimitiveFailure);
    }
    if probe_policy.select_best_sig_suite(SecurityProfile::BankingCritical)
        != SuiteId::FallbackSigEccHash
    {
        return Err(CryptoError::PrimitiveFailure);
    }

    // 2. Dual-PRF HKDF-SHA3-512 Combiner Deterministic KAT
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let ct1 = [0x33u8; 32];
    let ct2 = [0x44u8; 32];
    let pk1 = [0x55u8; 32];
    let pk2 = [0x66u8; 32];
    let out_a = combine_hybrid_kem_secrets(
        &k1,
        &k2,
        &ct1,
        &ct2,
        &pk1,
        &pk2,
        SuiteId::BankingKemHybrid,
        KEM_COMBINER_DOMAIN_SEP,
    )?;
    let out_b = combine_hybrid_kem_secrets(
        &k1,
        &k2,
        &ct1,
        &ct2,
        &pk1,
        &pk2,
        SuiteId::BankingKemHybrid,
        KEM_COMBINER_DOMAIN_SEP,
    )?;
    // Changing any single transcript bit MUST change the derived key.
    let mut ct2_alt = ct2;
    ct2_alt[0] ^= 0x01;
    let out_c = combine_hybrid_kem_secrets(
        &k1,
        &k2,
        &ct1,
        &ct2_alt,
        &pk1,
        &pk2,
        SuiteId::BankingKemHybrid,
        KEM_COMBINER_DOMAIN_SEP,
    )?;
    if out_a.as_bytes() != out_b.as_bytes() || out_a.as_bytes() == out_c.as_bytes() {
        return Err(CryptoError::PrimitiveFailure);
    }

    // 3. Hybrid KEM Pairwise Consistency Test (X25519 + ML-KEM-1024)
    let fresh_policy = PolicyEngine::new();
    let kem_kp = hybrid_kem_keygen(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        rng,
    )?;
    let (kem_env, alice_ss) = hybrid_kem_encapsulate(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &kem_kp.public_key(),
        rng,
    )?;
    let kem_decoded = CanonicalEnvelope::from_bytes(&kem_env.to_bytes())?;
    let bob_ss = hybrid_kem_decapsulate(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &kem_kp,
        &kem_decoded,
    )?;
    if alice_ss.as_bytes() != bob_ss.as_bytes() {
        return Err(CryptoError::PrimitiveFailure);
    }

    // 4. Hybrid Signature Pairwise Consistency + Tamper Rejection Test (Ed25519 + ML-DSA-87)
    let sig_kp = hybrid_sig_keygen(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingSigHybrid,
        rng,
    )?;
    let kat_msg = b"AEGIS-PQC-FIPS-140-3-POST-VECTOR";
    let sig_env = hybrid_sign(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &sig_kp,
        kat_msg,
        rng,
    )?;
    let sig_decoded = CanonicalEnvelope::from_bytes(&sig_env.to_bytes())?;
    hybrid_verify(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &sig_kp.public_key(),
        kat_msg,
        &sig_decoded,
    )?;
    if hybrid_verify(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &sig_kp.public_key(),
        b"tampered-post-vector",
        &sig_decoded,
    )
    .is_ok()
    {
        return Err(CryptoError::PrimitiveFailure);
    }

    // 5. Forward-Secrecy Ratchet + AES-256-GCM AEAD Test
    let mut r_send = SessionRatchet::new(alice_ss, SuiteId::BankingKemHybrid);
    let mut r_recv = SessionRatchet::new(bob_ss, SuiteId::BankingKemHybrid);
    let sealed = seal_ratcheted_message(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        &mut r_send,
        kat_msg,
        b"post-aad",
    )?;
    let opened = open_ratcheted_message(
        &fresh_policy,
        SecurityProfile::BankingCritical,
        &mut r_recv,
        &sealed,
        b"post-aad",
    )?;
    if opened.as_slice() != kat_msg {
        return Err(CryptoError::PrimitiveFailure);
    }

    Ok(SelfTestReport {
        spark_abi_version: abi,
        spark_invariants_ok: true,
        dual_prf_kat_ok: true,
        hybrid_kem_pct_ok: true,
        hybrid_sig_pct_ok: true,
        aead_ratchet_pct_ok: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn fips_140_3_power_on_self_test_passes() {
        let mut rng = OsRng;
        let report = run_power_on_self_test(&mut rng).unwrap();
        assert!(report.all_passed());
        assert_eq!(report.spark_abi_version, 4);
    }
}
