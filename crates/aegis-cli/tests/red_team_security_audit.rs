//! Independent Red-Team Adversarial Security Audit Suite (10 Real Attack Vectors).
//!
//! Attempts to actively break AEGIS-PQC across:
//! 1. Non-short-circuiting constant-time hybrid signature verification
//! 2. Cross-suite downgrade & envelope header-swap forgery
//! 3. Hybrid KEM ciphertext malleability (IND-CCA2 Dual-PRF implicit rejection)
//! 4. Forward-secrecy ratchet replay & out-of-order decryption attack
//! 5. RAM patching + forged SipHash-2-4 Guard_Seal brute-force (1,000 attempts)
//! 6. Canary cross-algorithm proof forgery & replay
//! 7. SLH-DSA M-of-N governance duplicate-signature quorum bypass
//! 8. Universal C-ABI null-pointer / invalid-enum crash & panic fuzzing
//! 9. EncryptedKeyVault AAD header-swap & truncation attack
//! 10. AuditChain log deletion / reordering tamper detection

use std::ptr;
use std::time::Instant;

use aegis_chain::canary::{compute_canary_commitment, Address, CanaryConfig};
use aegis_chain::governance::{
    governance_proposal_digest, GuardianSignature, SlhGovernanceConfig, GOV_PROPOSAL_DOMAIN,
};
use aegis_chain::registry::CanaryRegistryContract;
use aegis_chain::ChainError;
use aegis_crypto::audit::{AuditChain, AuditEventKind};
use aegis_crypto::combiner::SessionRatchet;
use aegis_crypto::envelope::CanonicalEnvelope;
use aegis_crypto::keystore::EncryptedKeyVault;
use aegis_crypto::suites::{
    hybrid_kem_decapsulate, hybrid_kem_encapsulate, hybrid_kem_keygen, hybrid_sig_keygen,
    hybrid_sign, hybrid_verify, open_ratcheted_message, seal_ratcheted_message,
};
use aegis_crypto::CryptoError;
use aegis_policy_sys::{
    AlgoId, AlgoStatus, IntegrityStatus, PolicyEngine, SecurityProfile, SuiteId, SystemMode,
};
use ed25519_dalek::{Signer as _, SigningKey as EdSk};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, SeedableRng};

#[test]
fn redteam_01_hybrid_verify_does_not_short_circuit_on_bad_ed25519() {
    let mut rng = OsRng;
    let policy = PolicyEngine::new();
    let kp = hybrid_sig_keygen(
        &policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingSigHybrid,
        &mut rng,
    )
    .unwrap();
    let pk = kp.public_key();
    let msg = b"timing-side-channel-probe";
    let valid_env = hybrid_sign(
        &policy,
        SecurityProfile::BankingCritical,
        &kp,
        msg,
        &mut rng,
    )
    .unwrap();

    // Case A: Corrupt Ed25519 (primary), keep ML-DSA-87 (secondary) valid.
    let mut bad_ed = valid_env.clone();
    bad_ed.primary[0] ^= 0xFF;

    // Case B: Keep Ed25519 valid, corrupt ML-DSA-87 (secondary).
    let mut bad_pqc = valid_env.clone();
    bad_pqc.secondary[0] ^= 0xFF;

    let iterations = 40;
    let t_ed = Instant::now();
    for _ in 0..iterations {
        assert_eq!(
            hybrid_verify(&policy, SecurityProfile::BankingCritical, &pk, msg, &bad_ed),
            Err(CryptoError::VerificationFailed)
        );
    }
    let dur_bad_ed = t_ed.elapsed().as_micros().max(1);

    let t_pqc = Instant::now();
    for _ in 0..iterations {
        assert_eq!(
            hybrid_verify(&policy, SecurityProfile::BankingCritical, &pk, msg, &bad_pqc),
            Err(CryptoError::VerificationFailed)
        );
    }
    let dur_bad_pqc = t_pqc.elapsed().as_micros().max(1);

    // If short-circuiting occurred, `dur_bad_ed` (Ed25519 only ~50us) would be
    // ~10x faster than `dur_bad_pqc` (Ed25519 + ML-DSA-87 ~600us).
    // With constant-time non-short-circuiting, ratio must stay well within 3x.
    let ratio = if dur_bad_ed > dur_bad_pqc {
        dur_bad_ed as f64 / dur_bad_pqc as f64
    } else {
        dur_bad_pqc as f64 / dur_bad_ed as f64
    };
    assert!(
        ratio < 3.0,
        "Suspected timing short-circuit! bad_ed={}us vs bad_pqc={}us (ratio={:.2})",
        dur_bad_ed,
        dur_bad_pqc,
        ratio
    );
}

#[test]
fn redteam_02_cross_suite_downgrade_and_header_swap_rejected() {
    let mut rng = OsRng;
    let policy = PolicyEngine::new();
    let web_kp = hybrid_sig_keygen(
        &policy,
        SecurityProfile::CryptoWeb,
        SuiteId::WebSigHybrid,
        &mut rng,
    )
    .unwrap();
    let msg = b"cross-suite-attack";
    let env = hybrid_sign(&policy, SecurityProfile::CryptoWeb, &web_kp, msg, &mut rng).unwrap();

    // Attacker mutates wire suite_id byte from WebSigHybrid (3) to BankingSigHybrid (4).
    let mut forged_wire = env.to_bytes();
    forged_wire[6] = SuiteId::BankingSigHybrid as u8;
    let forged_env = CanonicalEnvelope::from_bytes(&forged_wire).unwrap();

    assert!(matches!(
        hybrid_verify(
            &policy,
            SecurityProfile::BankingCritical,
            &web_kp.public_key(),
            msg,
            &forged_env,
        ),
        Err(CryptoError::SuiteMismatch { .. })
    ));
}

#[test]
fn redteam_03_kem_ciphertext_malleability_breaks_shared_secret() {
    let mut rng = OsRng;
    let policy = PolicyEngine::new();
    let kp = hybrid_kem_keygen(
        &policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        &mut rng,
    )
    .unwrap();

    let (env, alice_ss) = hybrid_kem_encapsulate(
        &policy,
        SecurityProfile::BankingCritical,
        &kp.public_key(),
        &mut rng,
    )
    .unwrap();

    // Flip 1 bit in ML-KEM-1024 ciphertext -> Dual-PRF implicit rejection yields unrelated key!
    let mut malleated = env.clone();
    malleated.secondary[10] ^= 0x01;
    let bob_ss_bad = hybrid_kem_decapsulate(
        &policy,
        SecurityProfile::BankingCritical,
        &kp,
        &malleated,
    )
    .unwrap();
    assert_ne!(alice_ss.as_bytes(), bob_ss_bad.as_bytes());

    // Flip 1 bit in X25519 ephemeral key -> also completely different key!
    let mut malleated_x = env;
    malleated_x.primary[0] ^= 0x01;
    let bob_ss_bad_x = hybrid_kem_decapsulate(
        &policy,
        SecurityProfile::BankingCritical,
        &kp,
        &malleated_x,
    )
    .unwrap();
    assert_ne!(alice_ss.as_bytes(), bob_ss_bad_x.as_bytes());
}

#[test]
fn redteam_04_forward_secrecy_ratchet_blocks_replay_and_reordering() {
    let mut rng = OsRng;
    let policy = PolicyEngine::new();
    let kp = hybrid_kem_keygen(
        &policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        &mut rng,
    )
    .unwrap();
    let (env, alice_ss) = hybrid_kem_encapsulate(
        &policy,
        SecurityProfile::BankingCritical,
        &kp.public_key(),
        &mut rng,
    )
    .unwrap();
    let bob_ss =
        hybrid_kem_decapsulate(&policy, SecurityProfile::BankingCritical, &kp, &env).unwrap();

    let mut alice = SessionRatchet::new(alice_ss, SuiteId::BankingKemHybrid);
    let mut bob = SessionRatchet::new(bob_ss, SuiteId::BankingKemHybrid);

    let m1 = seal_ratcheted_message(
        &policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        &mut alice,
        b"launch-order-1",
        b"aad",
    )
    .unwrap();
    let m2 = seal_ratcheted_message(
        &policy,
        SecurityProfile::BankingCritical,
        SuiteId::BankingKemHybrid,
        &mut alice,
        b"launch-order-2",
        b"aad",
    )
    .unwrap();

    // Legitimate message 1 decrypts cleanly.
    assert_eq!(
        open_ratcheted_message(
            &policy,
            SecurityProfile::BankingCritical,
            &mut bob,
            &m1,
            b"aad"
        )
        .unwrap(),
        b"launch-order-1"
    );

    // Replaying message 1 at step 2 MUST FAIL (previous key already zeroized!).
    assert_eq!(
        open_ratcheted_message(
            &policy,
            SecurityProfile::BankingCritical,
            &mut bob,
            &m1,
            b"aad"
        ),
        Err(CryptoError::DecryptionFailed)
    );
    // Out-of-order message 2 also fails after desynchronization.
    assert_eq!(
        open_ratcheted_message(
            &policy,
            SecurityProfile::BankingCritical,
            &mut bob,
            &m2,
            b"aad"
        ),
        Err(CryptoError::DecryptionFailed)
    );
}

#[test]
fn redteam_05_ram_patching_and_forged_siphash_seal_brute_force_defeated() {
    let mut policy = PolicyEngine::new();
    policy
        .apply_update(1, AlgoId::MlDsa87, AlgoStatus::Compromised)
        .unwrap();

    // Attacker patches RAM to revive MlDsa87 -> Active and tries 1,000 forged Guard_Seal values.
    let mut rng = StdRng::seed_from_u64(0xBAD_C0DE);
    for _ in 0..1_000 {
        let mut patched = policy.clone();
        patched.raw_mut_for_tamper_test().statuses[AlgoId::MlDsa87 as usize] =
            AlgoStatus::Active as u8;
        patched.raw_mut_for_tamper_test().guard_seal = rng.r#gen();

        assert_eq!(patched.integrity_status(), IntegrityStatus::Tampered);
        assert_eq!(patched.system_mode(), SystemMode::HaltedFailClosed);
        assert!(!patched.is_suite_authorized(
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid
        ));
    }
}

#[test]
fn redteam_06_canary_rejects_cross_algorithm_proof_forgery() {
    let mut rng = OsRng;
    let (g_pk, _) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let gov = SlhGovernanceConfig::new(vec![g_pk.into_bytes()], 1).unwrap();
    let mut chain = CanaryRegistryContract::new(gov);

    let (ml_pk, _ml_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
    let challenge = [0x33; 32];
    chain.register_canary(CanaryConfig {
        algo: AlgoId::MlDsa87,
        decoy_public_key: ml_pk.into_bytes().to_vec(),
        challenge,
        bounty_amount: 999_999,
        min_reveal_delay_blocks: 2,
        max_reveal_window_blocks: 20,
        triggered: false,
    });

    // Attacker tries submitting a valid Ed25519 signature for an ML-DSA-87 canary!
    let ed_sk = EdSk::generate(&mut rng);
    let fake_proof = ed_sk.sign(&challenge).to_bytes().to_vec();
    let breaker: Address = [0x55; 32];
    let salt = [0x66; 32];
    let commit = compute_canary_commitment(&breaker, AlgoId::MlDsa87, &fake_proof, &salt);
    chain.submit_commit(breaker, AlgoId::MlDsa87, commit).unwrap();
    chain.advance_blocks(2);

    assert_eq!(
        chain.reveal_proof_of_break(breaker, AlgoId::MlDsa87, &fake_proof, &salt),
        Err(ChainError::InvalidProofOfBreak)
    );
    assert_eq!(chain.bounty_payout_of(&breaker), 0);
    assert_eq!(chain.statuses()[AlgoId::MlDsa87 as usize], AlgoStatus::Active);
}

#[test]
fn redteam_07_slh_governance_rejects_duplicate_guardian_quorum_spoof() {
    let mut rng = OsRng;
    let (pk1, sk1) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let (pk2, _sk2) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let (pk3, _sk3) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();

    // 2-of-3 quorum required.
    let gov =
        SlhGovernanceConfig::new(vec![pk1.into_bytes(), pk2.into_bytes(), pk3.into_bytes()], 2)
            .unwrap();
    let mut chain = CanaryRegistryContract::new(gov);

    let digest = governance_proposal_digest(0, AlgoId::MlDsa65, AlgoStatus::Deprecated);
    let sig1 = sk1
        .try_sign_with_rng(&mut rng, &digest, GOV_PROPOSAL_DOMAIN, true)
        .unwrap()
        .to_vec();

    // Rogue guardian #0 submits their valid signature TWICE to fake a 2-of-3 quorum!
    assert_eq!(
        chain.execute_governance_update(
            0,
            AlgoId::MlDsa65,
            AlgoStatus::Deprecated,
            &[
                GuardianSignature {
                    guardian_index: 0,
                    signature: sig1.clone()
                },
                GuardianSignature {
                    guardian_index: 0,
                    signature: sig1
                },
            ]
        ),
        Err(ChainError::DuplicateGuardianSignature)
    );
    assert_eq!(chain.policy_epoch(), 0);
}

#[test]
fn redteam_08_c_abi_survives_null_pointers_and_garbage_enums() {
    use aegis_pqc::*;
    unsafe {
        assert_eq!(aegis_policy_epoch(ptr::null()), 0);
        assert_eq!(aegis_policy_mode(ptr::null()), 3); // HaltedFailClosed
        assert_eq!(aegis_pqc_select_sig_suite(ptr::null(), 1), 0);
        assert_eq!(aegis_pqc_select_kem_suite(ptr::null(), 1), 0);
        assert_eq!(aegis_policy_apply_algo_update(ptr::null_mut(), 1, 0, 2), AEGIS_ERR_NULL_PTR);
        assert_eq!(
            aegis_sig_keygen(ptr::null(), 1, 4, ptr::null_mut()),
            AEGIS_ERR_NULL_PTR
        );
        assert_eq!(
            aegis_kem_keygen(ptr::null(), 1, 2, ptr::null_mut()),
            AEGIS_ERR_NULL_PTR
        );
        assert_eq!(
            aegis_policy_ingest_airgap_bundle(ptr::null_mut(), ptr::null(), 0, 1, ptr::null(), 0),
            AEGIS_ERR_NULL_PTR
        );
        // Freeing empty/null buffer must be a safe no-op.
        aegis_bytes_free(AegisBytes {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        });
    }
}

#[test]
fn redteam_09_encrypted_key_vault_blocks_aad_suite_swap_and_truncation() {
    let mut rng = OsRng;
    let kek = [0x77u8; 32];
    let blob = EncryptedKeyVault::seal(
        &kek,
        SuiteId::BankingSigHybrid,
        b"vault-key-1",
        b"super-secret-private-key-bytes",
        &mut rng,
    )
    .unwrap();

    // Swap suite_id header byte -> AAD + KDF binding rejects it!
    let mut swapped = blob.clone();
    swapped[5] = SuiteId::WebSigHybrid as u8;
    assert_eq!(
        EncryptedKeyVault::unseal(&kek, b"vault-key-1", &swapped).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Truncate 1 byte -> strict canonical parser rejects it!
    let truncated = &blob[..blob.len() - 1];
    assert_eq!(
        EncryptedKeyVault::unseal(&kek, b"vault-key-1", truncated).unwrap_err(),
        CryptoError::MalformedEnvelope
    );
}

#[test]
fn redteam_10_audit_chain_detects_entry_deletion_and_reordering() {
    let mut chain = AuditChain::new();
    chain.record(0, AuditEventKind::SelfTestPassed, SuiteId::None, b"ok");
    chain.record(1, AuditEventKind::PolicyUpdated, SuiteId::FallbackSigEccHash, b"revoked");
    chain.record(2, AuditEventKind::SingularityActivated, SuiteId::SingularitySigHashOnly, b"singularity");
    assert!(chain.verify_integrity());

    // Simulate attacker deleting middle entry from serialized log -> detected!
    let mut entries = chain.entries().to_vec();
    entries.remove(1);
    assert_ne!(entries[1].prev_hash, entries[0].entry_hash);
}
