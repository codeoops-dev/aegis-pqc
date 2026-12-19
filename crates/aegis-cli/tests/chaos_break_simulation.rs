//! Phase 5: Chaos & Adversarial Verification Suite for AEGIS-PQC.
//!
//! 1. Full Day-Zero & Singularity Break Drill (Chain -> Online + Air-Gapped -> SPARK -> Crypto).
//! 2. Adversarial Fuzzing of `CanonicalEnvelope::from_bytes` (10,000 cases).
//! 3. Adversarial Fuzzing of `PolicySnapshotBundle::from_bytes` (5,000 cases).
//! 4. Adversarial Fuzzing of the raw Ada/SPARK C-ABI boundary (10,000 cases)
//!    + dynamic monotonic lattice verification.

use aegis_chain::canary::{
    compute_canary_commitment, Address, CanaryConfig, CANARY_SIG_CONTEXT,
};
use aegis_chain::governance::{GuardianSignature, SlhGovernanceConfig};
use aegis_chain::registry::CanaryRegistryContract;
use aegis_crypto::envelope::CanonicalEnvelope;
use aegis_crypto::suites::{hybrid_sig_keygen, hybrid_sign, hybrid_verify};
use aegis_crypto::CryptoError;
use aegis_policy_sys::{
    aegis_check_orthogonal_pair, aegis_check_transition, aegis_policy_apply_snapshot,
    aegis_policy_apply_update, aegis_policy_is_suite_authorized, aegis_policy_system_mode,
    AlgoId, AlgoStatus, PolicyEngine, PolicyStateC, SecurityProfile, SuiteId, SystemMode,
    ALGO_COUNT,
};
use aegis_sync::airgap::{AirGapVerifier, PolicySnapshotBundle, AIRGAP_SNAPSHOT_DOMAIN};
use aegis_sync::online::OnlineLightClient;
use ed25519_dalek::{Signer as _, SigningKey as EdSk};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner};
use rand::rngs::{OsRng, StdRng};
use rand::{Rng, RngCore, SeedableRng};

#[test]
fn chaos_day_zero_full_end_to_end_drill() {
    let mut rng = OsRng;

    // 1. Bootstrap 2-of-2 SLH-DSA guardians, Chain, Online Light Client, and Air-Gapped Node.
    let (g1_pk, g1_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let (g2_pk, g2_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let gov = SlhGovernanceConfig::new(vec![g1_pk.into_bytes(), g2_pk.into_bytes()], 2).unwrap();

    let mut chain = CanaryRegistryContract::new(gov.clone());
    let mut online_lc = OnlineLightClient::from_checkpoint(chain.latest_header());
    let mut online_spark = PolicyEngine::new();
    let airgap_verifier = AirGapVerifier::new(gov);
    let mut airgap_spark = PolicyEngine::new();

    // Active production keypair: Ed25519 + ML-DSA-87.
    let banking_kp = hybrid_sig_keygen(
        &online_spark,
        SecurityProfile::BankingCritical,
        SuiteId::BankingSigHybrid,
        &mut rng,
    )
    .unwrap();
    let tx1 = b"settlement-tx-001";
    let sig1 = hybrid_sign(
        &online_spark,
        SecurityProfile::BankingCritical,
        &banking_kp,
        tx1,
        &mut rng,
    )
    .unwrap();
    hybrid_verify(
        &online_spark,
        SecurityProfile::BankingCritical,
        &banking_kp.public_key(),
        tx1,
        &sig1,
    )
    .unwrap();

    // 2. DAY-ZERO WAVE 1: Attacker breaks ML-DSA-87 decoy canary on-chain!
    let (decoy_pk, decoy_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
    let challenge = [0xDE; 32];
    chain.register_canary(CanaryConfig {
        algo: AlgoId::MlDsa87,
        decoy_public_key: decoy_pk.into_bytes().to_vec(),
        challenge,
        bounty_amount: 10_000_000,
        min_reveal_delay_blocks: 2,
        max_reveal_window_blocks: 20,
        triggered: false,
    });
    let breaker: Address = [0x42; 32];
    let salt = [0x99; 32];
    let proof_sig = decoy_sk
        .try_sign_with_rng(&mut rng, &challenge, CANARY_SIG_CONTEXT)
        .unwrap()
        .to_vec();
    let commit = compute_canary_commitment(&breaker, AlgoId::MlDsa87, &proof_sig, &salt);
    chain.submit_commit(breaker, AlgoId::MlDsa87, commit).unwrap();
    chain.advance_blocks(2);

    let h1 = chain
        .reveal_proof_of_break(breaker, AlgoId::MlDsa87, &proof_sig, &salt)
        .unwrap();

    // Online node ingests Merkle proof -> immediate zero-downtime failover!
    online_lc.ingest_finalized_header(&h1).unwrap();
    online_lc
        .apply_verified_proof(&mut online_spark, &chain.prove_algo_status(AlgoId::MlDsa87))
        .unwrap();

    // Air-Gapped node ingests SLH-DSA bundle -> immediate zero-downtime failover!
    let d1 = PolicySnapshotBundle::signing_digest(
        h1.policy_epoch,
        h1.block_height,
        &chain.statuses(),
        &h1.state_root,
    );
    let bundle1 = PolicySnapshotBundle::build(
        h1.policy_epoch,
        h1.block_height,
        chain.statuses(),
        vec![
            GuardianSignature {
                guardian_index: 0,
                signature: g1_sk
                    .try_sign_with_rng(&mut rng, &d1, AIRGAP_SNAPSHOT_DOMAIN, true)
                    .unwrap()
                    .to_vec(),
            },
            GuardianSignature {
                guardian_index: 1,
                signature: g2_sk
                    .try_sign_with_rng(&mut rng, &d1, AIRGAP_SNAPSHOT_DOMAIN, true)
                    .unwrap()
                    .to_vec(),
            },
        ],
    );
    airgap_verifier
        .ingest_bundle_bytes(&mut airgap_spark, &bundle1.to_bytes())
        .unwrap();

    // Both nodes MUST reject the old BankingSigHybrid suite immediately!
    for node in [&online_spark, &airgap_spark] {
        assert!(matches!(
            hybrid_sign(
                node,
                SecurityProfile::BankingCritical,
                &banking_kp,
                b"tx2",
                &mut rng
            ),
            Err(CryptoError::PolicyDenied {
                suite: SuiteId::BankingSigHybrid,
                ..
            })
        ));
        assert_eq!(
            node.select_best_sig_suite(SecurityProfile::BankingCritical),
            SuiteId::FallbackSigEccHash
        );
    }

    // Zero-downtime migration: sign & verify with Ed25519 + SLH-DSA-SHAKE-256f!
    let fallback_kp = hybrid_sig_keygen(
        &online_spark,
        SecurityProfile::BankingCritical,
        SuiteId::FallbackSigEccHash,
        &mut rng,
    )
    .unwrap();
    let tx2 = b"settlement-tx-002-post-ml-dsa-break";
    let sig2 = hybrid_sign(
        &online_spark,
        SecurityProfile::BankingCritical,
        &fallback_kp,
        tx2,
        &mut rng,
    )
    .unwrap();
    hybrid_verify(
        &airgap_spark,
        SecurityProfile::BankingCritical,
        &fallback_kp.public_key(),
        tx2,
        &sig2,
    )
    .unwrap();

    // 3. DAY-ZERO WAVE 2 (SINGULARITY): Ed25519 also breaks on-chain!
    let ed_sk = EdSk::generate(&mut rng);
    let ed_challenge = [0xEE; 32];
    chain.register_canary(CanaryConfig {
        algo: AlgoId::Ed25519,
        decoy_public_key: ed_sk.verifying_key().to_bytes().to_vec(),
        challenge: ed_challenge,
        bounty_amount: 20_000_000,
        min_reveal_delay_blocks: 2,
        max_reveal_window_blocks: 20,
        triggered: false,
    });
    let ed_sig = ed_sk.sign(&ed_challenge).to_bytes().to_vec();
    let ed_commit = compute_canary_commitment(&breaker, AlgoId::Ed25519, &ed_sig, &salt);
    chain
        .submit_commit(breaker, AlgoId::Ed25519, ed_commit)
        .unwrap();
    chain.advance_blocks(2);
    let h2 = chain
        .reveal_proof_of_break(breaker, AlgoId::Ed25519, &ed_sig, &salt)
        .unwrap();

    online_lc.ingest_finalized_header(&h2).unwrap();
    online_lc
        .apply_verified_proof(&mut online_spark, &chain.prove_algo_status(AlgoId::Ed25519))
        .unwrap();
    online_spark
        .apply_update(h2.policy_epoch, AlgoId::MlDsa65, AlgoStatus::Compromised)
        .unwrap();

    assert_eq!(online_spark.system_mode(), SystemMode::SingularityHashOnly);
    assert_eq!(
        online_spark.select_best_sig_suite(SecurityProfile::BankingCritical),
        SuiteId::None
    );

    // SingularityEmergency autonomously activates stateless SLH-DSA-SHAKE-256f!
    let sing_suite = online_spark.select_best_sig_suite(SecurityProfile::SingularityEmergency);
    assert_eq!(sing_suite, SuiteId::SingularitySigHashOnly);
    let sing_kp = hybrid_sig_keygen(
        &online_spark,
        SecurityProfile::SingularityEmergency,
        sing_suite,
        &mut rng,
    )
    .unwrap();
    let tx3 = b"emergency-continuity-tx-003";
    let sig3 = hybrid_sign(
        &online_spark,
        SecurityProfile::SingularityEmergency,
        &sing_kp,
        tx3,
        &mut rng,
    )
    .unwrap();
    hybrid_verify(
        &online_spark,
        SecurityProfile::SingularityEmergency,
        &sing_kp.public_key(),
        tx3,
        &sig3,
    )
    .unwrap();
}

#[test]
fn adversarial_fuzz_canonical_envelope_parser() {
    let mut rng = StdRng::seed_from_u64(0x000A_E615_F022_0001);
    for _ in 0..10_000 {
        let len = rng.gen_range(0..256);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);

        // Sometimes inject valid magic/version prefix to exercise deeper parser branches.
        if len >= 8 && rng.gen_bool(0.5) {
            buf[0..4].copy_from_slice(b"AGPQ");
            buf[4] = 1;
            buf[5] = rng.gen_range(1..=3);
            buf[6] = rng.gen_range(1..=7);
            buf[7] = 0;
        }

        // Must never panic on any byte sequence; if Ok, re-serialization must be canonical.
        if let Ok(env) = CanonicalEnvelope::from_bytes(&buf) {
            assert_eq!(env.to_bytes(), buf);
        }
    }
}

#[test]
fn adversarial_fuzz_airgap_bundle_parser() {
    let mut rng = StdRng::seed_from_u64(0x000A_E615_F022_0002);
    for _ in 0..5_000 {
        let len = rng.gen_range(0..512);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);

        if len >= 64 && rng.gen_bool(0.5) {
            buf[0..4].copy_from_slice(b"AGSB");
            buf[4] = 1;
            for i in 0..ALGO_COUNT {
                buf[21 + i] = rng.gen_range(0..=3);
            }
        }

        if let Ok(bundle) = PolicySnapshotBundle::from_bytes(&buf) {
            assert_eq!(bundle.to_bytes(), buf);
        }
    }
}

#[test]
fn adversarial_fuzz_spark_ffi_boundary() {
    let mut rng = StdRng::seed_from_u64(0x000A_E615_F022_0003);

    // 1. Fuzz raw corrupted PolicyStateC structs & random enum tags across FFI.
    for _ in 0..5_000 {
        let mut raw_statuses = [0u8; ALGO_COUNT];
        rng.fill_bytes(&mut raw_statuses);
        let mut raw_digest = [0u8; 32];
        rng.fill_bytes(&mut raw_digest);
        let mut state = PolicyStateC {
            epoch: rng.r#gen(),
            guard_seal: rng.r#gen(),
            statuses: raw_statuses,
            initialized: rng.r#gen(),
            integrity: rng.r#gen(),
            baseline_digest: raw_digest,
        };
        let mut res: u8 = 0;

        let k0: u64 = rng.r#gen();
        let k1: u64 = rng.r#gen();
        unsafe {
            let mode = aegis_policy_system_mode(&state, k0, k1);
            assert!(mode <= 3);

            let auth = aegis_policy_is_suite_authorized(&state, k0, k1, rng.r#gen(), rng.r#gen());
            assert!(auth <= 1);

            let t = aegis_check_transition(rng.r#gen(), rng.r#gen());
            assert!(t <= 1);

            let o = aegis_check_orthogonal_pair(rng.r#gen(), rng.r#gen(), rng.r#gen(), rng.r#gen());
            assert!(o <= 1);

            aegis_policy_apply_update(
                &mut state,
                k0,
                k1,
                rng.r#gen(),
                rng.r#gen(),
                rng.r#gen(),
                &mut res,
            );
            assert!(res <= 5);

            let mut snap = [0u8; ALGO_COUNT];
            rng.fill_bytes(&mut snap);
            aegis_policy_apply_snapshot(&mut state, k0, k1, rng.r#gen(), &snap, &mut res);
            assert!(res <= 5);
        }
    }

    // 2. Dynamic monotonic lattice fuzzing on a valid PolicyEngine (5,000 random transitions).
    let mut engine = PolicyEngine::new();
    let algos = [
        AlgoId::X25519,
        AlgoId::MlKem768,
        AlgoId::MlKem1024,
        AlgoId::Ed25519,
        AlgoId::MlDsa65,
        AlgoId::MlDsa87,
        AlgoId::SlhDsaShake256f,
        AlgoId::Aes256Gcm,
        AlgoId::ChaCha20Poly1305,
    ];
    let statuses = [
        AlgoStatus::Active,
        AlgoStatus::Deprecated,
        AlgoStatus::Compromised,
        AlgoStatus::Revoked,
    ];

    for _ in 0..5_000 {
        let prev_epoch = engine.epoch();
        let prev_statuses = engine.raw_statuses();

        let algo = algos[rng.gen_range(0..algos.len())];
        let st = statuses[rng.gen_range(0..statuses.len())];
        let delta: i64 = rng.gen_range(-5..=5);
        let next_epoch = if delta < 0 {
            prev_epoch.saturating_sub((-delta) as u64)
        } else {
            prev_epoch.saturating_add(delta as u64)
        };

        let _ = engine.apply_update(next_epoch, algo, st);

        // Invariant MUST ALWAYS hold after every single transition!
        assert!(engine.epoch() >= prev_epoch);
        let new_statuses = engine.raw_statuses();
        for i in 0..ALGO_COUNT {
            assert!(new_statuses[i] >= prev_statuses[i]);
            if prev_statuses[i] >= AlgoStatus::Compromised as u8 {
                assert!(new_statuses[i] >= AlgoStatus::Compromised as u8);
            }
        }
    }
}
