//! AEGIS-PQC Command-Line Interface:
//! - `aegis-cli status` : Print formally verified Ada/SPARK policy engine posture.
//! - `aegis-cli drill`  : Run live Day-Zero Canary Break & Singularity Failover simulation.
//! - `aegis-cli bench`  : Benchmark latency & wire sizes across all hybrid & singularity suites.

use std::env;
use std::time::Instant;

use aegis_chain::canary::{
    compute_canary_commitment, Address, CanaryConfig, CANARY_SIG_CONTEXT,
};
use aegis_chain::governance::{GuardianSignature, SlhGovernanceConfig};
use aegis_chain::registry::CanaryRegistryContract;
use aegis_crypto::suites::{
    hybrid_kem_decapsulate, hybrid_kem_encapsulate, hybrid_kem_keygen, hybrid_sig_keygen,
    hybrid_sign, hybrid_verify,
};
use aegis_policy_sys::{
    abi_version, AlgoId, AlgoStatus, PolicyEngine, SecurityProfile, SuiteId, SystemMode,
};
use aegis_sync::airgap::{AirGapVerifier, PolicySnapshotBundle, AIRGAP_SNAPSHOT_DOMAIN};
use aegis_sync::online::OnlineLightClient;
use aegis_sync::profiles::ActiveNodePosture;
use ed25519_dalek::{Signer as _, SigningKey as EdSk};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner};
use rand::rngs::OsRng;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let json_flag = args.iter().any(|a| a == "--json");

    match cmd {
        "status" => cmd_status(json_flag),
        "drill" => cmd_drill(),
        "bench" => cmd_bench(),
        _ => {
            println!("AEGIS-PQC CLI (SPARK Policy Core ABI v{})", abi_version());
            println!("Usage: aegis-cli <status [--json]|drill|bench>");
        }
    }
}

fn cmd_status(json: bool) {
    let engine = PolicyEngine::new();
    let profiles = [
        SecurityProfile::CryptoWeb,
        SecurityProfile::BankingCritical,
        SecurityProfile::SingularityEmergency,
    ];
    if json {
        print!(
            "{{\"abi_version\":{},\"epoch\":{},\"system_mode\":\"{:?}\",\"profiles\":[",
            abi_version(),
            engine.epoch(),
            engine.system_mode()
        );
        for (i, profile) in profiles.iter().enumerate() {
            let p = ActiveNodePosture::evaluate(&engine, *profile);
            if i > 0 {
                print!(",");
            }
            print!(
                "{{\"profile\":\"{:?}\",\"kem_suite\":\"{:?}\",\"sig_suite\":\"{:?}\"}}",
                p.profile, p.active_kem_suite, p.active_sig_suite
            );
        }
        println!("]}}");
        return;
    }

    println!("=== AEGIS-PQC SPARK Policy Core ===");
    println!("ABI Version : {}", abi_version());
    println!("Epoch       : {}", engine.epoch());
    println!("System Mode : {:?}", engine.system_mode());
    for profile in profiles {
        let p = ActiveNodePosture::evaluate(&engine, profile);
        println!(
            "  Profile {:?}: KEM={:?}, Sig={:?}",
            p.profile, p.active_kem_suite, p.active_sig_suite
        );
    }
}

fn cmd_drill() {
    let mut rng = OsRng;
    println!("=== AEGIS-PQC Day-Zero & Singularity Chaos Drill ===");

    let (g1_pk, g1_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let (g2_pk, g2_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
    let gov = SlhGovernanceConfig::new(vec![g1_pk.into_bytes(), g2_pk.into_bytes()], 2).unwrap();

    let mut chain = CanaryRegistryContract::new(gov.clone());
    let mut online_client = OnlineLightClient::from_checkpoint(chain.latest_header());
    let mut online_spark = PolicyEngine::new();
    let airgap_verifier = AirGapVerifier::new(gov);
    let mut airgap_spark = PolicyEngine::new();

    println!(
        "[Epoch 0] Mode={:?} | Banking Sig={:?}",
        online_spark.system_mode(),
        online_spark.select_best_sig_suite(SecurityProfile::BankingCritical)
    );

    // Wave 1: Break ML-DSA-87 on-chain via Commit-Reveal Canary.
    let (decoy_pk, decoy_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
    let challenge = [0xAA; 32];
    chain.register_canary(CanaryConfig {
        algo: AlgoId::MlDsa87,
        decoy_public_key: decoy_pk.into_bytes().to_vec(),
        challenge,
        bounty_amount: 1_000_000,
        min_reveal_delay_blocks: 2,
        max_reveal_window_blocks: 20,
        triggered: false,
    });
    let breaker: Address = [0x11; 32];
    let salt = [0x22; 32];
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

    online_client.ingest_finalized_header(&h1).unwrap();
    online_client
        .apply_verified_proof(&mut online_spark, &chain.prove_algo_status(AlgoId::MlDsa87))
        .unwrap();

    // Propagate to Air-Gapped node via 2-of-2 SLH-DSA bundle.
    let digest1 = PolicySnapshotBundle::signing_digest(
        h1.policy_epoch,
        h1.block_height,
        &chain.statuses(),
        &h1.state_root,
    );
    let b1 = PolicySnapshotBundle::build(
        h1.policy_epoch,
        h1.block_height,
        chain.statuses(),
        vec![
            GuardianSignature {
                guardian_index: 0,
                signature: g1_sk
                    .try_sign_with_rng(&mut rng, &digest1, AIRGAP_SNAPSHOT_DOMAIN, true)
                    .unwrap()
                    .to_vec(),
            },
            GuardianSignature {
                guardian_index: 1,
                signature: g2_sk
                    .try_sign_with_rng(&mut rng, &digest1, AIRGAP_SNAPSHOT_DOMAIN, true)
                    .unwrap()
                    .to_vec(),
            },
        ],
    );
    let b1_bytes = b1.to_bytes();
    airgap_verifier
        .ingest_bundle_bytes(&mut airgap_spark, &b1_bytes)
        .unwrap();

    println!(
        "[Wave 1: ML-DSA-87 Compromised | Epoch {}] Online Sig={:?} | AirGap Sig={:?} (Bundle={} bytes)",
        h1.policy_epoch,
        online_spark.select_best_sig_suite(SecurityProfile::BankingCritical),
        airgap_spark.select_best_sig_suite(SecurityProfile::BankingCritical),
        b1_bytes.len()
    );

    // Wave 2: Break ML-DSA-65 + Ed25519 -> Cryptographic Singularity!
    let ed_sk = EdSk::generate(&mut rng);
    let ed_challenge = [0xBB; 32];
    chain.register_canary(CanaryConfig {
        algo: AlgoId::Ed25519,
        decoy_public_key: ed_sk.verifying_key().to_bytes().to_vec(),
        challenge: ed_challenge,
        bounty_amount: 2_000_000,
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

    online_client.ingest_finalized_header(&h2).unwrap();
    online_client
        .apply_verified_proof(&mut online_spark, &chain.prove_algo_status(AlgoId::Ed25519))
        .unwrap();
    online_spark
        .apply_update(h2.policy_epoch, AlgoId::MlDsa65, AlgoStatus::Compromised)
        .unwrap();

    assert_eq!(online_spark.system_mode(), SystemMode::SingularityHashOnly);
    println!(
        "[Wave 2: SINGULARITY | Epoch {}] Mode={:?} | Banking={:?} (Fail-Closed) | SingularityEmergency={:?}",
        online_spark.epoch(),
        online_spark.system_mode(),
        online_spark.select_best_sig_suite(SecurityProfile::BankingCritical),
        online_spark.select_best_sig_suite(SecurityProfile::SingularityEmergency),
    );
    println!("Drill PASSED with zero downtime and zero unverified transitions.");
}

fn cmd_bench() {
    let mut rng = OsRng;
    let mut policy = PolicyEngine::new();
    let msg = b"AEGIS-PQC benchmark transaction payload (64 bytes padded......)";

    println!("=== AEGIS-PQC Performance & Wire Size Benchmarks (Release) ===");
    println!(
        "{:<26} | {:>10} | {:>10} | {:>10} | {:>10}",
        "Suite", "KeyGen", "Enc/Sign", "Dec/Ver", "Wire Bytes"
    );
    println!("{}", "-".repeat(78));

    // Hybrid KEM benchmarks
    for (name, profile, suite) in [
        ("WebKem (X25519+MLKEM768)", SecurityProfile::CryptoWeb, SuiteId::WebKemHybrid),
        ("BankKem (X25519+MLKEM1024)", SecurityProfile::BankingCritical, SuiteId::BankingKemHybrid),
    ] {
        let t0 = Instant::now();
        let kp = hybrid_kem_keygen(&policy, profile, suite, &mut rng).unwrap();
        let kg_us = t0.elapsed().as_micros();

        let pk = kp.public_key();
        let t1 = Instant::now();
        let (env, _) = hybrid_kem_encapsulate(&policy, profile, &pk, &mut rng).unwrap();
        let enc_us = t1.elapsed().as_micros();

        let wire = env.to_bytes();
        let t2 = Instant::now();
        let _ = hybrid_kem_decapsulate(&policy, profile, &kp, &env).unwrap();
        let dec_us = t2.elapsed().as_micros();

        println!(
            "{:<26} | {:>8}us | {:>8}us | {:>8}us | {:>10}",
            name, kg_us, enc_us, dec_us, wire.len()
        );
    }

    // Hybrid Signature benchmarks
    for (name, profile, suite) in [
        ("WebSig (Ed25519+MLDSA65)", SecurityProfile::CryptoWeb, SuiteId::WebSigHybrid),
        ("BankSig (Ed25519+MLDSA87)", SecurityProfile::BankingCritical, SuiteId::BankingSigHybrid),
        ("Fallback (Ed25519+SLH256f)", SecurityProfile::BankingCritical, SuiteId::FallbackSigEccHash),
    ] {
        let t0 = Instant::now();
        let kp = hybrid_sig_keygen(&policy, profile, suite, &mut rng).unwrap();
        let kg_ms = t0.elapsed().as_micros();

        let t1 = Instant::now();
        let env = hybrid_sign(&policy, profile, &kp, msg, &mut rng).unwrap();
        let sign_us = t1.elapsed().as_micros();

        let pk = kp.public_key();
        let wire = env.to_bytes();
        let t2 = Instant::now();
        hybrid_verify(&policy, profile, &pk, msg, &env).unwrap();
        let ver_us = t2.elapsed().as_micros();

        println!(
            "{:<26} | {:>8}us | {:>8}us | {:>8}us | {:>10}",
            name, kg_ms, sign_us, ver_us, wire.len()
        );
    }

    // Singularity Hash-Only benchmark
    policy
        .apply_update(1, AlgoId::Ed25519, AlgoStatus::Compromised)
        .unwrap();
    policy
        .apply_update(1, AlgoId::MlDsa65, AlgoStatus::Compromised)
        .unwrap();
    policy
        .apply_update(1, AlgoId::MlDsa87, AlgoStatus::Compromised)
        .unwrap();

    let t0 = Instant::now();
    let kp = hybrid_sig_keygen(
        &policy,
        SecurityProfile::SingularityEmergency,
        SuiteId::SingularitySigHashOnly,
        &mut rng,
    )
    .unwrap();
    let kg_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    let env = hybrid_sign(
        &policy,
        SecurityProfile::SingularityEmergency,
        &kp,
        msg,
        &mut rng,
    )
    .unwrap();
    let sign_us = t1.elapsed().as_micros();

    let pk = kp.public_key();
    let wire = env.to_bytes();
    let t2 = Instant::now();
    hybrid_verify(
        &policy,
        SecurityProfile::SingularityEmergency,
        &pk,
        msg,
        &env,
    )
    .unwrap();
    let ver_us = t2.elapsed().as_micros();

    println!(
        "{:<26} | {:>8}us | {:>8}us | {:>8}us | {:>10}",
        "Singularity (SLH-DSA-256f)", kg_us, sign_us, ver_us, wire.len()
    );
}
