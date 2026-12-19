//! Ready-to-use deployment profiles (`CryptoWeb`, `BankingCritical`,
//! `SingularityEmergency`) backed by the Ada/SPARK policy core.

use aegis_policy_sys::{PolicyEngine, SecurityProfile, SuiteId, SystemMode};

/// Snapshot of a node's active cryptographic posture under a chosen profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveNodePosture {
    pub profile: SecurityProfile,
    pub policy_epoch: u64,
    pub system_mode: SystemMode,
    pub active_kem_suite: SuiteId,
    pub active_sig_suite: SuiteId,
}

impl ActiveNodePosture {
    /// Queries the formally verified Ada/SPARK policy engine for the current
    /// optimal authorized suites under `profile`.
    pub fn evaluate(policy: &PolicyEngine, profile: SecurityProfile) -> Self {
        Self {
            profile,
            policy_epoch: policy.epoch(),
            system_mode: policy.system_mode(),
            active_kem_suite: policy.select_best_kem_suite(profile),
            active_sig_suite: policy.select_best_sig_suite(profile),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airgap::{AirGapVerifier, PolicySnapshotBundle, AIRGAP_SNAPSHOT_DOMAIN};
    use crate::online::OnlineLightClient;
    use crate::SyncError;
    use aegis_chain::canary::{
        compute_canary_commitment, Address, CanaryConfig, CANARY_SIG_CONTEXT,
    };
    use aegis_chain::governance::{GuardianSignature, SlhGovernanceConfig};
    use aegis_chain::registry::CanaryRegistryContract;
    use aegis_crypto::suites::{hybrid_sig_keygen, hybrid_sign};
    use aegis_crypto::CryptoError;
    use aegis_policy_sys::{AlgoId, AlgoStatus, UpdateResult};
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner};
    use fips205::slh_dsa_shake_256f;
    use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner};
    use rand::rngs::OsRng;

    #[test]
    fn phase4_exit_gate_chain_compromise_propagates_to_online_and_airgapped_nodes() {
        let mut rng = OsRng;

        // 1. Setup 2-of-3 SLH-DSA-SHAKE-256f guardians shared by Chain & Air-Gapped Node.
        let (g1_pk, g1_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let (g2_pk, g2_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let (g3_pk, _g3_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let gov = SlhGovernanceConfig::new(
            alloc::vec![g1_pk.into_bytes(), g2_pk.into_bytes(), g3_pk.into_bytes()],
            2,
        )
        .unwrap();

        let mut chain = CanaryRegistryContract::new(gov.clone());

        // Online node (light client) + Air-Gapped banking node (zero internet!).
        let mut online_client = OnlineLightClient::from_checkpoint(chain.latest_header());
        let mut online_spark = PolicyEngine::new();

        let airgap_verifier = AirGapVerifier::new(gov);
        let mut airgap_spark = PolicyEngine::new();

        // Pre-break: air-gapped banking node signs with Ed25519 + ML-DSA-87.
        let banking_kp = hybrid_sig_keygen(
            &airgap_spark,
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid,
            &mut rng,
        )
        .unwrap();
        assert!(hybrid_sign(
            &airgap_spark,
            SecurityProfile::BankingCritical,
            &banking_kp,
            b"wire-transfer-001",
            &mut rng,
        )
        .is_ok());

        // 2. On-Chain Canary breaks ML-DSA-87 via Commit-Reveal!
        let (decoy_pk, decoy_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
        let challenge = [0x77u8; 32];
        chain.register_canary(CanaryConfig {
            algo: AlgoId::MlDsa87,
            decoy_public_key: decoy_pk.into_bytes().to_vec(),
            challenge,
            bounty_amount: 500_000,
            min_reveal_delay_blocks: 2,
            max_reveal_window_blocks: 10,
            triggered: false,
        });

        let breaker: Address = [0xAB; 32];
        let salt = [0xCD; 32];
        let proof_sig = decoy_sk
            .try_sign_with_rng(&mut rng, &challenge, CANARY_SIG_CONTEXT)
            .unwrap()
            .to_vec();
        let commit = compute_canary_commitment(&breaker, AlgoId::MlDsa87, &proof_sig, &salt);
        chain.submit_commit(breaker, AlgoId::MlDsa87, commit).unwrap();
        chain.advance_blocks(2);

        let revoked_header = chain
            .reveal_proof_of_break(breaker, AlgoId::MlDsa87, &proof_sig, &salt)
            .unwrap();
        assert_eq!(revoked_header.policy_epoch, 1);

        // 3. ONLINE PATH: Light Client verifies header + Merkle Proof (no RPC trust).
        online_client
            .ingest_finalized_header(&revoked_header)
            .unwrap();
        let merkle_proof = chain.prove_algo_status(AlgoId::MlDsa87);
        online_client
            .apply_verified_proof(&mut online_spark, &merkle_proof)
            .unwrap();
        let online_posture =
            ActiveNodePosture::evaluate(&online_spark, SecurityProfile::BankingCritical);
        assert_eq!(online_posture.active_sig_suite, SuiteId::FallbackSigEccHash);

        // 4. AIR-GAPPED PATH: Export binary PolicySnapshotBundle signed by 2-of-3 SLH-DSA.
        let statuses = chain.statuses();
        let digest = PolicySnapshotBundle::signing_digest(
            revoked_header.policy_epoch,
            revoked_header.block_height,
            &statuses,
            &revoked_header.state_root,
        );
        let s1 = g1_sk
            .try_sign_with_rng(&mut rng, &digest, AIRGAP_SNAPSHOT_DOMAIN, true)
            .unwrap()
            .to_vec();
        let s2 = g2_sk
            .try_sign_with_rng(&mut rng, &digest, AIRGAP_SNAPSHOT_DOMAIN, true)
            .unwrap()
            .to_vec();

        let bundle = PolicySnapshotBundle::build(
            revoked_header.policy_epoch,
            revoked_header.block_height,
            statuses,
            alloc::vec![
                GuardianSignature {
                    guardian_index: 0,
                    signature: s1,
                },
                GuardianSignature {
                    guardian_index: 1,
                    signature: s2,
                },
            ],
        );
        let raw_bundle_bytes = bundle.to_bytes();

        // Tampered bundle bytes MUST be rejected offline!
        let mut tampered = raw_bundle_bytes.clone();
        tampered[21 + AlgoId::MlDsa87 as usize] = AlgoStatus::Active as u8;
        assert_eq!(
            airgap_verifier.ingest_bundle_bytes(&mut airgap_spark, &tampered),
            Err(SyncError::MerkleRootMismatch)
        );

        // Legitimate bundle transfers the on-chain COMPROMISED state to the Air-Gapped Node!
        airgap_verifier
            .ingest_bundle_bytes(&mut airgap_spark, &raw_bundle_bytes)
            .unwrap();

        // Air-gapped node IMMEDIATELY blocks BankingSigHybrid (Ed25519 + ML-DSA-87)!
        assert!(matches!(
            hybrid_sign(
                &airgap_spark,
                SecurityProfile::BankingCritical,
                &banking_kp,
                b"wire-transfer-002",
                &mut rng,
            ),
            Err(CryptoError::PolicyDenied {
                suite: SuiteId::BankingSigHybrid,
                ..
            })
        ));

        // And automatically fails over to Ed25519 + SLH-DSA-SHAKE-256f!
        let airgap_posture =
            ActiveNodePosture::evaluate(&airgap_spark, SecurityProfile::BankingCritical);
        assert_eq!(airgap_posture.active_sig_suite, SuiteId::FallbackSigEccHash);

        // Replaying an older epoch bundle (epoch 0) is rejected by SPARK!
        let stale_bundle = PolicySnapshotBundle::build(
            0,
            0,
            [AlgoStatus::Active; aegis_policy_sys::ALGO_COUNT],
            alloc::vec![
                GuardianSignature {
                    guardian_index: 0,
                    signature: g1_sk
                        .try_sign_with_rng(
                            &mut rng,
                            &PolicySnapshotBundle::signing_digest(
                                0,
                                0,
                                &[AlgoStatus::Active; aegis_policy_sys::ALGO_COUNT],
                                &aegis_chain::merkle::PolicyMerkleTree::from_statuses(
                                    0,
                                    &[AlgoStatus::Active; aegis_policy_sys::ALGO_COUNT],
                                )
                                .root(),
                            ),
                            AIRGAP_SNAPSHOT_DOMAIN,
                            true,
                        )
                        .unwrap()
                        .to_vec(),
                },
                GuardianSignature {
                    guardian_index: 1,
                    signature: g2_sk
                        .try_sign_with_rng(
                            &mut rng,
                            &PolicySnapshotBundle::signing_digest(
                                0,
                                0,
                                &[AlgoStatus::Active; aegis_policy_sys::ALGO_COUNT],
                                &aegis_chain::merkle::PolicyMerkleTree::from_statuses(
                                    0,
                                    &[AlgoStatus::Active; aegis_policy_sys::ALGO_COUNT],
                                )
                                .root(),
                            ),
                            AIRGAP_SNAPSHOT_DOMAIN,
                            true,
                        )
                        .unwrap()
                        .to_vec(),
                },
            ],
        );
        assert_eq!(
            airgap_verifier.ingest_bundle_bytes(&mut airgap_spark, &stale_bundle.to_bytes()),
            Err(SyncError::SparkPolicyRejected(
                UpdateResult::ErrEpochDowngrade
            ))
        );
    }

    #[test]
    fn authenticated_header_defeats_mitm_kill_switch_dos() {
        let mut rng = OsRng;
        let (v1_pk, v1_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let (v2_pk, v2_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let validators =
            SlhGovernanceConfig::new(alloc::vec![v1_pk.into_bytes(), v2_pk.into_bytes()], 2)
                .unwrap();

        let chain = CanaryRegistryContract::new(validators.clone());
        let mut lc = OnlineLightClient::from_checkpoint(chain.latest_header());

        // MITM rogue RPC crafts a forged header claiming epoch 99 & fake state_root (Kill-Switch DoS).
        let forged_header = aegis_chain::registry::BlockHeader {
            block_height: 10,
            policy_epoch: 99,
            state_root: [0xFF; 32],
            prev_header_hash: chain.latest_header().hash(),
        };
        let forged_packet = crate::online::AuthenticatedHeader {
            header: forged_header.clone(),
            finality_signatures: alloc::vec![],
        };
        assert_eq!(
            lc.ingest_authenticated_header(&validators, &forged_packet),
            Err(SyncError::InsufficientSlhSignatures {
                required: 2,
                valid: 0
            })
        );
        // Light client state MUST remain untouched!
        assert_eq!(lc.trusted_epoch(), 0);

        // Properly signed 2-of-2 SLH-DSA-SHAKE-256f finalized header is accepted.
        let digest = forged_header.hash();
        let sig1 = v1_sk
            .try_sign_with_rng(&mut rng, &digest, crate::online::HEADER_FINALITY_DOMAIN, true)
            .unwrap()
            .to_vec();
        let sig2 = v2_sk
            .try_sign_with_rng(&mut rng, &digest, crate::online::HEADER_FINALITY_DOMAIN, true)
            .unwrap()
            .to_vec();
        let valid_packet = crate::online::AuthenticatedHeader {
            header: forged_header,
            finality_signatures: alloc::vec![
                GuardianSignature {
                    guardian_index: 0,
                    signature: sig1,
                },
                GuardianSignature {
                    guardian_index: 1,
                    signature: sig2,
                },
            ],
        };
        lc.ingest_authenticated_header(&validators, &valid_packet)
            .unwrap();
        assert_eq!(lc.trusted_epoch(), 99);
    }
}
