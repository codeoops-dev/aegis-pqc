//! Deterministic On-Chain Canary Registry Smart Contract.
//!
//! Combines:
//! 1. **Autonomous Canary Self-Revocation (Commit-Reveal Proof-of-Break):**
//!    Zero human intervention, immune to mempool front-running.
//! 2. **SLH-DSA M-of-N Governance:**
//!    Monotonic deprecation/revocation only — cannot revive `Compromised` algos.
//! 3. **Light-Client Block Header & Merkle State Proof Generation:**
//!    Produces verifiable `BlockHeader`s and `MerkleInclusionProof`s.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use aegis_policy_sys::{AlgoId, AlgoStatus, ALGO_COUNT};
use sha3::{Digest, Sha3_256};

use crate::canary::{
    compute_canary_commitment, verify_proof_of_break, Address, CanaryCommit, CanaryConfig,
};
use crate::governance::{GuardianSignature, SlhGovernanceConfig};
use crate::merkle::{MerkleInclusionProof, PolicyMerkleTree};
use crate::ChainError;

/// Minimal block header committed by the chain and verified by light clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub block_height: u64,
    pub policy_epoch: u64,
    pub state_root: [u8; 32],
    pub prev_header_hash: [u8; 32],
}

impl BlockHeader {
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"AEGIS-BLOCK-HEADER-V1");
        hasher.update(self.block_height.to_be_bytes());
        hasher.update(self.policy_epoch.to_be_bytes());
        hasher.update(self.state_root);
        hasher.update(self.prev_header_hash);
        hasher.finalize().into()
    }
}

/// On-chain events emitted by [`CanaryRegistryContract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEvent {
    CanaryCommitted {
        breaker: Address,
        algo: AlgoId,
        commit_block: u64,
    },
    CanaryTriggered {
        algo: AlgoId,
        new_epoch: u64,
        breaker: Address,
        bounty_paid: u128,
        state_root: [u8; 32],
    },
    GovernanceUpdated {
        algo: AlgoId,
        new_status: AlgoStatus,
        new_epoch: u64,
        state_root: [u8; 32],
    },
}

/// Deterministic AEGIS-PQC Canary Registry smart contract state.
pub struct CanaryRegistryContract {
    block_height: u64,
    policy_epoch: u64,
    statuses: [AlgoStatus; ALGO_COUNT],
    canaries: BTreeMap<u8, CanaryConfig>,
    commits: BTreeMap<(Address, u8), CanaryCommit>,
    payouts: BTreeMap<Address, u128>,
    governance: SlhGovernanceConfig,
    headers: Vec<BlockHeader>,
    events: Vec<ChainEvent>,
}

impl CanaryRegistryContract {
    /// Initializes a new registry contract at block 0, epoch 0, all algorithms `Active`.
    pub fn new(governance: SlhGovernanceConfig) -> Self {
        let statuses = [AlgoStatus::Active; ALGO_COUNT];
        let root = PolicyMerkleTree::from_statuses(0, &statuses).root();
        let genesis = BlockHeader {
            block_height: 0,
            policy_epoch: 0,
            state_root: root,
            prev_header_hash: [0u8; 32],
        };
        let headers = alloc::vec![genesis];

        Self {
            block_height: 0,
            policy_epoch: 0,
            statuses,
            canaries: BTreeMap::new(),
            commits: BTreeMap::new(),
            payouts: BTreeMap::new(),
            governance,
            headers,
            events: Vec::new(),
        }
    }

    #[inline]
    pub fn block_height(&self) -> u64 {
        self.block_height
    }

    #[inline]
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[inline]
    pub fn statuses(&self) -> [AlgoStatus; ALGO_COUNT] {
        self.statuses
    }

    #[inline]
    pub fn latest_header(&self) -> &BlockHeader {
        self.headers.last().unwrap()
    }

    #[inline]
    pub fn events(&self) -> &[ChainEvent] {
        &self.events
    }

    #[inline]
    pub fn bounty_payout_of(&self, addr: &Address) -> u128 {
        self.payouts.get(addr).copied().unwrap_or(0)
    }

    /// Advances the local chain by `n` blocks, sealing deterministic headers.
    pub fn advance_blocks(&mut self, n: u64) {
        for _ in 0..n {
            self.seal_next_block();
        }
    }

    fn seal_next_block(&mut self) {
        let prev_hash = self.latest_header().hash();
        self.block_height += 1;
        let root = PolicyMerkleTree::from_statuses(self.policy_epoch, &self.statuses).root();
        self.headers.push(BlockHeader {
            block_height: self.block_height,
            policy_epoch: self.policy_epoch,
            state_root: root,
            prev_header_hash: prev_hash,
        });
    }

    /// Registers a decoy canary key + bounty for `config.algo`.
    pub fn register_canary(&mut self, config: CanaryConfig) {
        self.canaries.insert(config.algo as u8, config);
    }

    /// **Phase 1 of Proof-of-Break (Commit):**
    /// Records `commitment` for `(breaker, algo)` at `self.block_height`.
    pub fn submit_commit(
        &mut self,
        breaker: Address,
        algo: AlgoId,
        commitment: [u8; 32],
    ) -> Result<(), ChainError> {
        let canary = self
            .canaries
            .get(&(algo as u8))
            .ok_or(ChainError::CanaryNotRegistered)?;
        if canary.triggered {
            return Err(ChainError::CanaryAlreadyTriggered);
        }

        self.commits.insert(
            (breaker, algo as u8),
            CanaryCommit {
                breaker,
                algo,
                commitment,
                commit_block: self.block_height,
            },
        );
        self.events.push(ChainEvent::CanaryCommitted {
            breaker,
            algo,
            commit_block: self.block_height,
        });
        Ok(())
    }

    /// **Phase 2 of Proof-of-Break (Reveal & Atomic Auto-Revocation):**
    /// Verifies delay window, commitment hash, and cryptographic Proof-of-Break.
    /// On success, atomically marks `algo` as `Compromised`, increments
    /// `policy_epoch`, updates `state_root`, and pays out the bounty — with
    /// ZERO human intervention.
    pub fn reveal_proof_of_break(
        &mut self,
        breaker: Address,
        algo: AlgoId,
        proof_bytes: &[u8],
        salt: &[u8; 32],
    ) -> Result<BlockHeader, ChainError> {
        let canary = self
            .canaries
            .get(&(algo as u8))
            .ok_or(ChainError::CanaryNotRegistered)?;
        if canary.triggered {
            return Err(ChainError::CanaryAlreadyTriggered);
        }

        let commit = self
            .commits
            .get(&(breaker, algo as u8))
            .ok_or(ChainError::CommitNotFound)?
            .clone();

        let earliest = commit.commit_block + canary.min_reveal_delay_blocks;
        if self.block_height < earliest {
            return Err(ChainError::RevealTooEarly {
                earliest_block: earliest,
                current_block: self.block_height,
            });
        }

        let latest = commit.commit_block + canary.max_reveal_window_blocks;
        if self.block_height > latest {
            return Err(ChainError::RevealExpired {
                latest_block: latest,
                current_block: self.block_height,
            });
        }

        let expected_commit = compute_canary_commitment(&breaker, algo, proof_bytes, salt);
        if expected_commit != commit.commitment {
            return Err(ChainError::CommitmentMismatch);
        }

        if !verify_proof_of_break(canary, proof_bytes) {
            return Err(ChainError::InvalidProofOfBreak);
        }

        // Atomic state transition: Compromise + Epoch Bump + Bounty Payout!
        let bounty = canary.bounty_amount;
        self.canaries.get_mut(&(algo as u8)).unwrap().triggered = true;

        if self.statuses[algo as usize] < AlgoStatus::Compromised {
            self.statuses[algo as usize] = AlgoStatus::Compromised;
        }
        self.policy_epoch += 1;

        *self.payouts.entry(breaker).or_insert(0) += bounty;
        self.seal_next_block();
        let header = self.latest_header().clone();

        self.events.push(ChainEvent::CanaryTriggered {
            algo,
            new_epoch: self.policy_epoch,
            breaker,
            bounty_paid: bounty,
            state_root: header.state_root,
        });

        Ok(header)
    }

    /// **SLH-DSA M-of-N Governance Update:**
    /// Strictly monotonic forward transitions only (e.g., `Active -> Deprecated`
    /// or `Compromised -> Revoked`). Attempting to revive `Compromised` or
    /// `Revoked` is unconditionally rejected.
    pub fn execute_governance_update(
        &mut self,
        expected_epoch: u64,
        algo: AlgoId,
        target_status: AlgoStatus,
        signatures: &[GuardianSignature],
    ) -> Result<BlockHeader, ChainError> {
        if expected_epoch != self.policy_epoch {
            return Err(ChainError::StaleGovernanceEpoch {
                expected: self.policy_epoch,
                got: expected_epoch,
            });
        }

        let current_status = self.statuses[algo as usize];
        // Monotonic lattice enforcement: governance can NEVER move backwards!
        if target_status <= current_status {
            return Err(ChainError::NonMonotonicGovernanceTransition);
        }

        self.governance
            .verify_quorum(expected_epoch, algo, target_status, signatures)?;

        self.statuses[algo as usize] = target_status;
        self.policy_epoch += 1;
        self.seal_next_block();
        let header = self.latest_header().clone();

        self.events.push(ChainEvent::GovernanceUpdated {
            algo,
            new_status: target_status,
            new_epoch: self.policy_epoch,
            state_root: header.state_root,
        });

        Ok(header)
    }

    /// Generates a trustless Merkle inclusion proof for `algo` at the latest block.
    pub fn prove_algo_status(&self, algo: AlgoId) -> MerkleInclusionProof {
        PolicyMerkleTree::from_statuses(self.policy_epoch, &self.statuses).prove(algo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::CANARY_SIG_CONTEXT;
    use crate::governance::governance_proposal_digest;
    use crate::merkle::verify_inclusion_proof;
    use aegis_policy_sys::{PolicyEngine, SecurityProfile, SuiteId};
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner};
    use fips205::slh_dsa_shake_256f;
    use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner};
    use rand::rngs::OsRng;

    #[test]
    fn commit_reveal_canary_auto_revokes_and_blocks_front_running() {
        let mut rng = OsRng;

        // Setup minimal 1-of-1 SLH-DSA guardian for contract initialization.
        let (g_pk, _g_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let gov = SlhGovernanceConfig::new(alloc::vec![g_pk.into_bytes()], 1).unwrap();
        let mut chain = CanaryRegistryContract::new(gov);

        // Register an ML-DSA-87 decoy canary with a 1,000,000 unit bounty.
        let (decoy_pk, decoy_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
        let challenge = [0xA5u8; 32];
        chain.register_canary(CanaryConfig {
            algo: AlgoId::MlDsa87,
            decoy_public_key: decoy_pk.into_bytes().to_vec(),
            challenge,
            bounty_amount: 1_000_000,
            min_reveal_delay_blocks: 2,
            max_reveal_window_blocks: 20,
            triggered: false,
        });

        // Honest breaker discovers the secret key / forges signature on `challenge`.
        let breaker: Address = [0x11; 32];
        let frontrunner: Address = [0x99; 32];
        let forged_sig = decoy_sk
            .try_sign_with_rng(&mut rng, &challenge, CANARY_SIG_CONTEXT)
            .unwrap()
            .to_vec();
        let salt = [0x42u8; 32];

        // 1. Breaker submits Commit at block 0.
        let commitment =
            compute_canary_commitment(&breaker, AlgoId::MlDsa87, &forged_sig, &salt);
        chain
            .submit_commit(breaker, AlgoId::MlDsa87, commitment)
            .unwrap();

        // 2. Attempting immediate Reveal at block 0 fails (anti-front-running delay).
        assert!(matches!(
            chain.reveal_proof_of_break(breaker, AlgoId::MlDsa87, &forged_sig, &salt),
            Err(ChainError::RevealTooEarly {
                earliest_block: 2,
                current_block: 0
            })
        ));

        // 3. Advance 2 blocks -> Reveal window opens!
        chain.advance_blocks(2);

        // 4. Front-runner sees `forged_sig` in mempool and tries to steal the bounty:
        //    - Without prior commit -> CommitNotFound!
        assert_eq!(
            chain.reveal_proof_of_break(frontrunner, AlgoId::MlDsa87, &forged_sig, &salt),
            Err(ChainError::CommitNotFound)
        );
        //    - Even if front-runner submits a commit in the same block -> RevealTooEarly!
        let stolen_commit =
            compute_canary_commitment(&frontrunner, AlgoId::MlDsa87, &forged_sig, &salt);
        chain
            .submit_commit(frontrunner, AlgoId::MlDsa87, stolen_commit)
            .unwrap();
        assert!(matches!(
            chain.reveal_proof_of_break(frontrunner, AlgoId::MlDsa87, &forged_sig, &salt),
            Err(ChainError::RevealTooEarly { .. })
        ));

        // 5. Honest breaker reveals -> ATOMIC auto-revocation + bounty payout!
        let header = chain
            .reveal_proof_of_break(breaker, AlgoId::MlDsa87, &forged_sig, &salt)
            .unwrap();
        assert_eq!(header.policy_epoch, 1);
        assert_eq!(chain.statuses()[AlgoId::MlDsa87 as usize], AlgoStatus::Compromised);
        assert_eq!(chain.bounty_payout_of(&breaker), 1_000_000);
        assert_eq!(chain.bounty_payout_of(&frontrunner), 0);

        // 6. Trustless Light-Client Merkle Proof verification -> feed into SPARK!
        let proof = chain.prove_algo_status(AlgoId::MlDsa87);
        assert!(verify_inclusion_proof(&header.state_root, &proof));

        // Tampering with the Merkle proof status MUST fail verification!
        let mut fake_proof = proof.clone();
        fake_proof.status = AlgoStatus::Active;
        assert!(!verify_inclusion_proof(&header.state_root, &fake_proof));

        // Feed verified on-chain state into Ada/SPARK PolicyEngine -> immediate failover!
        let mut spark = PolicyEngine::new();
        spark
            .apply_update(proof.epoch, proof.algo, proof.status)
            .unwrap();
        assert_eq!(
            spark.select_best_sig_suite(SecurityProfile::BankingCritical),
            SuiteId::FallbackSigEccHash
        );
    }

    #[test]
    fn slh_dsa_governance_deprecates_but_cannot_revive_compromised() {
        let mut rng = OsRng;
        let (pk1, sk1) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let (pk2, sk2) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();
        let (pk3, _sk3) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng).unwrap();

        // 2-of-3 SLH-DSA-SHAKE-256f governance quorum.
        let gov = SlhGovernanceConfig::new(
            alloc::vec![pk1.into_bytes(), pk2.into_bytes(), pk3.into_bytes()],
            2,
        )
        .unwrap();
        let mut chain = CanaryRegistryContract::new(gov);

        let digest =
            governance_proposal_digest(0, AlgoId::MlDsa65, AlgoStatus::Deprecated);
        let sig1 = sk1
            .try_sign_with_rng(&mut rng, &digest, crate::governance::GOV_PROPOSAL_DOMAIN, true)
            .unwrap()
            .to_vec();
        let sig2 = sk2
            .try_sign_with_rng(&mut rng, &digest, crate::governance::GOV_PROPOSAL_DOMAIN, true)
            .unwrap()
            .to_vec();

        // 1-of-3 is insufficient.
        assert!(matches!(
            chain.execute_governance_update(
                0,
                AlgoId::MlDsa65,
                AlgoStatus::Deprecated,
                &[GuardianSignature {
                    guardian_index: 0,
                    signature: sig1.clone()
                }]
            ),
            Err(ChainError::InsufficientGuardianSignatures {
                required: 2,
                valid: 1
            })
        ));

        // 2-of-3 succeeds for forward deprecation (Active -> Deprecated).
        let header = chain
            .execute_governance_update(
                0,
                AlgoId::MlDsa65,
                AlgoStatus::Deprecated,
                &[
                    GuardianSignature {
                        guardian_index: 0,
                        signature: sig1,
                    },
                    GuardianSignature {
                        guardian_index: 1,
                        signature: sig2,
                    },
                ],
            )
            .unwrap();
        assert_eq!(header.policy_epoch, 1);
        assert_eq!(chain.statuses()[AlgoId::MlDsa65 as usize], AlgoStatus::Deprecated);

        // Attempting to revert Deprecated -> Active is unconditionally rejected!
        assert_eq!(
            chain.execute_governance_update(1, AlgoId::MlDsa65, AlgoStatus::Active, &[]),
            Err(ChainError::NonMonotonicGovernanceTransition)
        );
    }
}
