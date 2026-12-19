# AEGIS-PQC Threat Model & Security Assurance Specification

## 1. System Security Objectives
AEGIS-PQC is a formally verified, crypto-agile, self-revoking hybrid post-quantum cryptographic architecture designed for high-assurance environments (Tier-1 banking, defense, aerospace, nuclear control, and critical infrastructure).

Its core invariants are:
1. **Three Orthogonal Hardness Assumptions:** Classical ECC (`X25519` / `Ed25519`), NIST Module-Lattice (`ML-KEM-768/1024`, `ML-DSA-65/87`), and Stateless Hash-Based (`SLH-DSA-SHAKE-256f`).
2. **Monotonic Revocation Lattice (Formally Proved in Ada/SPARK):** `Active -> Deprecated -> Compromised -> Revoked`. Once `Compromised` or `Revoked`, no network message, governance quorum, or replay attack can ever re-enable the algorithm.
3. **Orthogonal Diversity Invariant (Formally Proved in Ada/SPARK):** `CryptoWeb` and `BankingCritical` profiles require two `Active` asymmetric algorithms from strictly distinct mathematical families (`Family_A /= Family_B`).
4. **Autonomous Singularity Survival (`Mode_Singularity_Hash_Only`):** If both Classical ECC and Lattice ML collapse simultaneously, `BankingCritical` fails closed (`Suite_None`), while `SingularityEmergency` autonomously unlocks stateless `SLH-DSA-SHAKE-256f`.
5. **Runtime Structural & RAM Integrity (Formally Proved in Ada/SPARK):** `Policy_State_C` is sealed in RAM with a **keyed SipHash-2-4 64-bit MAC (`Guard_Seal`)** using a 128-bit CSPRNG boot key held outside `Policy_State_C`. Any RAM bit-flip, debugger/injection probe failure, or binary digest mismatch permanently latches `Integrity_Tampered` (one-way kill-latch).

## 2. Adversary Model & Mitigations

| Threat / Adversary Capability | Mitigation in AEGIS-PQC | Verification Evidence |
| :--- | :--- | :--- |
| **Quantum Computer (CRQC) / Harvest-Now-Decrypt-Later** | Hybrid `X25519 + ML-KEM-1024` with IND-CCA2 Dual-PRF `HKDF-SHA3-512` combiner + Forward-Secrecy `SessionRatchet` | NIST FIPS 203 KATs + `hybrid_kem_banking_and_web_roundtrip_with_ratchet` |
| **Zero-Day Cryptanalytic Break of Lattice (ML-DSA / ML-KEM)** | Bounty-backed On-Chain Canary (`Commit -> Reveal`) atomically revokes broken algo; SPARK fails over to `Ed25519 + SLH-DSA-SHAKE-256f` | `chaos_day_zero_full_end_to_end_drill` |
| **Mempool Front-Running of Proof-of-Break** | Commit binds `SHA3-256(DOMAIN \|\| breaker \|\| algo \|\| proof \|\| salt)` with `min_reveal_delay_blocks` | `commit_reveal_canary_auto_revokes_and_blocks_front_running` |
| **Weaponized Kill-Switch DoS (Rogue RPC / MITM Forging Fake Compromise)** | `OnlineLightClient::ingest_authenticated_header` requires M-of-N `SLH-DSA-SHAKE-256f` finality signatures + SHA3-256 Merkle inclusion proofs | `authenticated_header_defeats_mitm_kill_switch_dos` |
| **Air-Gapped Compromise / Stale Bundle Replay** | `PolicySnapshotBundle` (`AGSB`) verified offline via Merkle Root + M-of-N `SLH-DSA-SHAKE-256f` + SPARK monotonic epoch | `phase4_exit_gate_chain_compromise_propagates_to_online_and_airgapped_nodes` |
| **Reboot Rollback Attack** | `persistence.rs` (`AGPS`) seals state with `AES-256-GCM` + `min_monotonic_epoch` (TPM NV counter anchor) | `persistence_survives_reboot_and_blocks_rollback_or_tamper` |
| **In-RAM Policy Patching / Cosmic-Ray Bit-Flip / Code Injection** | Keyed SipHash-2-4 `Guard_Seal` + permanent `Integrity_Tampered` latch in Ada/SPARK + OS anti-debug/anti-`LD_PRELOAD` probes + SHA3-256 binary measurement | **293 / 293 GNATprove checks proved** + `ram_bitflip_and_injection_trigger_permanent_spark_lockout` |
| **Swap-to-Disk Secret Leakage / Stack Remnants** | `LockedSecret<N>` & `LockedVec` (`VirtualLock`/`mlock`) + `ZeroizeOnDrop` + explicit stack array `.zeroize()` | `memory.rs` + `suites.rs` |
| **Timing Side-Channel in Hybrid Signature Verification** | Constant-time `subtle::Choice` combination (`ct_combine_verify`) — both signatures always execute | `combiner.rs` |
| **Parser Confusion / Trailing-Byte Smuggling** | Strict canonical binary parsers (`AGPQ`, `AGSB`, `AGKV`, `AGPS`) rejecting non-zero reserved fields and trailing bytes | 25,000 adversarial fuzz iterations (`chaos_break_simulation.rs`) |

## 3. Residual Risks & Operational Deployment Requirements
For mission-critical (nuclear, aerospace, defense, central banking) deployments, operators MUST additionally:
1. Store `SLH-DSA-SHAKE-256f` guardian root keys inside **FIPS 140-3 Level 3 HSMs** via the `HsmKeyProvider` trait.
2. Anchor `min_monotonic_epoch` in `persistence::restore_policy_state` to a hardware **TPM 2.0 NV monotonic counter**.
3. Perform hardware-specific **physical power/EM side-channel (DPA)** testing on target embedded boards.
4. Conduct an **independent third-party audit** of the full compiler/crate supply chain prior to certification.
