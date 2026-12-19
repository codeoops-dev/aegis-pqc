//! Network Transport Abstraction (`ChainTransport`) for Online Light-Client Sync.
//!
//! Decouples the trustless [`OnlineLightClient`] from any specific RPC protocol
//! (HTTP JSON-RPC, gRPC, WebSocket, or local loopback) so callers can plug in
//! any untrusted network endpoint while maintaining 100% cryptographic safety
//! via M-of-N `SLH-DSA-SHAKE-256f` header finality + SHA3-256 Merkle proofs.

use aegis_chain::merkle::MerkleInclusionProof;
use aegis_chain::governance::SlhGovernanceConfig;
use aegis_policy_sys::{AlgoId, PolicyEngine};

use crate::online::{AuthenticatedHeader, OnlineLightClient};
use crate::SyncError;

const ALL_ALGOS: [AlgoId; 9] = [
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

/// Untrusted network transport fetching finalized headers and Merkle proofs.
pub trait ChainTransport {
    fn fetch_latest_authenticated_header(&self) -> Result<AuthenticatedHeader, SyncError>;
    fn fetch_algo_proof(&self, algo: AlgoId) -> Result<MerkleInclusionProof, SyncError>;
}

/// Synchronizes all 9 algorithms from an untrusted [`ChainTransport`]:
/// 1. Fetches and cryptographically verifies the M-of-N `SLH-DSA` finalized header,
/// 2. Fetches and verifies the SHA3-256 Merkle inclusion proof for every algorithm,
/// 3. Feeds verified updates into the Ada/SPARK [`PolicyEngine`].
pub fn sync_policy_from_transport(
    light_client: &mut OnlineLightClient,
    policy: &mut PolicyEngine,
    validators: &SlhGovernanceConfig,
    transport: &dyn ChainTransport,
) -> Result<u64, SyncError> {
    let packet = transport.fetch_latest_authenticated_header()?;
    light_client.ingest_authenticated_header(validators, &packet)?;

    for algo in ALL_ALGOS {
        let proof = transport.fetch_algo_proof(algo)?;
        light_client.apply_verified_proof(policy, &proof)?;
    }

    Ok(policy.epoch())
}
