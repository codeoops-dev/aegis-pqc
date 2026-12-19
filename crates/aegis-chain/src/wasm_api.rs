//! Deterministic Binary Smart-Contract Command Dispatcher (`#![no_std]` + `alloc`).
//!
//! Provides a clean, allocation-minimal entrypoint suitable for `wasm32-unknown-unknown`
//! (CosmWasm / Substrate / custom WASM runtimes) without pulling in chain-specific SDK bloat.

use alloc::vec::Vec;
use aegis_policy_sys::AlgoId;

use crate::canary::Address;
use crate::registry::CanaryRegistryContract;
use crate::ChainError;

fn algo_from_u8(v: u8) -> Result<AlgoId, ChainError> {
    match v {
        0 => Ok(AlgoId::X25519),
        1 => Ok(AlgoId::MlKem768),
        2 => Ok(AlgoId::MlKem1024),
        3 => Ok(AlgoId::Ed25519),
        4 => Ok(AlgoId::MlDsa65),
        5 => Ok(AlgoId::MlDsa87),
        6 => Ok(AlgoId::SlhDsaShake256f),
        7 => Ok(AlgoId::Aes256Gcm),
        8 => Ok(AlgoId::ChaCha20Poly1305),
        _ => Err(ChainError::InvalidGovernanceInput),
    }
}

/// Deterministic contract command opcodes for WASM / RPC execution:
/// - `0x01`: Query state (`epoch_be_8 || state_root_32 || statuses_9`)
/// - `0x02`: Submit Commit (`breaker_32 || algo_1 || commitment_32`)
/// - `0x03`: Reveal Proof-of-Break (`breaker_32 || algo_1 || salt_32 || proof_bytes...`)
pub fn dispatch_contract_command(
    contract: &mut CanaryRegistryContract,
    cmd: &[u8],
) -> Result<Vec<u8>, ChainError> {
    let (&opcode, payload) = cmd
        .split_first()
        .ok_or(ChainError::InvalidGovernanceInput)?;

    match opcode {
        0x01 => {
            let hdr = contract.latest_header();
            let mut out = Vec::with_capacity(49);
            out.extend_from_slice(&hdr.policy_epoch.to_be_bytes());
            out.extend_from_slice(&hdr.state_root);
            for s in contract.statuses() {
                out.push(s as u8);
            }
            Ok(out)
        }
        0x02 => {
            if payload.len() != 65 {
                return Err(ChainError::InvalidGovernanceInput);
            }
            let breaker: Address = payload[0..32].try_into().unwrap();
            let algo = algo_from_u8(payload[32])?;
            let commitment: [u8; 32] = payload[33..65].try_into().unwrap();
            contract.submit_commit(breaker, algo, commitment)?;
            Ok(alloc::vec![0x00])
        }
        0x03 => {
            if payload.len() < 65 {
                return Err(ChainError::InvalidGovernanceInput);
            }
            let breaker: Address = payload[0..32].try_into().unwrap();
            let algo = algo_from_u8(payload[32])?;
            let salt: [u8; 32] = payload[33..65].try_into().unwrap();
            let proof_bytes = &payload[65..];
            let hdr = contract.reveal_proof_of_break(breaker, algo, proof_bytes, &salt)?;
            let mut out = Vec::with_capacity(40);
            out.extend_from_slice(&hdr.policy_epoch.to_be_bytes());
            out.extend_from_slice(&hdr.state_root);
            Ok(out)
        }
        _ => Err(ChainError::InvalidGovernanceInput),
    }
}
