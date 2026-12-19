//! Tamper-Evident Hash-Chained Security Audit Log (`#![no_std]` + `alloc`).
//!
//! Designed for nuclear, aerospace, defense, and Tier-1 financial compliance:
//! every policy transition, denied operation, failover, and Power-On Self-Test
//! is linked into a SHA3-256 hash chain so post-incident forensic auditors can
//! mathematically detect any deletion, insertion, or modification of log entries.

use alloc::vec::Vec;
use aegis_policy_sys::SuiteId;
use sha3::{Digest, Sha3_256};

const AUDIT_DOMAIN: &[u8] = b"AEGIS-PQC-AUDIT-LOG-V1";

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEventKind {
    SelfTestPassed = 1,
    SelfTestFailed = 2,
    PolicyUpdated = 3,
    SuiteAuthorized = 4,
    PolicyDenied = 5,
    SingularityActivated = 6,
    SystemHaltedFailClosed = 7,
}

/// Single immutable entry in the tamper-evident security audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub sequence: u64,
    pub policy_epoch: u64,
    pub kind: AuditEventKind,
    pub suite: SuiteId,
    pub detail_digest: [u8; 32],
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

impl AuditEntry {
    fn compute_hash(
        sequence: u64,
        policy_epoch: u64,
        kind: AuditEventKind,
        suite: SuiteId,
        detail_digest: &[u8; 32],
        prev_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(AUDIT_DOMAIN);
        h.update(sequence.to_be_bytes());
        h.update(policy_epoch.to_be_bytes());
        h.update([kind as u8, suite as u8]);
        h.update(detail_digest);
        h.update(prev_hash);
        h.finalize().into()
    }
}

/// Append-only hash-chained security audit ledger.
#[derive(Debug, Clone)]
pub struct AuditChain {
    entries: Vec<AuditEntry>,
    head_hash: [u8; 32],
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            head_hash: [0u8; 32],
        }
    }

    #[inline]
    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    #[inline]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Appends a new security event and returns its cryptographic entry hash.
    pub fn record(
        &mut self,
        policy_epoch: u64,
        kind: AuditEventKind,
        suite: SuiteId,
        detail: &[u8],
    ) -> [u8; 32] {
        let sequence = self.entries.len() as u64;
        let detail_digest: [u8; 32] = Sha3_256::digest(detail).into();
        let prev_hash = self.head_hash;
        let entry_hash = AuditEntry::compute_hash(
            sequence,
            policy_epoch,
            kind,
            suite,
            &detail_digest,
            &prev_hash,
        );

        self.entries.push(AuditEntry {
            sequence,
            policy_epoch,
            kind,
            suite,
            detail_digest,
            prev_hash,
            entry_hash,
        });
        self.head_hash = entry_hash;
        entry_hash
    }

    /// Verifies the entire audit chain from genesis to head. Returns `false` if
    /// ANY entry was tampered with, reordered, or deleted.
    pub fn verify_integrity(&self) -> bool {
        let mut expected_prev = [0u8; 32];
        for (idx, e) in self.entries.iter().enumerate() {
            if e.sequence != idx as u64 || e.prev_hash != expected_prev {
                return false;
            }
            let recomputed = AuditEntry::compute_hash(
                e.sequence,
                e.policy_epoch,
                e.kind,
                e.suite,
                &e.detail_digest,
                &e.prev_hash,
            );
            if recomputed != e.entry_hash {
                return false;
            }
            expected_prev = e.entry_hash;
        }
        expected_prev == self.head_hash
    }
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_chain_detects_any_tampering() {
        let mut log = AuditChain::new();
        log.record(0, AuditEventKind::SelfTestPassed, SuiteId::None, b"POST ok");
        log.record(
            1,
            AuditEventKind::PolicyUpdated,
            SuiteId::FallbackSigEccHash,
            b"ML-DSA-87 compromised",
        );
        log.record(
            1,
            AuditEventKind::PolicyDenied,
            SuiteId::BankingSigHybrid,
            b"blocked compromised suite",
        );
        assert!(log.verify_integrity());

        // Tamper with an entry's epoch -> integrity check MUST fail!
        let mut tampered = log.clone();
        tampered.entries[1].policy_epoch = 0;
        assert!(!tampered.verify_integrity());
    }
}
