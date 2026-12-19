//! Canonical, unambiguous binary wire format for AEGIS-PQC envelopes.
//!
//! Header layout (16 bytes, fixed, big-endian):
//! - `0..4`:  Magic bytes `b"AGPQ"`
//! - `4`:     Wire format version (`1`)
//! - `5`:     Envelope kind (`1=KemCiphertext`, `2=Signature`, `3=SealedMessage`)
//! - `6`:     `SuiteId` byte (`aegis_policy_sys::SuiteId`)
//! - `7`:     Reserved byte (MUST be `0` for strict canonicality)
//! - `8..16`: `policy_epoch` (`u64` big-endian)
//!
//! Body layout:
//! - `u32` (BE) `primary_len`   + `primary` bytes
//! - `u32` (BE) `secondary_len` + `secondary` bytes
//!
//! Strict decoding rules:
//! - Rejects unknown magic, version, kind, suite_id, or non-zero reserved byte.
//! - Rejects truncated buffers AND rejects any trailing bytes after `secondary`.

use alloc::vec::Vec;
use aegis_policy_sys::SuiteId;

use crate::CryptoError;

pub const ENVELOPE_MAGIC: [u8; 4] = *b"AGPQ";
pub const ENVELOPE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 16;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    KemCiphertext = 1,
    Signature = 2,
    SealedMessage = 3,
}

impl EnvelopeKind {
    fn from_u8(v: u8) -> Result<Self, CryptoError> {
        match v {
            1 => Ok(Self::KemCiphertext),
            2 => Ok(Self::Signature),
            3 => Ok(Self::SealedMessage),
            _ => Err(CryptoError::MalformedEnvelope),
        }
    }
}

fn suite_from_u8(v: u8) -> Result<SuiteId, CryptoError> {
    match v {
        1 => Ok(SuiteId::WebKemHybrid),
        2 => Ok(SuiteId::BankingKemHybrid),
        3 => Ok(SuiteId::WebSigHybrid),
        4 => Ok(SuiteId::BankingSigHybrid),
        5 => Ok(SuiteId::FallbackSigEccHash),
        6 => Ok(SuiteId::FallbackSigLatticeHash),
        7 => Ok(SuiteId::SingularitySigHashOnly),
        _ => Err(CryptoError::MalformedEnvelope),
    }
}

/// Deterministic, self-describing cryptographic wire envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEnvelope {
    pub kind: EnvelopeKind,
    pub suite_id: SuiteId,
    pub policy_epoch: u64,
    pub primary: Vec<u8>,
    pub secondary: Vec<u8>,
}

impl CanonicalEnvelope {
    pub fn new(
        kind: EnvelopeKind,
        suite_id: SuiteId,
        policy_epoch: u64,
        primary: Vec<u8>,
        secondary: Vec<u8>,
    ) -> Self {
        Self {
            kind,
            suite_id,
            policy_epoch,
            primary,
            secondary,
        }
    }

    /// Serializes to the canonical binary representation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let total_len = HEADER_LEN + 8 + self.primary.len() + self.secondary.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.push(ENVELOPE_VERSION);
        out.push(self.kind as u8);
        out.push(self.suite_id as u8);
        out.push(0u8); // reserved
        out.extend_from_slice(&self.policy_epoch.to_be_bytes());
        out.extend_from_slice(&(self.primary.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.primary);
        out.extend_from_slice(&(self.secondary.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.secondary);
        out
    }

    /// Strictly decodes a canonical binary envelope, rejecting any malformed
    /// header, non-zero reserved byte, truncation, or trailing bytes.
    pub fn from_bytes(input: &[u8]) -> Result<Self, CryptoError> {
        if input.len() < HEADER_LEN + 8 {
            return Err(CryptoError::MalformedEnvelope);
        }
        if input[0..4] != ENVELOPE_MAGIC {
            return Err(CryptoError::MalformedEnvelope);
        }
        if input[4] != ENVELOPE_VERSION {
            return Err(CryptoError::MalformedEnvelope);
        }
        let kind = EnvelopeKind::from_u8(input[5])?;
        let suite_id = suite_from_u8(input[6])?;
        if input[7] != 0 {
            return Err(CryptoError::MalformedEnvelope);
        }

        let policy_epoch = u64::from_be_bytes(
            input[8..16]
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?,
        );

        let mut cursor = HEADER_LEN;

        let primary_len = u32::from_be_bytes(
            input[cursor..cursor + 4]
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?,
        ) as usize;
        cursor += 4;

        if input.len().saturating_sub(cursor) < primary_len + 4 {
            return Err(CryptoError::MalformedEnvelope);
        }
        let primary = input[cursor..cursor + primary_len].to_vec();
        cursor += primary_len;

        let secondary_len = u32::from_be_bytes(
            input[cursor..cursor + 4]
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?,
        ) as usize;
        cursor += 4;

        if input.len().saturating_sub(cursor) != secondary_len {
            // Rejects both truncation AND trailing garbage bytes!
            return Err(CryptoError::MalformedEnvelope);
        }
        let secondary = input[cursor..cursor + secondary_len].to_vec();

        Ok(Self {
            kind,
            suite_id,
            policy_epoch,
            primary,
            secondary,
        })
    }
}
