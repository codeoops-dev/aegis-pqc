//! IND-CCA2 & EUF-CMA preserving combiners and forward-secrecy ratchet:
//!
//! 1. **Dual-PRF Split-Key KEM Combiner (`HKDF-SHA3-512`):**
//!    Binds `k_classical || k_pqc` as IKM and length-prefixed
//!    `ct_classical || ct_pqc || pk_classical || pk_pqc || suite_id || domain_sep`
//!    as HKDF info, preventing key-substitution and re-encapsulation attacks.
//! 2. **Constant-Time Hybrid Signature Combiner:**
//!    Evaluates both classical and PQC verifications without short-circuiting
//!    and combines their results using `subtle::Choice`.
//! 3. **Forward-Secrecy Symmetric Ratchet:**
//!    Derives single-use AEAD keys/nonces and immediately overwrites and
//!    zeroizes the prior chain key.

use alloc::vec::Vec;
use hkdf::Hkdf;
use sha3::Sha3_512;
use subtle::Choice;
use zeroize::Zeroize;

use crate::memory::{LockedSecret, SecretBytes};
use crate::CryptoError;
use aegis_policy_sys::SuiteId;

/// Domain separation label for the AEGIS-PQC Dual-PRF KEM combiner.
pub const KEM_COMBINER_DOMAIN_SEP: &[u8] = b"AEGIS-PQC-DUAL-PRF-KEM-V1";

/// Domain separation label for the forward-secrecy symmetric ratchet.
pub const RATCHET_DOMAIN_SEP: &[u8] = b"AEGIS-PQC-FS-RATCHET-V1";

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// IND-CCA2 preserving Dual-PRF Split-Key KEM Combiner:
///
/// `K_final = HKDF-SHA3-512(K_classical || K_pqc, ct_classical || ct_pqc || pk_classical || pk_pqc || suite_id || domain_sep)`
///
/// All variable-length components are length-prefixed so the transcript mapping
/// is strictly injective.
#[allow(clippy::too_many_arguments)]
pub fn combine_hybrid_kem_secrets(
    k_classical: &[u8],
    k_pqc: &[u8],
    ct_classical: &[u8],
    ct_pqc: &[u8],
    pk_classical: &[u8],
    pk_pqc: &[u8],
    suite_id: SuiteId,
    domain_sep: &[u8],
) -> Result<LockedSecret<32>, CryptoError> {
    // IKM = len(k_classical) || k_classical || len(k_pqc) || k_pqc
    let mut ikm = Vec::with_capacity(8 + k_classical.len() + k_pqc.len());
    push_len_prefixed(&mut ikm, k_classical);
    push_len_prefixed(&mut ikm, k_pqc);

    // Info = len-prefixed (ct_classical, ct_pqc, pk_classical, pk_pqc) || suite_id || len-prefixed(domain_sep)
    let mut info = Vec::with_capacity(
        21 + ct_classical.len() + ct_pqc.len() + pk_classical.len() + pk_pqc.len() + domain_sep.len(),
    );
    push_len_prefixed(&mut info, ct_classical);
    push_len_prefixed(&mut info, ct_pqc);
    push_len_prefixed(&mut info, pk_classical);
    push_len_prefixed(&mut info, pk_pqc);
    info.push(suite_id as u8);
    push_len_prefixed(&mut info, domain_sep);

    let hk = Hkdf::<Sha3_512>::new(Some(KEM_COMBINER_DOMAIN_SEP), &ikm);
    ikm.zeroize();

    let mut okm = [0u8; 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::PrimitiveFailure)?;

    Ok(LockedSecret::new(okm))
}

/// Constant-time logical AND for combining two independent signature
/// verification results without timing short-circuits.
#[inline(never)]
pub fn ct_combine_verify(primary_ok: bool, secondary_ok: bool) -> bool {
    let c1 = Choice::from(primary_ok as u8);
    let c2 = Choice::from(secondary_ok as u8);
    bool::from(c1 & c2)
}

/// Forward-secrecy symmetric session ratchet derived from a hybrid KEM secret.
///
/// Each call to [`SessionRatchet::next_message_key`] produces a unique
/// `(key, nonce)` pair and irreversibly advances `chain_key`, wiping the old
/// chain key from RAM.
pub struct SessionRatchet {
    chain_key: LockedSecret<32>,
    counter: u64,
    suite_id: SuiteId,
}

impl SessionRatchet {
    pub fn new(initial_secret: LockedSecret<32>, suite_id: SuiteId) -> Self {
        Self {
            chain_key: initial_secret,
            counter: 0,
            suite_id,
        }
    }

    #[inline]
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Advances the ratchet by one step, returning `(aead_key, aead_nonce_12)`.
    pub fn next_message_key(&mut self) -> Result<(SecretBytes<32>, [u8; 12]), CryptoError> {
        let step = self.counter;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(CryptoError::RatchetExhausted)?;

        let mut info = [0u8; 9 + 23];
        info[..23].copy_from_slice(RATCHET_DOMAIN_SEP);
        info[23] = self.suite_id as u8;
        info[24..32].copy_from_slice(&step.to_be_bytes());

        // Expand 76 bytes = 32B next_chain_key || 32B msg_key || 12B nonce.
        let hk = Hkdf::<Sha3_512>::new(Some(RATCHET_DOMAIN_SEP), self.chain_key.as_bytes());
        let mut expanded = [0u8; 76];
        hk.expand(&info, &mut expanded)
            .map_err(|_| CryptoError::PrimitiveFailure)?;

        let mut next_chain = [0u8; 32];
        let mut msg_key = [0u8; 32];
        let mut nonce = [0u8; 12];

        next_chain.copy_from_slice(&expanded[0..32]);
        msg_key.copy_from_slice(&expanded[32..64]);
        nonce.copy_from_slice(&expanded[64..76]);
        expanded.zeroize();

        // Replace chain_key; old LockedSecret is zeroized and unlocked on drop.
        self.chain_key = LockedSecret::new(next_chain);

        Ok((SecretBytes::new(msg_key), nonce))
    }
}
