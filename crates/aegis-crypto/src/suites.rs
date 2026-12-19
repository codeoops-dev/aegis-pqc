//! SPARK-gated Hybrid KEM, Hybrid Signature, Singularity Hash-Only Signature,
//! and AEAD Sealing suites.
//!
//! **Security Invariant:** No keygen, encapsulation, decapsulation, signing,
//! verification, or AEAD operation executes without first passing
//! `PolicyEngine::is_suite_authorized` in the formally verified Ada/SPARK core.

use alloc::vec::Vec;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey as EdSk, Verifier as _, VerifyingKey as EdPk};
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_1024, ml_kem_768};
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use rand_core::{CryptoRng, RngCore};
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret as X25519Sk};
use zeroize::Zeroize;

use aegis_policy_sys::{PolicyEngine, SecurityProfile, SuiteId};

use crate::combiner::{combine_hybrid_kem_secrets, ct_combine_verify, SessionRatchet, KEM_COMBINER_DOMAIN_SEP};
use crate::envelope::{CanonicalEnvelope, EnvelopeKind};
use crate::memory::{LockedSecret, LockedVec};
use crate::CryptoError;

const SIG_CONTEXT: &[u8] = b"AEGIS-PQC-SIG-V1";

#[inline]
fn enforce_policy(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    suite: SuiteId,
) -> Result<(), CryptoError> {
    if policy.is_suite_authorized(profile, suite) {
        Ok(())
    } else {
        Err(CryptoError::PolicyDenied {
            suite,
            mode: policy.system_mode(),
        })
    }
}

// ============================================================================
//  1. HYBRID KEM (X25519 + ML-KEM-768 / ML-KEM-1024)
// ============================================================================

/// Public encapsulation key for an authorized hybrid KEM suite.
#[derive(Clone)]
pub struct HybridKemPublicKey {
    pub suite: SuiteId,
    pub x25519_pk: [u8; 32],
    pub pqc_ek: Vec<u8>,
}

/// Secret decapsulation keypair for an authorized hybrid KEM suite.
/// All long-term PQC private key material is pinned in OS-locked RAM (`LockedVec`).
pub struct HybridKemKeypair {
    pub suite: SuiteId,
    x25519_sk: X25519Sk,
    x25519_pk: [u8; 32],
    pqc_ek: Vec<u8>,
    pqc_dk: LockedVec,
}

impl HybridKemKeypair {
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            suite: self.suite,
            x25519_pk: self.x25519_pk,
            pqc_ek: self.pqc_ek.clone(),
        }
    }
}

/// Generates a hybrid KEM keypair (`WebKemHybrid` or `BankingKemHybrid`)
/// after SPARK policy authorization.
pub fn hybrid_kem_keygen<R: RngCore + CryptoRng>(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    suite: SuiteId,
    rng: &mut R,
) -> Result<HybridKemKeypair, CryptoError> {
    enforce_policy(policy, profile, suite)?;

    let x_sk = X25519Sk::random_from_rng(&mut *rng);
    let x_pk = X25519Pk::from(&x_sk).to_bytes();

    match suite {
        SuiteId::WebKemHybrid => {
            let (ek, dk) = ml_kem_768::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridKemKeypair {
                suite,
                x25519_sk: x_sk,
                x25519_pk: x_pk,
                pqc_ek: ek.into_bytes().to_vec(),
                pqc_dk: LockedVec::from_vec(dk.into_bytes().to_vec()),
            })
        }
        SuiteId::BankingKemHybrid => {
            let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridKemKeypair {
                suite,
                x25519_sk: x_sk,
                x25519_pk: x_pk,
                pqc_ek: ek.into_bytes().to_vec(),
                pqc_dk: LockedVec::from_vec(dk.into_bytes().to_vec()),
            })
        }
        _ => Err(CryptoError::PolicyDenied {
            suite,
            mode: policy.system_mode(),
        }),
    }
}

/// Encapsulates a hybrid shared secret to `recipient_pk` using the Dual-PRF
/// Split-Key Combiner (`HKDF-SHA3-512`), returning `(CanonicalEnvelope, LockedSecret<32>)`.
pub fn hybrid_kem_encapsulate<R: RngCore + CryptoRng>(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    recipient_pk: &HybridKemPublicKey,
    rng: &mut R,
) -> Result<(CanonicalEnvelope, LockedSecret<32>), CryptoError> {
    enforce_policy(policy, profile, recipient_pk.suite)?;

    // Ephemeral X25519 DH
    let eph_sk = X25519Sk::random_from_rng(&mut *rng);
    let eph_pk_bytes = X25519Pk::from(&eph_sk).to_bytes();
    let recip_x_pk = X25519Pk::from(recipient_pk.x25519_pk);
    let mut k_classical = eph_sk.diffie_hellman(&recip_x_pk).to_bytes();

    let (ct_pqc, mut k_pqc) = match recipient_pk.suite {
        SuiteId::WebKemHybrid => {
            let ek_arr: [u8; ml_kem_768::EK_LEN] = recipient_pk
                .pqc_ek
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let (ss, ct) = ek
                .try_encaps_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            (ct.into_bytes().to_vec(), ss.into_bytes().to_vec())
        }
        SuiteId::BankingKemHybrid => {
            let ek_arr: [u8; ml_kem_1024::EK_LEN] = recipient_pk
                .pqc_ek
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let (ss, ct) = ek
                .try_encaps_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            (ct.into_bytes().to_vec(), ss.into_bytes().to_vec())
        }
        _ => {
            k_classical.zeroize();
            return Err(CryptoError::PolicyDenied {
                suite: recipient_pk.suite,
                mode: policy.system_mode(),
            });
        }
    };

    let combined = combine_hybrid_kem_secrets(
        &k_classical,
        &k_pqc,
        &eph_pk_bytes,
        &ct_pqc,
        &recipient_pk.x25519_pk,
        &recipient_pk.pqc_ek,
        recipient_pk.suite,
        KEM_COMBINER_DOMAIN_SEP,
    );
    k_classical.zeroize();
    k_pqc.zeroize();

    let secret = combined?;
    let envelope = CanonicalEnvelope::new(
        EnvelopeKind::KemCiphertext,
        recipient_pk.suite,
        policy.epoch(),
        eph_pk_bytes.to_vec(),
        ct_pqc,
    );

    Ok((envelope, secret))
}

/// Decapsulates a hybrid KEM `CanonicalEnvelope` after SPARK policy authorization
/// and epoch freshness check.
pub fn hybrid_kem_decapsulate(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    keypair: &HybridKemKeypair,
    envelope: &CanonicalEnvelope,
) -> Result<LockedSecret<32>, CryptoError> {
    if envelope.kind != EnvelopeKind::KemCiphertext {
        return Err(CryptoError::MalformedEnvelope);
    }
    if envelope.suite_id != keypair.suite {
        return Err(CryptoError::SuiteMismatch {
            expected: keypair.suite,
            actual: envelope.suite_id,
        });
    }
    if envelope.policy_epoch < policy.epoch() {
        return Err(CryptoError::StalePolicyEpoch {
            envelope_epoch: envelope.policy_epoch,
            current_epoch: policy.epoch(),
        });
    }
    enforce_policy(policy, profile, keypair.suite)?;

    let eph_pk_arr: [u8; 32] = envelope
        .primary
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope)?;
    let eph_pk = X25519Pk::from(eph_pk_arr);
    let mut k_classical = keypair.x25519_sk.diffie_hellman(&eph_pk).to_bytes();

    let mut k_pqc = match keypair.suite {
        SuiteId::WebKemHybrid => {
            let mut dk_arr: [u8; ml_kem_768::DK_LEN] = keypair
                .pqc_dk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dk_res = ml_kem_768::DecapsKey::try_from_bytes(dk_arr);
            dk_arr.zeroize();
            let dk = dk_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let ct_arr: [u8; ml_kem_768::CT_LEN] = envelope
                .secondary
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?;
            let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| CryptoError::MalformedEnvelope)?;
            dk.try_decaps(&ct)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .into_bytes()
                .to_vec()
        }
        SuiteId::BankingKemHybrid => {
            let mut dk_arr: [u8; ml_kem_1024::DK_LEN] = keypair
                .pqc_dk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dk_res = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr);
            dk_arr.zeroize();
            let dk = dk_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let ct_arr: [u8; ml_kem_1024::CT_LEN] = envelope
                .secondary
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?;
            let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| CryptoError::MalformedEnvelope)?;
            dk.try_decaps(&ct)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .into_bytes()
                .to_vec()
        }
        _ => {
            k_classical.zeroize();
            return Err(CryptoError::PolicyDenied {
                suite: keypair.suite,
                mode: policy.system_mode(),
            });
        }
    };

    let combined = combine_hybrid_kem_secrets(
        &k_classical,
        &k_pqc,
        &envelope.primary,
        &envelope.secondary,
        &keypair.x25519_pk,
        &keypair.pqc_ek,
        keypair.suite,
        KEM_COMBINER_DOMAIN_SEP,
    );
    k_classical.zeroize();
    k_pqc.zeroize();

    combined
}

// ============================================================================
//  2. HYBRID & SINGULARITY SIGNATURES (Ed25519 + ML-DSA-65/87 + SLH-DSA-SHAKE-256f)
// ============================================================================

/// Public verification key for a hybrid or singularity signature suite.
#[derive(Clone)]
pub struct HybridSigPublicKey {
    pub suite: SuiteId,
    pub primary_pk: Vec<u8>,
    pub secondary_pk: Vec<u8>,
}

/// Secret signing keypair for a hybrid or singularity signature suite.
/// All private signing key bytes are pinned in OS-locked RAM (`LockedVec`).
pub struct HybridSigKeypair {
    pub suite: SuiteId,
    primary_pk: Vec<u8>,
    primary_sk: LockedVec,
    secondary_pk: Vec<u8>,
    secondary_sk: LockedVec,
}

impl HybridSigKeypair {
    pub fn public_key(&self) -> HybridSigPublicKey {
        HybridSigPublicKey {
            suite: self.suite,
            primary_pk: self.primary_pk.clone(),
            secondary_pk: self.secondary_pk.clone(),
        }
    }
}

/// Generates a signature keypair for any SPARK-authorized signature suite:
/// - `WebSigHybrid`: `Ed25519 + ML-DSA-65`
/// - `BankingSigHybrid`: `Ed25519 + ML-DSA-87`
/// - `FallbackSigEccHash`: `Ed25519 + SLH-DSA-SHAKE-256f`
/// - `FallbackSigLatticeHash`: `ML-DSA-87 + SLH-DSA-SHAKE-256f`
/// - `SingularitySigHashOnly`: `SLH-DSA-SHAKE-256f` (ONLY when SPARK is in Singularity mode!)
pub fn hybrid_sig_keygen<R: RngCore + CryptoRng>(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    suite: SuiteId,
    rng: &mut R,
) -> Result<HybridSigKeypair, CryptoError> {
    enforce_policy(policy, profile, suite)?;

    match suite {
        SuiteId::WebSigHybrid => {
            let ed_sk = EdSk::generate(&mut *rng);
            let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
            let (pqc_pk, pqc_sk) = ml_dsa_65::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridSigKeypair {
                suite,
                primary_pk: ed_pk,
                primary_sk: LockedVec::from_vec(ed_sk.to_bytes().to_vec()),
                secondary_pk: pqc_pk.into_bytes().to_vec(),
                secondary_sk: LockedVec::from_vec(pqc_sk.into_bytes().to_vec()),
            })
        }
        SuiteId::BankingSigHybrid => {
            let ed_sk = EdSk::generate(&mut *rng);
            let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
            let (pqc_pk, pqc_sk) = ml_dsa_87::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridSigKeypair {
                suite,
                primary_pk: ed_pk,
                primary_sk: LockedVec::from_vec(ed_sk.to_bytes().to_vec()),
                secondary_pk: pqc_pk.into_bytes().to_vec(),
                secondary_sk: LockedVec::from_vec(pqc_sk.into_bytes().to_vec()),
            })
        }
        SuiteId::FallbackSigEccHash => {
            let ed_sk = EdSk::generate(&mut *rng);
            let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
            let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridSigKeypair {
                suite,
                primary_pk: ed_pk,
                primary_sk: LockedVec::from_vec(ed_sk.to_bytes().to_vec()),
                secondary_pk: slh_pk.into_bytes().to_vec(),
                secondary_sk: LockedVec::from_vec(slh_sk.into_bytes().to_vec()),
            })
        }
        SuiteId::FallbackSigLatticeHash => {
            let (dsa_pk, dsa_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut *rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridSigKeypair {
                suite,
                primary_pk: dsa_pk.into_bytes().to_vec(),
                primary_sk: LockedVec::from_vec(dsa_sk.into_bytes().to_vec()),
                secondary_pk: slh_pk.into_bytes().to_vec(),
                secondary_sk: LockedVec::from_vec(slh_sk.into_bytes().to_vec()),
            })
        }
        SuiteId::SingularitySigHashOnly => {
            let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(rng)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            Ok(HybridSigKeypair {
                suite,
                primary_pk: slh_pk.into_bytes().to_vec(),
                primary_sk: LockedVec::from_vec(slh_sk.into_bytes().to_vec()),
                secondary_pk: Vec::new(),
                secondary_sk: LockedVec::empty(),
            })
        }
        _ => Err(CryptoError::PolicyDenied {
            suite,
            mode: policy.system_mode(),
        }),
    }
}

/// Signs `message` with a SPARK-authorized signature suite, returning a
/// `CanonicalEnvelope` bound to `suite_id` and `policy_epoch`.
pub fn hybrid_sign<R: RngCore + CryptoRng>(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    keypair: &HybridSigKeypair,
    message: &[u8],
    rng: &mut R,
) -> Result<CanonicalEnvelope, CryptoError> {
    enforce_policy(policy, profile, keypair.suite)?;

    // Domain-bind the signed payload with suite_id to prevent cross-suite replay.
    let mut framed_msg = Vec::with_capacity(SIG_CONTEXT.len() + 1 + message.len());
    framed_msg.extend_from_slice(SIG_CONTEXT);
    framed_msg.push(keypair.suite as u8);
    framed_msg.extend_from_slice(message);

    let (primary_sig, secondary_sig) = match keypair.suite {
        SuiteId::WebSigHybrid => {
            let mut ed_arr: [u8; 32] = keypair
                .primary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let ed_sk = EdSk::from_bytes(&ed_arr);
            ed_arr.zeroize();
            let s1 = ed_sk.sign(&framed_msg).to_bytes().to_vec();

            let mut dsa_arr: [u8; ml_dsa_65::SK_LEN] = keypair
                .secondary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dsa_res = ml_dsa_65::PrivateKey::try_from_bytes(dsa_arr);
            dsa_arr.zeroize();
            let dsa_sk = dsa_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s2 = dsa_sk
                .try_sign_with_rng(rng, &framed_msg, SIG_CONTEXT)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            (s1, s2)
        }
        SuiteId::BankingSigHybrid => {
            let mut ed_arr: [u8; 32] = keypair
                .primary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let ed_sk = EdSk::from_bytes(&ed_arr);
            ed_arr.zeroize();
            let s1 = ed_sk.sign(&framed_msg).to_bytes().to_vec();

            let mut dsa_arr: [u8; ml_dsa_87::SK_LEN] = keypair
                .secondary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dsa_res = ml_dsa_87::PrivateKey::try_from_bytes(dsa_arr);
            dsa_arr.zeroize();
            let dsa_sk = dsa_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s2 = dsa_sk
                .try_sign_with_rng(rng, &framed_msg, SIG_CONTEXT)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            (s1, s2)
        }
        SuiteId::FallbackSigEccHash => {
            let mut ed_arr: [u8; 32] = keypair
                .primary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let ed_sk = EdSk::from_bytes(&ed_arr);
            ed_arr.zeroize();
            let s1 = ed_sk.sign(&framed_msg).to_bytes().to_vec();

            let mut slh_arr: [u8; slh_dsa_shake_256f::SK_LEN] = keypair
                .secondary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let slh_res = slh_dsa_shake_256f::PrivateKey::try_from_bytes(&slh_arr);
            slh_arr.zeroize();
            let slh_sk = slh_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s2 = slh_sk
                .try_sign_with_rng(rng, &framed_msg, SIG_CONTEXT, true)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            (s1, s2)
        }
        SuiteId::FallbackSigLatticeHash => {
            let mut dsa_arr: [u8; ml_dsa_87::SK_LEN] = keypair
                .primary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dsa_res = ml_dsa_87::PrivateKey::try_from_bytes(dsa_arr);
            dsa_arr.zeroize();
            let dsa_sk = dsa_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s1 = dsa_sk
                .try_sign_with_rng(&mut *rng, &framed_msg, SIG_CONTEXT)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();

            let mut slh_arr: [u8; slh_dsa_shake_256f::SK_LEN] = keypair
                .secondary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let slh_res = slh_dsa_shake_256f::PrivateKey::try_from_bytes(&slh_arr);
            slh_arr.zeroize();
            let slh_sk = slh_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s2 = slh_sk
                .try_sign_with_rng(rng, &framed_msg, SIG_CONTEXT, true)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            (s1, s2)
        }
        SuiteId::SingularitySigHashOnly => {
            let mut slh_arr: [u8; slh_dsa_shake_256f::SK_LEN] = keypair
                .primary_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let slh_res = slh_dsa_shake_256f::PrivateKey::try_from_bytes(&slh_arr);
            slh_arr.zeroize();
            let slh_sk = slh_res.map_err(|_| CryptoError::PrimitiveFailure)?;
            let s1 = slh_sk
                .try_sign_with_rng(rng, &framed_msg, SIG_CONTEXT, true)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            (s1, Vec::new())
        }
        _ => {
            return Err(CryptoError::PolicyDenied {
                suite: keypair.suite,
                mode: policy.system_mode(),
            })
        }
    };

    Ok(CanonicalEnvelope::new(
        EnvelopeKind::Signature,
        keypair.suite,
        policy.epoch(),
        primary_sig,
        secondary_sig,
    ))
}

/// Verifies a hybrid or singularity signature `CanonicalEnvelope` after SPARK
/// policy authorization. For hybrid suites, BOTH signature checks ALWAYS run
/// and their results are combined in constant time via [`ct_combine_verify`].
pub fn hybrid_verify(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    pk: &HybridSigPublicKey,
    message: &[u8],
    envelope: &CanonicalEnvelope,
) -> Result<(), CryptoError> {
    if envelope.kind != EnvelopeKind::Signature {
        return Err(CryptoError::MalformedEnvelope);
    }
    if envelope.suite_id != pk.suite {
        return Err(CryptoError::SuiteMismatch {
            expected: pk.suite,
            actual: envelope.suite_id,
        });
    }
    enforce_policy(policy, profile, pk.suite)?;

    let mut framed_msg = Vec::with_capacity(SIG_CONTEXT.len() + 1 + message.len());
    framed_msg.extend_from_slice(SIG_CONTEXT);
    framed_msg.push(pk.suite as u8);
    framed_msg.extend_from_slice(message);

    let ok = match pk.suite {
        SuiteId::WebSigHybrid => {
            let ed_ok = verify_ed25519(&pk.primary_pk, &framed_msg, &envelope.primary);
            let pqc_ok = verify_ml_dsa_65(&pk.secondary_pk, &framed_msg, &envelope.secondary);
            ct_combine_verify(ed_ok, pqc_ok)
        }
        SuiteId::BankingSigHybrid => {
            let ed_ok = verify_ed25519(&pk.primary_pk, &framed_msg, &envelope.primary);
            let pqc_ok = verify_ml_dsa_87(&pk.secondary_pk, &framed_msg, &envelope.secondary);
            ct_combine_verify(ed_ok, pqc_ok)
        }
        SuiteId::FallbackSigEccHash => {
            let ed_ok = verify_ed25519(&pk.primary_pk, &framed_msg, &envelope.primary);
            let slh_ok = verify_slh_dsa_256f(&pk.secondary_pk, &framed_msg, &envelope.secondary);
            ct_combine_verify(ed_ok, slh_ok)
        }
        SuiteId::FallbackSigLatticeHash => {
            let dsa_ok = verify_ml_dsa_87(&pk.primary_pk, &framed_msg, &envelope.primary);
            let slh_ok = verify_slh_dsa_256f(&pk.secondary_pk, &framed_msg, &envelope.secondary);
            ct_combine_verify(dsa_ok, slh_ok)
        }
        SuiteId::SingularitySigHashOnly => {
            envelope.secondary.is_empty()
                && verify_slh_dsa_256f(&pk.primary_pk, &framed_msg, &envelope.primary)
        }
        _ => false,
    };

    if ok {
        Ok(())
    } else {
        Err(CryptoError::VerificationFailed)
    }
}

fn verify_ed25519(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = EdPk::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = EdSig::from_bytes(&sig_arr);
    vk.verify(msg, &sig).is_ok()
}

fn verify_ml_dsa_65(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    vk.verify(msg, &sig_arr, SIG_CONTEXT)
}

fn verify_ml_dsa_87(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; ml_dsa_87::PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_87::SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    vk.verify(msg, &sig_arr, SIG_CONTEXT)
}

fn verify_slh_dsa_256f(pk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; slh_dsa_shake_256f::PK_LEN], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; slh_dsa_shake_256f::SIG_LEN], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = slh_dsa_shake_256f::PublicKey::try_from_bytes(&pk_arr) else {
        return false;
    };
    vk.verify(msg, &sig_arr, SIG_CONTEXT)
}

// ============================================================================
//  3. FORWARD-SECRECY AEAD SEAL / OPEN (AES-256-GCM & ChaCha20-Poly1305)
// ============================================================================

/// Seals `plaintext` using the next forward-secret ratchet key and the AEAD
/// mandated by `suite` (`AES-256-GCM` for Banking, `ChaCha20-Poly1305` for Web).
pub fn seal_ratcheted_message(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    suite: SuiteId,
    ratchet: &mut SessionRatchet,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<CanonicalEnvelope, CryptoError> {
    enforce_policy(policy, profile, suite)?;

    let (msg_key, nonce_bytes) = ratchet.next_message_key()?;
    let mut full_aad = Vec::with_capacity(9 + aad.len());
    full_aad.push(suite as u8);
    full_aad.extend_from_slice(&policy.epoch().to_be_bytes());
    full_aad.extend_from_slice(aad);

    let ciphertext = match suite {
        SuiteId::BankingKemHybrid => {
            let cipher = Aes256Gcm::new(msg_key.as_bytes().into());
            let nonce = AesNonce::from_slice(&nonce_bytes);
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| CryptoError::PrimitiveFailure)?
        }
        SuiteId::WebKemHybrid => {
            let cipher = ChaCha20Poly1305::new(msg_key.as_bytes().into());
            let nonce = ChaChaNonce::from_slice(&nonce_bytes);
            cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| CryptoError::PrimitiveFailure)?
        }
        _ => {
            return Err(CryptoError::PolicyDenied {
                suite,
                mode: policy.system_mode(),
            })
        }
    };

    Ok(CanonicalEnvelope::new(
        EnvelopeKind::SealedMessage,
        suite,
        policy.epoch(),
        nonce_bytes.to_vec(),
        ciphertext,
    ))
}

/// Opens a ratcheted AEAD `CanonicalEnvelope` after SPARK policy authorization.
pub fn open_ratcheted_message(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    ratchet: &mut SessionRatchet,
    envelope: &CanonicalEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope.kind != EnvelopeKind::SealedMessage {
        return Err(CryptoError::MalformedEnvelope);
    }
    enforce_policy(policy, profile, envelope.suite_id)?;

    let (msg_key, expected_nonce) = ratchet.next_message_key()?;
    if envelope.primary.as_slice() != expected_nonce.as_slice() {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut full_aad = Vec::with_capacity(9 + aad.len());
    full_aad.push(envelope.suite_id as u8);
    full_aad.extend_from_slice(&envelope.policy_epoch.to_be_bytes());
    full_aad.extend_from_slice(aad);

    match envelope.suite_id {
        SuiteId::BankingKemHybrid => {
            let cipher = Aes256Gcm::new(msg_key.as_bytes().into());
            let nonce = AesNonce::from_slice(&expected_nonce);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &envelope.secondary,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)
        }
        SuiteId::WebKemHybrid => {
            let cipher = ChaCha20Poly1305::new(msg_key.as_bytes().into());
            let nonce = ChaChaNonce::from_slice(&expected_nonce);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &envelope.secondary,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptionFailed)
        }
        _ => Err(CryptoError::PolicyDenied {
            suite: envelope.suite_id,
            mode: policy.system_mode(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_policy_sys::{AlgoId, AlgoStatus, SystemMode};
    use rand::rngs::OsRng;

    #[test]
    fn hybrid_kem_banking_and_web_roundtrip_with_ratchet() {
        let policy = PolicyEngine::new();
        let mut rng = OsRng;

        for (profile, suite) in [
            (SecurityProfile::BankingCritical, SuiteId::BankingKemHybrid),
            (SecurityProfile::CryptoWeb, SuiteId::WebKemHybrid),
        ] {
            let kp = hybrid_kem_keygen(&policy, profile, suite, &mut rng).unwrap();
            let pk = kp.public_key();

            let (env, alice_secret) =
                hybrid_kem_encapsulate(&policy, profile, &pk, &mut rng).unwrap();
            let wire = env.to_bytes();
            let decoded = CanonicalEnvelope::from_bytes(&wire).unwrap();
            let bob_secret = hybrid_kem_decapsulate(&policy, profile, &kp, &decoded).unwrap();

            assert_eq!(alice_secret.as_bytes(), bob_secret.as_bytes());

            // Forward-secrecy ratchet AEAD roundtrip across 2 messages.
            let mut alice_ratchet = SessionRatchet::new(alice_secret, suite);
            let mut bob_ratchet = SessionRatchet::new(bob_secret, suite);

            for msg in [b"transfer 1000000 IRR".as_slice(), b"settlement confirmed".as_slice()] {
                let sealed =
                    seal_ratcheted_message(&policy, profile, suite, &mut alice_ratchet, msg, b"aad")
                        .unwrap();
                let opened =
                    open_ratcheted_message(&policy, profile, &mut bob_ratchet, &sealed, b"aad")
                        .unwrap();
                assert_eq!(opened, msg);
            }
        }
    }

    #[test]
    fn spark_blocks_compromised_kem_immediately() {
        let mut policy = PolicyEngine::new();
        let mut rng = OsRng;

        let kp = hybrid_kem_keygen(
            &policy,
            SecurityProfile::BankingCritical,
            SuiteId::BankingKemHybrid,
            &mut rng,
        )
        .unwrap();

        // Canary triggers: ML-KEM-1024 compromised!
        policy
            .apply_update(1, AlgoId::MlKem1024, AlgoStatus::Compromised)
            .unwrap();

        let err = hybrid_kem_encapsulate(
            &policy,
            SecurityProfile::BankingCritical,
            &kp.public_key(),
            &mut rng,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            CryptoError::PolicyDenied {
                suite: SuiteId::BankingKemHybrid,
                ..
            }
        ));
    }

    #[test]
    fn hybrid_sig_day_zero_and_singularity_end_to_end() {
        let mut policy = PolicyEngine::new();
        let mut rng = OsRng;
        let payload = b"AEGIS-PQC block header #42";

        // 1. Normal mode: Ed25519 + ML-DSA-87 works.
        let banking_kp = hybrid_sig_keygen(
            &policy,
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid,
            &mut rng,
        )
        .unwrap();
        let sig_env = hybrid_sign(
            &policy,
            SecurityProfile::BankingCritical,
            &banking_kp,
            payload,
            &mut rng,
        )
        .unwrap();
        let wire = sig_env.to_bytes();
        let decoded = CanonicalEnvelope::from_bytes(&wire).unwrap();
        hybrid_verify(
            &policy,
            SecurityProfile::BankingCritical,
            &banking_kp.public_key(),
            payload,
            &decoded,
        )
        .unwrap();

        // Tampering with either message or signature fails constant-time verify.
        assert_eq!(
            hybrid_verify(
                &policy,
                SecurityProfile::BankingCritical,
                &banking_kp.public_key(),
                b"tampered",
                &decoded,
            ),
            Err(CryptoError::VerificationFailed)
        );

        // 2. Day-Zero break of ML-DSA-87 + ML-DSA-65 -> SPARK denies BankingSigHybrid,
        //    automatically selects FallbackSigEccHash (Ed25519 + SLH-DSA-SHAKE-256f).
        policy
            .apply_update(10, AlgoId::MlDsa87, AlgoStatus::Compromised)
            .unwrap();
        policy
            .apply_update(10, AlgoId::MlDsa65, AlgoStatus::Compromised)
            .unwrap();

        assert!(matches!(
            hybrid_sign(
                &policy,
                SecurityProfile::BankingCritical,
                &banking_kp,
                payload,
                &mut rng
            ),
            Err(CryptoError::PolicyDenied { .. })
        ));

        let fallback_suite = policy.select_best_sig_suite(SecurityProfile::BankingCritical);
        assert_eq!(fallback_suite, SuiteId::FallbackSigEccHash);
        let fallback_kp =
            hybrid_sig_keygen(&policy, SecurityProfile::BankingCritical, fallback_suite, &mut rng)
                .unwrap();
        let fallback_sig = hybrid_sign(
            &policy,
            SecurityProfile::BankingCritical,
            &fallback_kp,
            payload,
            &mut rng,
        )
        .unwrap();
        hybrid_verify(
            &policy,
            SecurityProfile::BankingCritical,
            &fallback_kp.public_key(),
            payload,
            &fallback_sig,
        )
        .unwrap();

        // 3. Singularity: Ed25519 also breaks -> Mode_Singularity_Hash_Only!
        policy
            .apply_update(20, AlgoId::Ed25519, AlgoStatus::Compromised)
            .unwrap();
        assert_eq!(policy.system_mode(), SystemMode::SingularityHashOnly);

        let sing_suite = policy.select_best_sig_suite(SecurityProfile::SingularityEmergency);
        assert_eq!(sing_suite, SuiteId::SingularitySigHashOnly);
        let sing_kp = hybrid_sig_keygen(
            &policy,
            SecurityProfile::SingularityEmergency,
            sing_suite,
            &mut rng,
        )
        .unwrap();
        let sing_sig = hybrid_sign(
            &policy,
            SecurityProfile::SingularityEmergency,
            &sing_kp,
            payload,
            &mut rng,
        )
        .unwrap();
        hybrid_verify(
            &policy,
            SecurityProfile::SingularityEmergency,
            &sing_kp.public_key(),
            payload,
            &sing_sig,
        )
        .unwrap();
    }

    #[test]
    fn canonical_envelope_rejects_trailing_bytes_and_bad_reserved() {
        let env = CanonicalEnvelope::new(
            EnvelopeKind::Signature,
            SuiteId::BankingSigHybrid,
            7,
            alloc::vec![1, 2, 3],
            alloc::vec![4, 5],
        );
        let mut bytes = env.to_bytes();
        assert_eq!(CanonicalEnvelope::from_bytes(&bytes).unwrap(), env);

        // Trailing garbage byte MUST be rejected.
        bytes.push(0xFF);
        assert_eq!(
            CanonicalEnvelope::from_bytes(&bytes),
            Err(CryptoError::MalformedEnvelope)
        );

        // Non-zero reserved byte MUST be rejected.
        let mut bad_reserved = env.to_bytes();
        bad_reserved[7] = 1;
        assert_eq!(
            CanonicalEnvelope::from_bytes(&bad_reserved),
            Err(CryptoError::MalformedEnvelope)
        );
    }
}
