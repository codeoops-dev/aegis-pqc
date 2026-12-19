//! Pluggable HSM Key Provider Abstraction & Encrypted Software Key Vault (`#![no_std]` + `alloc`).
//!
//! Provides two complementary key storage layers:
//! 1. **[`HsmKeyProvider`] Trait:** Standard boundary for hardware security
//!    modules (PKCS#11, KMIP, TPM 2.0, CloudHSM, YubiHSM). Private key material
//!    never leaves the HSM; [`hsm_policy_sign`] enforces Ada/SPARK authorization
//!    before delegating signing to the HSM.
//! 2. **[`EncryptedKeyVault`]:** Secure default software vault sealing key
//!    material with `HKDF-SHA3-512` + `AES-256-GCM` (bound to `suite_id` and
//!    `key_label` via AAD) and unsealing directly into OS-locked RAM ([`LockedVec`]).

use alloc::vec::Vec;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use aegis_policy_sys::{PolicyEngine, SecurityProfile, SuiteId};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha3::Sha3_512;
use zeroize::Zeroize;

use crate::envelope::{CanonicalEnvelope, EnvelopeKind};
use crate::memory::LockedVec;
use crate::CryptoError;

pub const VAULT_MAGIC: [u8; 4] = *b"AGKV";
pub const VAULT_VERSION: u8 = 1;
const VAULT_KDF_DOMAIN: &[u8] = b"AEGIS-PQC-KEY-VAULT-V1";
const HSM_SIG_CONTEXT: &[u8] = b"AEGIS-PQC-SIG-V1";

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

/// Opaque reference to a key stored inside an external HSM or Key Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHandle {
    pub key_id: [u8; 32],
    pub suite: SuiteId,
}

/// Hardware Security Module (HSM) / External Key Provider boundary.
///
/// Implement this trait for PKCS#11, KMIP, TPM 2.0, or CloudHSM backends so
/// long-term private keys never leave tamper-resistant hardware.
pub trait HsmKeyProvider {
    /// Returns the public key components `(primary_pk, secondary_pk)` for `handle`.
    fn public_key_components(&self, handle: &KeyHandle) -> Result<(Vec<u8>, Vec<u8>), CryptoError>;

    /// Executes signing inside the HSM over `framed_msg`, returning
    /// `(primary_sig, secondary_sig)`. Private key material never leaves the HSM.
    fn sign_framed(
        &self,
        handle: &KeyHandle,
        framed_msg: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError>;
}

/// SPARK-gated signing wrapper for any [`HsmKeyProvider`]:
/// 1. Checks `PolicyEngine::is_suite_authorized(profile, handle.suite)` in Ada/SPARK.
/// 2. Domain-frames `message` with `SIG_CONTEXT || suite_id`.
/// 3. Delegates signing to the HSM (private key never leaves hardware).
/// 4. Wraps the result in a canonical `CanonicalEnvelope` bound to `policy.epoch()`.
pub fn hsm_policy_sign(
    policy: &PolicyEngine,
    profile: SecurityProfile,
    provider: &dyn HsmKeyProvider,
    handle: &KeyHandle,
    message: &[u8],
) -> Result<CanonicalEnvelope, CryptoError> {
    if !policy.is_suite_authorized(profile, handle.suite) {
        return Err(CryptoError::PolicyDenied {
            suite: handle.suite,
            mode: policy.system_mode(),
        });
    }

    let mut framed_msg = Vec::with_capacity(HSM_SIG_CONTEXT.len() + 1 + message.len());
    framed_msg.extend_from_slice(HSM_SIG_CONTEXT);
    framed_msg.push(handle.suite as u8);
    framed_msg.extend_from_slice(message);

    let (primary_sig, secondary_sig) = provider.sign_framed(handle, &framed_msg)?;

    Ok(CanonicalEnvelope::new(
        EnvelopeKind::Signature,
        handle.suite,
        policy.epoch(),
        primary_sig,
        secondary_sig,
    ))
}

/// Encrypted Software Key Vault (`HKDF-SHA3-512` + `AES-256-GCM`).
///
/// Wire format (strict canonical):
/// - `0..4`:   Magic `b"AGKV"`
/// - `4`:      Version (`1`)
/// - `5`:      `SuiteId` byte
/// - `6..38`:  32-byte random salt
/// - `38..50`: 12-byte random AES-256-GCM nonce
/// - `50..54`: `ciphertext_len` (`u32` big-endian)
/// - `54..`:   AES-256-GCM ciphertext + 16-byte authentication tag
pub struct EncryptedKeyVault;

impl EncryptedKeyVault {
    fn derive_wrapping_key(
        master_kek: &[u8],
        salt: &[u8; 32],
        suite: SuiteId,
        key_label: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let hk = Hkdf::<Sha3_512>::new(Some(salt), master_kek);
        let mut info = Vec::with_capacity(VAULT_KDF_DOMAIN.len() + 1 + key_label.len());
        info.extend_from_slice(VAULT_KDF_DOMAIN);
        info.push(suite as u8);
        info.extend_from_slice(key_label);

        let mut key = [0u8; 32];
        hk.expand(&info, &mut key)
            .map_err(|_| CryptoError::PrimitiveFailure)?;
        Ok(key)
    }

    fn build_aad(suite: SuiteId, key_label: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(6 + key_label.len());
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.push(VAULT_VERSION);
        aad.push(suite as u8);
        aad.extend_from_slice(key_label);
        aad
    }

    /// Seals `secret_material` under `master_kek` and `key_label`, returning a
    /// canonical encrypted vault blob safe to store on disk or object storage.
    pub fn seal<R: RngCore + CryptoRng>(
        master_kek: &[u8],
        suite: SuiteId,
        key_label: &[u8],
        secret_material: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, CryptoError> {
        if master_kek.len() < 32 {
            return Err(CryptoError::PrimitiveFailure);
        }

        let mut salt = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        let mut wrap_key = Self::derive_wrapping_key(master_kek, &salt, suite, key_label)?;
        let cipher = Aes256Gcm::new((&wrap_key).into());
        wrap_key.zeroize();

        let aad = Self::build_aad(suite, key_label);
        let ciphertext = cipher
            .encrypt(
                AesNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: secret_material,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::PrimitiveFailure)?;

        let mut blob = Vec::with_capacity(54 + ciphertext.len());
        blob.extend_from_slice(&VAULT_MAGIC);
        blob.push(VAULT_VERSION);
        blob.push(suite as u8);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    /// Verifies and decrypts an encrypted vault blob directly into OS-locked RAM
    /// ([`LockedVec`]). Rejects wrong KEK, wrong `key_label`, tampered bytes,
    /// or trailing garbage.
    pub fn unseal(
        master_kek: &[u8],
        key_label: &[u8],
        blob: &[u8],
    ) -> Result<(SuiteId, LockedVec), CryptoError> {
        if master_kek.len() < 32 || blob.len() < 54 {
            return Err(CryptoError::MalformedEnvelope);
        }
        if blob[0..4] != VAULT_MAGIC || blob[4] != VAULT_VERSION {
            return Err(CryptoError::MalformedEnvelope);
        }

        let suite = suite_from_u8(blob[5])?;
        let salt: [u8; 32] = blob[6..38]
            .try_into()
            .map_err(|_| CryptoError::MalformedEnvelope)?;
        let nonce_bytes: [u8; 12] = blob[38..50]
            .try_into()
            .map_err(|_| CryptoError::MalformedEnvelope)?;
        let ct_len = u32::from_be_bytes(
            blob[50..54]
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope)?,
        ) as usize;

        if blob.len() - 54 != ct_len {
            return Err(CryptoError::MalformedEnvelope);
        }

        let mut wrap_key = Self::derive_wrapping_key(master_kek, &salt, suite, key_label)?;
        let cipher = Aes256Gcm::new((&wrap_key).into());
        wrap_key.zeroize();

        let aad = Self::build_aad(suite, key_label);
        let plaintext = cipher
            .decrypt(
                AesNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &blob[54..],
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok((suite, LockedVec::from_vec(plaintext)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_policy_sys::{AlgoId, AlgoStatus};
    use ed25519_dalek::{Signer as _, SigningKey as EdSk};
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner};
    use rand::rngs::OsRng;

    #[test]
    fn encrypted_key_vault_seals_and_unseals_into_locked_ram() {
        let mut rng = OsRng;
        let master_kek = [0x5Au8; 32];
        let secret_key_bytes = [0xC3u8; 64];

        let blob = EncryptedKeyVault::seal(
            &master_kek,
            SuiteId::BankingSigHybrid,
            b"nuclear-ctrl-signer-01",
            &secret_key_bytes,
            &mut rng,
        )
        .unwrap();

        let (suite, unlocked) =
            EncryptedKeyVault::unseal(&master_kek, b"nuclear-ctrl-signer-01", &blob).unwrap();
        assert_eq!(suite, SuiteId::BankingSigHybrid);
        assert_eq!(unlocked.as_slice(), &secret_key_bytes);

        // Wrong key_label (context binding) MUST fail decryption!
        assert_eq!(
            EncryptedKeyVault::unseal(&master_kek, b"wrong-label", &blob).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Wrong master KEK MUST fail decryption!
        let wrong_kek = [0x01u8; 32];
        assert_eq!(
            EncryptedKeyVault::unseal(&wrong_kek, b"nuclear-ctrl-signer-01", &blob).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Trailing garbage byte MUST be rejected!
        let mut trailing = blob.clone();
        trailing.push(0x00);
        assert_eq!(
            EncryptedKeyVault::unseal(&master_kek, b"nuclear-ctrl-signer-01", &trailing)
                .unwrap_err(),
            CryptoError::MalformedEnvelope
        );
    }

    /// Reference mock HSM verifying that `hsm_policy_sign` enforces SPARK policy
    /// BEFORE invoking the HSM and verifies cleanly with `hybrid_verify`.
    struct MockBankingHsm {
        ed_sk: EdSk,
        dsa_pk: Vec<u8>,
        dsa_sk: LockedVec,
    }

    impl HsmKeyProvider for MockBankingHsm {
        fn public_key_components(
            &self,
            _handle: &KeyHandle,
        ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
            Ok((
                self.ed_sk.verifying_key().to_bytes().to_vec(),
                self.dsa_pk.clone(),
            ))
        }

        fn sign_framed(
            &self,
            _handle: &KeyHandle,
            framed_msg: &[u8],
        ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
            let mut rng = OsRng;
            let s1 = self.ed_sk.sign(framed_msg).to_bytes().to_vec();
            let mut dsa_arr: [u8; ml_dsa_87::SK_LEN] = self
                .dsa_sk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            let dsa_sk = ml_dsa_87::PrivateKey::try_from_bytes(dsa_arr)
                .map_err(|_| CryptoError::PrimitiveFailure)?;
            dsa_arr.zeroize();
            let s2 = dsa_sk
                .try_sign_with_rng(&mut rng, framed_msg, HSM_SIG_CONTEXT)
                .map_err(|_| CryptoError::PrimitiveFailure)?
                .to_vec();
            Ok((s1, s2))
        }
    }

    #[test]
    fn hsm_policy_sign_enforces_spark_before_hardware_call() {
        let mut rng = OsRng;
        let mut policy = PolicyEngine::new();
        let (dsa_pk, dsa_sk) = ml_dsa_87::KG::try_keygen_with_rng(&mut rng).unwrap();
        let hsm = MockBankingHsm {
            ed_sk: EdSk::generate(&mut rng),
            dsa_pk: dsa_pk.into_bytes().to_vec(),
            dsa_sk: LockedVec::from_vec(dsa_sk.into_bytes().to_vec()),
        };
        let handle = KeyHandle {
            key_id: [0x01; 32],
            suite: SuiteId::BankingSigHybrid,
        };

        let env = hsm_policy_sign(
            &policy,
            SecurityProfile::BankingCritical,
            &hsm,
            &handle,
            b"hsm-signed-command",
        )
        .unwrap();

        let (pk1, pk2) = hsm.public_key_components(&handle).unwrap();
        let pk = crate::suites::HybridSigPublicKey {
            suite: SuiteId::BankingSigHybrid,
            primary_pk: pk1,
            secondary_pk: pk2,
        };
        crate::suites::hybrid_verify(
            &policy,
            SecurityProfile::BankingCritical,
            &pk,
            b"hsm-signed-command",
            &env,
        )
        .unwrap();

        // Compromise ML-DSA-87 -> SPARK blocks HSM signing immediately!
        policy
            .apply_update(1, AlgoId::MlDsa87, AlgoStatus::Compromised)
            .unwrap();
        assert!(matches!(
            hsm_policy_sign(
                &policy,
                SecurityProfile::BankingCritical,
                &hsm,
                &handle,
                b"must-be-blocked",
            ),
            Err(CryptoError::PolicyDenied {
                suite: SuiteId::BankingSigHybrid,
                ..
            })
        ));
    }
}
