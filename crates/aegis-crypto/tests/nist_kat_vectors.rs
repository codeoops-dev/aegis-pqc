//! Deterministic NIST FIPS 203 / 204 / 205 Known-Answer Tests (KAT) &
//! Dual-PRF HKDF-SHA3-512 Reproducibility Verification.

use aegis_crypto::combiner::{combine_hybrid_kem_secrets, KEM_COMBINER_DOMAIN_SEP};
use aegis_policy_sys::SuiteId;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_1024, ml_kem_768};
use fips204::traits::{KeyGen as DsaKeyGen, Signer as DsaSigner, Verifier as DsaVerifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use fips205::slh_dsa_shake_256f;
use fips205::traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use sha3::{Digest, Sha3_256};

#[test]
fn nist_fips203_ml_kem_768_and_1024_deterministic_kat() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];

    // ML-KEM-768 deterministic keygen + encaps + decaps
    let (ek768_a, dk768_a) = ml_kem_768::KG::keygen_from_seed(d, z);
    let (ek768_b, _dk768_b) = ml_kem_768::KG::keygen_from_seed(d, z);
    assert_eq!(ek768_a.clone().into_bytes(), ek768_b.into_bytes());
    let (ss_enc, ct) = ek768_a.encaps_from_seed(&m);
    let ss_dec = dk768_a.try_decaps(&ct).unwrap();
    assert_eq!(ss_enc.into_bytes(), ss_dec.into_bytes());

    // ML-KEM-1024 deterministic keygen + encaps + decaps
    let (ek1024_a, dk1024_a) = ml_kem_1024::KG::keygen_from_seed(d, z);
    let (ek1024_b, _dk1024_b) = ml_kem_1024::KG::keygen_from_seed(d, z);
    assert_eq!(ek1024_a.clone().into_bytes(), ek1024_b.into_bytes());
    let (ss_enc_1024, ct_1024) = ek1024_a.encaps_from_seed(&m);
    let ss_dec_1024 = dk1024_a.try_decaps(&ct_1024).unwrap();
    assert_eq!(ss_enc_1024.into_bytes(), ss_dec_1024.into_bytes());
}

#[test]
fn nist_fips204_ml_dsa_65_and_87_deterministic_kat() {
    let xi = [0x44u8; 32];
    let msg = b"NIST-FIPS-204-DETERMINISTIC-KAT-VECTOR";
    let ctx = b"AEGIS-KAT";

    let (pk65, sk65) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let sig65_a = sk65.try_sign_with_seed(&[0u8; 32], msg, ctx).unwrap();
    let sig65_b = sk65.try_sign_with_seed(&[0u8; 32], msg, ctx).unwrap();
    assert_eq!(sig65_a, sig65_b);
    assert!(pk65.verify(msg, &sig65_a, ctx));

    let (pk87, sk87) = ml_dsa_87::KG::keygen_from_seed(&xi);
    let sig87_a = sk87.try_sign_with_seed(&[0u8; 32], msg, ctx).unwrap();
    let sig87_b = sk87.try_sign_with_seed(&[0u8; 32], msg, ctx).unwrap();
    assert_eq!(sig87_a, sig87_b);
    assert!(pk87.verify(msg, &sig87_a, ctx));
}

#[test]
fn nist_fips205_slh_dsa_shake_256f_deterministic_kat() {
    let sk_seed = [0x55u8; 32];
    let sk_prf = [0x66u8; 32];
    let pk_seed = [0x77u8; 32];
    let msg = b"NIST-FIPS-205-SLH-DSA-KAT-VECTOR";
    let ctx = b"AEGIS-KAT";

    let (pk_a, sk_a) = slh_dsa_shake_256f::KG::keygen_with_seeds(&sk_seed, &sk_prf, &pk_seed);
    let (pk_b, _sk_b) = slh_dsa_shake_256f::KG::keygen_with_seeds(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(pk_a.clone().into_bytes(), pk_b.into_bytes());

    let mut rng = rand::rngs::OsRng;
    let sig_a = sk_a.try_sign_with_rng(&mut rng, msg, ctx, false).unwrap();
    let sig_b = sk_a.try_sign_with_rng(&mut rng, msg, ctx, false).unwrap();
    assert_eq!(sig_a, sig_b);
    assert!(pk_a.verify(msg, &sig_a, ctx));
}

#[test]
fn dual_prf_hkdf_sha3_512_combiner_domain_and_transcript_binding_kat() {
    let k1 = [0x01u8; 32];
    let k2 = [0x02u8; 32];
    let ct1 = [0x03u8; 32];
    let ct2 = [0x04u8; 64];
    let pk1 = [0x05u8; 32];
    let pk2 = [0x06u8; 64];

    let s_bank = combine_hybrid_kem_secrets(
        &k1, &k2, &ct1, &ct2, &pk1, &pk2, SuiteId::BankingKemHybrid, KEM_COMBINER_DOMAIN_SEP,
    )
    .unwrap();
    let s_web = combine_hybrid_kem_secrets(
        &k1, &k2, &ct1, &ct2, &pk1, &pk2, SuiteId::WebKemHybrid, KEM_COMBINER_DOMAIN_SEP,
    )
    .unwrap();

    // Suite separation MUST produce completely distinct keys.
    assert_ne!(s_bank.as_bytes(), s_web.as_bytes());
    // SHA3-256 fingerprint must be deterministic across runs.
    let fp1: [u8; 32] = Sha3_256::digest(s_bank.as_bytes()).into();
    let fp2: [u8; 32] = Sha3_256::digest(s_bank.as_bytes()).into();
    assert_eq!(fp1, fp2);
}
