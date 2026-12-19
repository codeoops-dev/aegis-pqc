/*
 * AEGIS-PQC Universal C-ABI Header (C99 / C++11 compatible)
 *
 * Link against: aegis_pqc.dll (Windows), libaegis_pqc.so (Linux), or libaegis_pqc.dylib (macOS)
 * Runtime dependency: libaegis_policy.dll/.so/.dylib (formally verified Ada/SPARK core)
 */

#ifndef AEGIS_PQC_H
#define AEGIS_PQC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define AEGIS_OK                       0
#define AEGIS_ERR_NULL_PTR            -1
#define AEGIS_ERR_INVALID_ARG         -2
#define AEGIS_ERR_POLICY_DENIED       -3
#define AEGIS_ERR_VERIFICATION_FAILED -4
#define AEGIS_ERR_MALFORMED_ENVELOPE  -5
#define AEGIS_ERR_EPOCH_DOWNGRADE     -6
#define AEGIS_ERR_NON_MONOTONIC       -7
#define AEGIS_ERR_PRIMITIVE           -8
#define AEGIS_ERR_PANIC              -99

/* SecurityProfile */
#define AEGIS_PROFILE_CRYPTO_WEB            0
#define AEGIS_PROFILE_BANKING_CRITICAL      1
#define AEGIS_PROFILE_SINGULARITY_EMERGENCY 2

/* SystemMode */
#define AEGIS_MODE_NORMAL                0
#define AEGIS_MODE_DEGRADED              1
#define AEGIS_MODE_SINGULARITY_HASH_ONLY 2
#define AEGIS_MODE_HALTED_FAIL_CLOSED    3

/* AlgoId */
#define AEGIS_ALGO_X25519             0
#define AEGIS_ALGO_ML_KEM_768         1
#define AEGIS_ALGO_ML_KEM_1024        2
#define AEGIS_ALGO_ED25519            3
#define AEGIS_ALGO_ML_DSA_65          4
#define AEGIS_ALGO_ML_DSA_87          5
#define AEGIS_ALGO_SLH_DSA_SHAKE_256F 6
#define AEGIS_ALGO_AES_256_GCM        7
#define AEGIS_ALGO_CHACHA20_POLY1305  8

/* AlgoStatus (Monotonic Lattice) */
#define AEGIS_STATUS_ACTIVE      0
#define AEGIS_STATUS_DEPRECATED  1
#define AEGIS_STATUS_COMPROMISED 2
#define AEGIS_STATUS_REVOKED     3

/* SuiteId */
#define AEGIS_SUITE_NONE                      0
#define AEGIS_SUITE_WEB_KEM_HYBRID            1
#define AEGIS_SUITE_BANKING_KEM_HYBRID        2
#define AEGIS_SUITE_WEB_SIG_HYBRID            3
#define AEGIS_SUITE_BANKING_SIG_HYBRID        4
#define AEGIS_SUITE_FALLBACK_SIG_ECC_HASH     5
#define AEGIS_SUITE_FALLBACK_SIG_LATTICE_HASH 6
#define AEGIS_SUITE_SINGULARITY_SIG_HASH_ONLY 7

/* Owned buffer allocated by AEGIS-PQC; release with aegis_bytes_free(). */
typedef struct AegisBytes {
    uint8_t *ptr;
    size_t   len;
    size_t   cap;
} AegisBytes;

typedef struct AegisPolicyHandle     AegisPolicyHandle;
typedef struct AegisSigKeypairHandle AegisSigKeypairHandle;
typedef struct AegisKemKeypairHandle AegisKemKeypairHandle;

/* Version, FIPS 140-3 Power-On Self-Test (POST) & memory */
uint32_t aegis_ffi_abi_version(void);
int32_t  aegis_run_self_test(void);
void     aegis_bytes_free(AegisBytes buf);

/* SPARK Policy Engine */
AegisPolicyHandle *aegis_policy_create(void);
void               aegis_policy_destroy(AegisPolicyHandle *handle);
uint64_t           aegis_policy_epoch(const AegisPolicyHandle *handle);
uint8_t            aegis_policy_mode(const AegisPolicyHandle *handle);
uint8_t            aegis_pqc_select_sig_suite(const AegisPolicyHandle *handle, uint8_t profile);
uint8_t            aegis_pqc_select_kem_suite(const AegisPolicyHandle *handle, uint8_t profile);
int32_t            aegis_policy_apply_algo_update(AegisPolicyHandle *handle, uint64_t new_epoch, uint8_t algo, uint8_t new_status);
int32_t            aegis_policy_ingest_airgap_bundle(AegisPolicyHandle *handle, const uint8_t *guardian_pks_flat, size_t guardian_count, size_t threshold, const uint8_t *bundle_ptr, size_t bundle_len);

/* Hybrid & Singularity Signatures */
int32_t aegis_sig_keygen(const AegisPolicyHandle *policy, uint8_t profile, uint8_t suite, AegisSigKeypairHandle **out_kp);
void    aegis_sig_keypair_destroy(AegisSigKeypairHandle *kp);
int32_t aegis_sig_public_key(const AegisSigKeypairHandle *kp, AegisBytes *out_primary_pk, AegisBytes *out_secondary_pk);
int32_t aegis_sig_sign(const AegisPolicyHandle *policy, uint8_t profile, const AegisSigKeypairHandle *kp, const uint8_t *msg_ptr, size_t msg_len, AegisBytes *out_envelope);
int32_t aegis_sig_verify(const AegisPolicyHandle *policy, uint8_t profile, uint8_t suite, const uint8_t *pk1_ptr, size_t pk1_len, const uint8_t *pk2_ptr, size_t pk2_len, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *env_ptr, size_t env_len);

/* Hybrid KEM (X25519 + ML-KEM-768 / ML-KEM-1024) */
int32_t aegis_kem_keygen(const AegisPolicyHandle *policy, uint8_t profile, uint8_t suite, AegisKemKeypairHandle **out_kp);
void    aegis_kem_keypair_destroy(AegisKemKeypairHandle *kp);
int32_t aegis_kem_public_key(const AegisKemKeypairHandle *kp, uint8_t out_x25519_pk32[32], AegisBytes *out_pqc_ek);
int32_t aegis_kem_encapsulate(const AegisPolicyHandle *policy, uint8_t profile, uint8_t suite, const uint8_t x25519_pk32[32], const uint8_t *pqc_ek_ptr, size_t pqc_ek_len, AegisBytes *out_envelope, uint8_t out_secret32[32]);
int32_t aegis_kem_decapsulate(const AegisPolicyHandle *policy, uint8_t profile, const AegisKemKeypairHandle *kp, const uint8_t *env_ptr, size_t env_len, uint8_t out_secret32[32]);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_PQC_H */
