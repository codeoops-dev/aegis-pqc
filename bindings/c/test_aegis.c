/*
 * Live C99 End-to-End Test for AEGIS-PQC Universal C-ABI (`aegis_pqc.h` + `aegis_pqc.dll`).
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "aegis_pqc.h"

int main(void) {
    assert(aegis_ffi_abi_version() == 1);
    assert(aegis_run_self_test() == AEGIS_OK);
    printf("[C99] FIPS 140-3 Power-On Self-Test (POST) PASSED\n");

    AegisPolicyHandle *policy = aegis_policy_create();
    assert(policy != NULL);
    assert(aegis_policy_mode(policy) == AEGIS_MODE_NORMAL);

    /* 1. Hybrid KEM (X25519 + ML-KEM-1024) */
    uint8_t kem_suite = aegis_pqc_select_kem_suite(policy, AEGIS_PROFILE_BANKING_CRITICAL);
    assert(kem_suite == AEGIS_SUITE_BANKING_KEM_HYBRID);

    AegisKemKeypairHandle *kem_kp = NULL;
    assert(aegis_kem_keygen(policy, AEGIS_PROFILE_BANKING_CRITICAL, kem_suite, &kem_kp) == AEGIS_OK);

    uint8_t x_pk[32];
    AegisBytes pqc_ek = {0};
    assert(aegis_kem_public_key(kem_kp, x_pk, &pqc_ek) == AEGIS_OK);

    AegisBytes kem_env = {0};
    uint8_t alice_ss[32], bob_ss[32];
    assert(aegis_kem_encapsulate(
        policy, AEGIS_PROFILE_BANKING_CRITICAL, kem_suite,
        x_pk, pqc_ek.ptr, pqc_ek.len, &kem_env, alice_ss) == AEGIS_OK);
    assert(aegis_kem_decapsulate(
        policy, AEGIS_PROFILE_BANKING_CRITICAL, kem_kp,
        kem_env.ptr, kem_env.len, bob_ss) == AEGIS_OK);
    assert(memcmp(alice_ss, bob_ss, 32) == 0);
    printf("[C99] Hybrid KEM (X25519 + ML-KEM-1024) OK: wire=%zu bytes\n", kem_env.len);

    aegis_bytes_free(pqc_ek);
    aegis_bytes_free(kem_env);
    aegis_kem_keypair_destroy(kem_kp);

    /* 2. Hybrid Signature + Day-Zero Compromise Failover */
    uint8_t sig_suite = aegis_pqc_select_sig_suite(policy, AEGIS_PROFILE_BANKING_CRITICAL);
    assert(sig_suite == AEGIS_SUITE_BANKING_SIG_HYBRID);

    AegisSigKeypairHandle *sig_kp = NULL;
    assert(aegis_sig_keygen(policy, AEGIS_PROFILE_BANKING_CRITICAL, sig_suite, &sig_kp) == AEGIS_OK);

    AegisBytes pk1 = {0}, pk2 = {0}, sig_env = {0};
    assert(aegis_sig_public_key(sig_kp, &pk1, &pk2) == AEGIS_OK);

    const uint8_t msg[] = "hello from pure C99";
    assert(aegis_sig_sign(policy, AEGIS_PROFILE_BANKING_CRITICAL, sig_kp, msg, sizeof(msg) - 1, &sig_env) == AEGIS_OK);
    assert(aegis_sig_verify(
        policy, AEGIS_PROFILE_BANKING_CRITICAL, sig_suite,
        pk1.ptr, pk1.len, pk2.ptr, pk2.len,
        msg, sizeof(msg) - 1, sig_env.ptr, sig_env.len) == AEGIS_OK);
    printf("[C99] Hybrid Sig (Ed25519 + ML-DSA-87) OK: wire=%zu bytes\n", sig_env.len);

    /* Compromise ML-DSA-87 -> SPARK denies old suite & fails over */
    assert(aegis_policy_apply_algo_update(policy, 1, AEGIS_ALGO_ML_DSA_87, AEGIS_STATUS_COMPROMISED) == AEGIS_OK);
    assert(aegis_pqc_select_sig_suite(policy, AEGIS_PROFILE_BANKING_CRITICAL) == AEGIS_SUITE_FALLBACK_SIG_ECC_HASH);

    AegisBytes denied_env = {0};
    assert(aegis_sig_sign(policy, AEGIS_PROFILE_BANKING_CRITICAL, sig_kp, msg, sizeof(msg) - 1, &denied_env) == AEGIS_ERR_POLICY_DENIED);
    printf("[C99] Day-Zero Failover OK: compromised suite denied (-3), fallback=FALLBACK_SIG_ECC_HASH\n");

    aegis_bytes_free(pk1);
    aegis_bytes_free(pk2);
    aegis_bytes_free(sig_env);
    aegis_sig_keypair_destroy(sig_kp);
    aegis_policy_destroy(policy);
    return 0;
}
