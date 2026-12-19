<?php
declare(strict_types=1);

/**
 * AEGIS-PQC PHP 8+ Binding using the built-in PHP FFI extension directly over `aegis_pqc.h`.
 * Requires `extension=ffi` enabled in php.ini.
 */
final class AegisPqc
{
    public const PROFILE_CRYPTO_WEB            = 0;
    public const PROFILE_BANKING_CRITICAL      = 1;
    public const PROFILE_SINGULARITY_EMERGENCY = 2;

    public const ALGO_ML_DSA_87     = 5;
    public const STATUS_COMPROMISED = 2;

    private \FFI $ffi;
    private \FFI\CData $policy;

    public function __construct(?string $libPath = null, ?string $headerPath = null)
    {
        $root = dirname(__DIR__, 2);
        $libPath ??= PHP_OS_FAMILY === 'Windows'
            ? "$root/target/release/aegis_pqc.dll"
            : (PHP_OS_FAMILY === 'Darwin'
                ? "$root/target/release/libaegis_pqc.dylib"
                : "$root/target/release/libaegis_pqc.so");

        $cdef = <<<'CDEF'
            typedef struct AegisBytes { uint8_t *ptr; size_t len; size_t cap; } AegisBytes;
            typedef struct AegisPolicyHandle AegisPolicyHandle;
            uint32_t aegis_ffi_abi_version(void);
            void aegis_bytes_free(AegisBytes buf);
            AegisPolicyHandle *aegis_policy_create(void);
            void aegis_policy_destroy(AegisPolicyHandle *handle);
            uint64_t aegis_policy_epoch(const AegisPolicyHandle *handle);
            uint8_t aegis_policy_mode(const AegisPolicyHandle *handle);
            uint8_t aegis_pqc_select_sig_suite(const AegisPolicyHandle *handle, uint8_t profile);
            int32_t aegis_policy_apply_algo_update(AegisPolicyHandle *handle, uint64_t new_epoch, uint8_t algo, uint8_t new_status);
        CDEF;

        $this->ffi = \FFI::cdef($cdef, $libPath);
        $this->policy = $this->ffi->aegis_policy_create();
    }

    public function __destruct()
    {
        $this->ffi->aegis_policy_destroy($this->policy);
    }

    public function epoch(): int { return (int) $this->ffi->aegis_policy_epoch($this->policy); }
    public function mode(): int { return (int) $this->ffi->aegis_policy_mode($this->policy); }
    public function selectSigSuite(int $profile): int { return (int) $this->ffi->aegis_pqc_select_sig_suite($this->policy, $profile); }

    public function applyAlgoUpdate(int $epoch, int $algo, int $status): void
    {
        $rc = $this->ffi->aegis_policy_apply_algo_update($this->policy, $epoch, $algo, $status);
        if ($rc !== 0) {
            throw new \RuntimeException("AEGIS-PQC SPARK policy rejected update: {$rc}");
        }
    }
}
