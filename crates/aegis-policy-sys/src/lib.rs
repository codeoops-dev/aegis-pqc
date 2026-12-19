//! Raw FFI bindings and safe wrappers for the formally verified Ada/SPARK
//! AEGIS-PQC policy core (`aegis-policy-spark`, ABI v4).
//!
//! All security invariants — monotonic revocation lattice, absorbing
//! `Compromised` state, anti-downgrade epoch ordering, orthogonal family
//! diversity, Singularity Hash-Only failover, **keyed SipHash-2-4 in-RAM
//! `Guard_Seal`**, and **one-way `IntegrityTampered` execution lockout** — are
//! mathematically proved by GNATprove in `crates/aegis-policy-spark`.

#![no_std]

use zeroize::Zeroize;

pub const ALGO_COUNT: usize = 9;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MathFamily {
    ClassicalEcc = 0,
    LatticeMl = 1,
    HashSlh = 2,
    SymmetricAead = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgoId {
    X25519 = 0,
    MlKem768 = 1,
    MlKem1024 = 2,
    Ed25519 = 3,
    MlDsa65 = 4,
    MlDsa87 = 5,
    SlhDsaShake256f = 6,
    Aes256Gcm = 7,
    ChaCha20Poly1305 = 8,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlgoStatus {
    Active = 0,
    Deprecated = 1,
    Compromised = 2,
    Revoked = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityStatus {
    Unverified = 0,
    Verified = 1,
    Tampered = 2,
}

impl IntegrityStatus {
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Unverified,
            1 => Self::Verified,
            _ => Self::Tampered,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    CryptoWeb = 0,
    BankingCritical = 1,
    SingularityEmergency = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemMode {
    Normal = 0,
    Degraded = 1,
    SingularityHashOnly = 2,
    HaltedFailClosed = 3,
}

impl SystemMode {
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Normal,
            1 => Self::Degraded,
            2 => Self::SingularityHashOnly,
            _ => Self::HaltedFailClosed,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteId {
    None = 0,
    WebKemHybrid = 1,
    BankingKemHybrid = 2,
    WebSigHybrid = 3,
    BankingSigHybrid = 4,
    FallbackSigEccHash = 5,
    FallbackSigLatticeHash = 6,
    SingularitySigHashOnly = 7,
}

impl SuiteId {
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::WebKemHybrid,
            2 => Self::BankingKemHybrid,
            3 => Self::WebSigHybrid,
            4 => Self::BankingSigHybrid,
            5 => Self::FallbackSigEccHash,
            6 => Self::FallbackSigLatticeHash,
            7 => Self::SingularitySigHashOnly,
            _ => Self::None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateResult {
    Ok = 0,
    ErrEpochDowngrade = 1,
    ErrNonMonotonicStatus = 2,
    ErrInvalidInput = 3,
    ErrNotInitialized = 4,
    ErrTamperDetected = 5,
}

impl UpdateResult {
    fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Ok,
            1 => Self::ErrEpochDowngrade,
            2 => Self::ErrNonMonotonicStatus,
            3 => Self::ErrInvalidInput,
            4 => Self::ErrNotInitialized,
            _ => Self::ErrTamperDetected,
        }
    }
}

/// Zero-allocation C-ABI policy state struct owned by the caller (ABI v4),
/// protected in RAM by a keyed SipHash-2-4 64-bit `guard_seal` (whose 128-bit
/// boot key `(k0, k1)` is NOT stored inside `PolicyStateC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStateC {
    pub epoch: u64,
    pub guard_seal: u64,
    pub statuses: [u8; ALGO_COUNT],
    pub initialized: u8,
    pub integrity: u8,
    pub baseline_digest: [u8; 32],
}

#[cfg_attr(
    target_os = "windows",
    link(name = "libaegis_policy", kind = "raw-dylib")
)]
#[cfg_attr(not(target_os = "windows"), link(name = "aegis_policy"))]
unsafe extern "C" {
    pub fn aegis_policy_abi_version() -> u32;

    pub fn aegis_policy_init(state: *mut PolicyStateC, k0: u64, k1: u64);

    pub fn aegis_policy_arm_integrity(
        state: *mut PolicyStateC,
        k0: u64,
        k1: u64,
        baseline_digest: *const [u8; 32],
        env_clean: u8,
        post_passed: u8,
        result: *mut u8,
    );

    pub fn aegis_policy_verify_integrity(
        state: *mut PolicyStateC,
        k0: u64,
        k1: u64,
        measured_digest: *const [u8; 32],
        env_clean: u8,
        post_passed: u8,
        result: *mut u8,
    );

    pub fn aegis_policy_integrity_status(state: *const PolicyStateC, k0: u64, k1: u64) -> u8;

    pub fn aegis_policy_apply_update(
        state: *mut PolicyStateC,
        k0: u64,
        k1: u64,
        new_epoch: u64,
        algo_raw: u8,
        new_status_raw: u8,
        result: *mut u8,
    );

    pub fn aegis_policy_apply_snapshot(
        state: *mut PolicyStateC,
        k0: u64,
        k1: u64,
        new_epoch: u64,
        new_statuses: *const [u8; ALGO_COUNT],
        result: *mut u8,
    );

    pub fn aegis_policy_system_mode(state: *const PolicyStateC, k0: u64, k1: u64) -> u8;

    pub fn aegis_policy_is_suite_authorized(
        state: *const PolicyStateC,
        k0: u64,
        k1: u64,
        profile_raw: u8,
        suite_raw: u8,
    ) -> u8;

    pub fn aegis_policy_select_sig_suite(
        state: *const PolicyStateC,
        k0: u64,
        k1: u64,
        profile_raw: u8,
    ) -> u8;

    pub fn aegis_policy_select_kem_suite(
        state: *const PolicyStateC,
        k0: u64,
        k1: u64,
        profile_raw: u8,
    ) -> u8;

    pub fn aegis_check_transition(from_raw: u8, to_raw: u8) -> u8;

    pub fn aegis_check_orthogonal_pair(
        fam_a_raw: u8,
        stat_a_raw: u8,
        fam_b_raw: u8,
        stat_b_raw: u8,
    ) -> u8;
}

/// Safe ergonomic handle to a caller-owned SPARK policy state machine with a
/// secret per-instance 128-bit SipHash-2-4 boot key `(k0, k1)` wiped on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEngine {
    raw: PolicyStateC,
    k0: u64,
    k1: u64,
}

impl Drop for PolicyEngine {
    fn drop(&mut self) {
        self.k0.zeroize();
        self.k1.zeroize();
        self.raw.guard_seal.zeroize();
    }
}

impl PolicyEngine {
    /// Initializes a fresh policy engine with an OS CSPRNG 128-bit boot seal key
    /// (under `std`) or a caller-provided key via [`Self::new_with_boot_key`].
    pub fn new() -> Self {
        #[cfg(feature = "std")]
        let (k0, k1) = {
            let mut buf = [0u8; 16];
            getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable for SPARK boot key");
            let a = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let b = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            buf.zeroize();
            (a, b)
        };
        #[cfg(not(feature = "std"))]
        let (k0, k1) = (0xA361_500C_9E37_79B9u64, 0xBF58_476D_1CE4_E5B9u64);

        Self::new_with_boot_key(k0, k1)
    }

    /// Initializes a policy engine with an explicit 128-bit SipHash-2-4 boot key
    /// (for `#![no_std]` / embedded targets supplying hardware TRNG entropy).
    pub fn new_with_boot_key(k0: u64, k1: u64) -> Self {
        let mut raw = PolicyStateC {
            epoch: 0,
            guard_seal: 0,
            statuses: [0; ALGO_COUNT],
            initialized: 0,
            integrity: 0,
            baseline_digest: [0; 32],
        };
        unsafe { aegis_policy_init(&mut raw, k0, k1) };
        Self { raw, k0, k1 }
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.raw.epoch
    }

    #[inline]
    pub fn raw_statuses(&self) -> [u8; ALGO_COUNT] {
        self.raw.statuses
    }

    #[inline]
    pub fn baseline_digest(&self) -> [u8; 32] {
        self.raw.baseline_digest
    }

    #[inline]
    pub fn integrity_status(&self) -> IntegrityStatus {
        IntegrityStatus::from_raw(unsafe {
            aegis_policy_integrity_status(&self.raw, self.k0, self.k1)
        })
    }

    pub fn arm_integrity_baseline(
        &mut self,
        baseline_digest: [u8; 32],
        env_clean: bool,
        post_passed: bool,
    ) -> Result<(), UpdateResult> {
        let mut res: u8 = 0;
        unsafe {
            aegis_policy_arm_integrity(
                &mut self.raw,
                self.k0,
                self.k1,
                &baseline_digest,
                env_clean as u8,
                post_passed as u8,
                &mut res,
            );
        }
        match UpdateResult::from_raw(res) {
            UpdateResult::Ok => Ok(()),
            err => Err(err),
        }
    }

    pub fn verify_runtime_integrity(
        &mut self,
        measured_digest: [u8; 32],
        env_clean: bool,
        post_passed: bool,
    ) -> Result<(), UpdateResult> {
        let mut res: u8 = 0;
        unsafe {
            aegis_policy_verify_integrity(
                &mut self.raw,
                self.k0,
                self.k1,
                &measured_digest,
                env_clean as u8,
                post_passed as u8,
                &mut res,
            );
        }
        match UpdateResult::from_raw(res) {
            UpdateResult::Ok => Ok(()),
            err => Err(err),
        }
    }

    #[doc(hidden)]
    pub fn raw_mut_for_tamper_test(&mut self) -> &mut PolicyStateC {
        &mut self.raw
    }

    pub fn apply_update(
        &mut self,
        new_epoch: u64,
        algo: AlgoId,
        new_status: AlgoStatus,
    ) -> Result<(), UpdateResult> {
        let mut res: u8 = 0;
        unsafe {
            aegis_policy_apply_update(
                &mut self.raw,
                self.k0,
                self.k1,
                new_epoch,
                algo as u8,
                new_status as u8,
                &mut res,
            );
        }
        match UpdateResult::from_raw(res) {
            UpdateResult::Ok => Ok(()),
            err => Err(err),
        }
    }

    pub fn apply_snapshot(
        &mut self,
        new_epoch: u64,
        new_statuses: [AlgoStatus; ALGO_COUNT],
    ) -> Result<(), UpdateResult> {
        let mut raw_statuses = [0u8; ALGO_COUNT];
        for (i, s) in new_statuses.iter().enumerate() {
            raw_statuses[i] = *s as u8;
        }
        let mut res: u8 = 0;
        unsafe {
            aegis_policy_apply_snapshot(
                &mut self.raw,
                self.k0,
                self.k1,
                new_epoch,
                &raw_statuses,
                &mut res,
            );
        }
        match UpdateResult::from_raw(res) {
            UpdateResult::Ok => Ok(()),
            err => Err(err),
        }
    }

    #[inline]
    pub fn system_mode(&self) -> SystemMode {
        SystemMode::from_raw(unsafe { aegis_policy_system_mode(&self.raw, self.k0, self.k1) })
    }

    #[inline]
    pub fn is_suite_authorized(&self, profile: SecurityProfile, suite: SuiteId) -> bool {
        unsafe {
            aegis_policy_is_suite_authorized(&self.raw, self.k0, self.k1, profile as u8, suite as u8)
                == 1
        }
    }

    #[inline]
    pub fn select_best_sig_suite(&self, profile: SecurityProfile) -> SuiteId {
        SuiteId::from_raw(unsafe {
            aegis_policy_select_sig_suite(&self.raw, self.k0, self.k1, profile as u8)
        })
    }

    #[inline]
    pub fn select_best_kem_suite(&self, profile: SecurityProfile) -> SuiteId {
        SuiteId::from_raw(unsafe {
            aegis_policy_select_kem_suite(&self.raw, self.k0, self.k1, profile as u8)
        })
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
pub fn abi_version() -> u32 {
    unsafe { aegis_policy_abi_version() }
}

#[inline]
pub fn is_valid_transition(from: AlgoStatus, to: AlgoStatus) -> bool {
    unsafe { aegis_check_transition(from as u8, to as u8) == 1 }
}

#[inline]
pub fn is_valid_orthogonal_pair(
    fam_a: MathFamily,
    stat_a: AlgoStatus,
    fam_b: MathFamily,
    stat_b: AlgoStatus,
) -> bool {
    unsafe {
        aegis_check_orthogonal_pair(fam_a as u8, stat_a as u8, fam_b as u8, stat_b as u8) == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spark_abi_version_matches() {
        assert_eq!(abi_version(), 4);
    }

    #[test]
    fn keyed_siphash_seal_differs_across_boot_keys() {
        let e1 = PolicyEngine::new_with_boot_key(1, 2);
        let e2 = PolicyEngine::new_with_boot_key(3, 4);
        assert_ne!(e1.raw.guard_seal, e2.raw.guard_seal);
    }

    #[test]
    fn monotonic_revocation_lattice_enforced() {
        assert!(is_valid_transition(AlgoStatus::Active, AlgoStatus::Deprecated));
        assert!(is_valid_transition(
            AlgoStatus::Deprecated,
            AlgoStatus::Compromised
        ));
        assert!(is_valid_transition(
            AlgoStatus::Compromised,
            AlgoStatus::Revoked
        ));
        assert!(!is_valid_transition(
            AlgoStatus::Compromised,
            AlgoStatus::Active
        ));
        assert!(!is_valid_transition(AlgoStatus::Revoked, AlgoStatus::Active));
    }

    #[test]
    fn ram_bitflip_and_injection_trigger_permanent_spark_lockout() {
        let mut engine = PolicyEngine::new();
        let baseline = [0xA5u8; 32];
        engine.arm_integrity_baseline(baseline, true, true).unwrap();
        assert_eq!(engine.integrity_status(), IntegrityStatus::Verified);

        let mut tampered = engine.clone();
        tampered.raw_mut_for_tamper_test().statuses[AlgoId::MlDsa87 as usize] = 1;
        assert_eq!(tampered.integrity_status(), IntegrityStatus::Tampered);
        assert_eq!(tampered.system_mode(), SystemMode::HaltedFailClosed);
        assert!(!tampered.is_suite_authorized(
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid
        ));

        let mut bad_digest = baseline;
        bad_digest[0] ^= 0xFF;
        assert_eq!(
            engine.verify_runtime_integrity(bad_digest, true, true),
            Err(UpdateResult::ErrTamperDetected)
        );
        assert_eq!(engine.integrity_status(), IntegrityStatus::Tampered);
        assert_eq!(
            engine.verify_runtime_integrity(baseline, true, true),
            Err(UpdateResult::ErrTamperDetected)
        );
    }

    #[test]
    fn day_zero_and_singularity_failover_drill() {
        let mut engine = PolicyEngine::new();
        assert_eq!(engine.system_mode(), SystemMode::Normal);
        engine
            .apply_update(10, AlgoId::MlDsa87, AlgoStatus::Compromised)
            .unwrap();
        engine
            .apply_update(10, AlgoId::MlDsa65, AlgoStatus::Compromised)
            .unwrap();
        assert_eq!(
            engine.select_best_sig_suite(SecurityProfile::BankingCritical),
            SuiteId::FallbackSigEccHash
        );
        engine
            .apply_update(20, AlgoId::Ed25519, AlgoStatus::Compromised)
            .unwrap();
        assert_eq!(engine.system_mode(), SystemMode::SingularityHashOnly);
        assert_eq!(
            engine.select_best_sig_suite(SecurityProfile::SingularityEmergency),
            SuiteId::SingularitySigHashOnly
        );
    }

    #[test]
    fn atomic_snapshot_rejects_partial_rollback() {
        let mut engine = PolicyEngine::new();
        engine
            .apply_update(5, AlgoId::MlKem1024, AlgoStatus::Compromised)
            .unwrap();
        assert_eq!(
            engine.apply_snapshot(6, [AlgoStatus::Active; ALGO_COUNT]),
            Err(UpdateResult::ErrNonMonotonicStatus)
        );
        assert_eq!(engine.epoch(), 5);
    }

    #[test]
    fn raw_ffi_rejects_corrupted_state_and_out_of_range_tags() {
        let corrupted = PolicyStateC {
            epoch: 0,
            guard_seal: 0xDEAD_BEEF,
            statuses: [99; ALGO_COUNT],
            initialized: 1,
            integrity: 1,
            baseline_digest: [0; 32],
        };
        unsafe {
            assert_eq!(
                aegis_policy_system_mode(&corrupted, 1, 2),
                SystemMode::HaltedFailClosed as u8
            );
            assert_eq!(aegis_policy_is_suite_authorized(&corrupted, 1, 2, 1, 4), 0);
            assert_eq!(aegis_policy_select_sig_suite(&corrupted, 1, 2, 1), 0);
        }
    }
}
