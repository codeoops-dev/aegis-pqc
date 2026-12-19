//! Runtime Structural Integrity, Anti-Injection / Anti-Debug Probes &
//! SPARK-Enforced Execution Lock (`#![no_std]` compatible; full OS binary/DLL
//! measurement and debugger/LD_PRELOAD probes enabled under `std`).

use aegis_policy_sys::{abi_version, IntegrityStatus, PolicyEngine, UpdateResult};
use rand_core::{CryptoRng, RngCore};
use sha3::{Digest, Sha3_256};

use crate::selftest::run_power_on_self_test;
use crate::CryptoError;

/// Result of probing the OS runtime environment for debuggers or code injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvironmentProbe {
    pub debugger_detected: bool,
    pub injection_env_detected: bool,
}

impl EnvironmentProbe {
    #[inline]
    pub fn is_clean(&self) -> bool {
        !self.debugger_detected && !self.injection_env_detected
    }
}

/// Probes the host OS for active debuggers (`IsDebuggerPresent`,
/// `CheckRemoteDebuggerPresent`, Linux `/proc/self/status` `TracerPid`) and
/// dynamic-loader injection variables (`LD_PRELOAD`, `LD_AUDIT`,
/// `DYLD_INSERT_LIBRARIES`, `.NET` profiler hooks).
pub fn probe_runtime_environment() -> EnvironmentProbe {
    #[allow(unused_mut)]
    let mut debugger_detected = false;
    #[allow(unused_mut)]
    let mut injection_env_detected = false;

    #[cfg(all(feature = "std", target_os = "windows"))]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn IsDebuggerPresent() -> i32;
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn CheckRemoteDebuggerPresent(
                h_process: *mut core::ffi::c_void,
                pb_debugger_present: *mut i32,
            ) -> i32;
        }
        unsafe {
            if IsDebuggerPresent() != 0 {
                debugger_detected = true;
            }
            let mut remote: i32 = 0;
            if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
                debugger_detected = true;
            }
        }
        for var in ["COR_ENABLE_PROFILING", "CORECLR_ENABLE_PROFILING"] {
            if std::env::var_os(var).is_some() {
                injection_env_detected = true;
            }
        }
    }

    #[cfg(all(feature = "std", target_os = "linux"))]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(pid_str) = line.strip_prefix("TracerPid:") {
                    if pid_str.trim() != "0" {
                        debugger_detected = true;
                    }
                }
            }
        }
        for var in ["LD_PRELOAD", "LD_AUDIT"] {
            if std::env::var_os(var).is_some() {
                injection_env_detected = true;
            }
        }
    }

    #[cfg(all(feature = "std", target_os = "macos"))]
    {
        if std::env::var_os("DYLD_INSERT_LIBRARIES").is_some() {
            injection_env_detected = true;
        }
    }

    EnvironmentProbe {
        debugger_detected,
        injection_env_detected,
    }
}

/// Computes a deterministic SHA3-256 structural integrity measurement over:
/// - The SPARK policy ABI version and domain tag
/// - Under `std`: the actual bytes of the running executable (`current_exe()`)
///   AND the adjacent `libaegis_policy` shared library (if present next to the exe).
pub fn measure_runtime_code_digest() -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(b"AEGIS-PQC-RUNTIME-INTEGRITY-V1");
    hasher.update(abi_version().to_be_bytes());

    #[cfg(feature = "std")]
    {
        if let Ok(exe_path) = std::env::current_exe() {
            if let Ok(exe_bytes) = std::fs::read(&exe_path) {
                hasher.update(b"EXE:");
                hasher.update((exe_bytes.len() as u64).to_be_bytes());
                hasher.update(&exe_bytes);
            }
            if let Some(dir) = exe_path.parent() {
                let spark_dll = if cfg!(target_os = "windows") {
                    "libaegis_policy.dll"
                } else if cfg!(target_os = "macos") {
                    "libaegis_policy.dylib"
                } else {
                    "libaegis_policy.so"
                };
                let dll_path = dir.join(spark_dll);
                if let Ok(dll_bytes) = std::fs::read(&dll_path) {
                    hasher.update(b"SPARK_DLL:");
                    hasher.update((dll_bytes.len() as u64).to_be_bytes());
                    hasher.update(&dll_bytes);
                }
            }
        }
    }

    hasher.finalize().into()
}

/// Arms the SPARK Execution Lock at startup:
/// 1. Executes FIPS 140-3 Power-On Self-Test (POST),
/// 2. Probes the OS for debuggers and loader injection,
/// 3. Measures the SHA3-256 digest of the running executable + SPARK DLL,
/// 4. Pins that digest into Ada/SPARK's formally verified `Guard_Seal`.
pub fn arm_runtime_integrity_guard<R: RngCore + CryptoRng>(
    policy: &mut PolicyEngine,
    rng: &mut R,
) -> Result<[u8; 32], CryptoError> {
    let post_ok = run_power_on_self_test(rng)
        .map(|r| r.all_passed())
        .unwrap_or(false);
    let env_probe = probe_runtime_environment();
    let baseline = measure_runtime_code_digest();

    policy
        .arm_integrity_baseline(baseline, env_probe.is_clean(), post_ok)
        .map_err(|_| CryptoError::PolicyDenied {
            suite: aegis_policy_sys::SuiteId::None,
            mode: policy.system_mode(),
        })?;

    Ok(baseline)
}

/// In-flight runtime self-verification gate: re-measures the loaded binaries,
/// re-probes OS anti-injection status, and verifies SPARK's in-RAM `Guard_Seal`.
/// If ANY check fails, SPARK permanently latches `IntegrityStatus::Tampered`
/// and blocks all subsequent cryptographic operations.
pub fn verify_runtime_integrity_guard(policy: &mut PolicyEngine) -> Result<(), CryptoError> {
    let env_probe = probe_runtime_environment();
    let live_digest = measure_runtime_code_digest();

    match policy.verify_runtime_integrity(live_digest, env_probe.is_clean(), true) {
        Ok(()) => Ok(()),
        Err(UpdateResult::ErrTamperDetected) | Err(_) => Err(CryptoError::PolicyDenied {
            suite: aegis_policy_sys::SuiteId::None,
            mode: policy.system_mode(),
        }),
    }
}

/// Convenience helper: runs [`verify_runtime_integrity_guard`] immediately
/// before executing a critical closure `op`.
pub fn execute_under_integrity_lock<T, F>(
    policy: &mut PolicyEngine,
    op: F,
) -> Result<T, CryptoError>
where
    F: FnOnce(&PolicyEngine) -> Result<T, CryptoError>,
{
    verify_runtime_integrity_guard(policy)?;
    if policy.integrity_status() != IntegrityStatus::Verified {
        return Err(CryptoError::PolicyDenied {
            suite: aegis_policy_sys::SuiteId::None,
            mode: policy.system_mode(),
        });
    }
    op(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suites::{hybrid_sig_keygen, hybrid_sign};
    use aegis_policy_sys::{SecurityProfile, SuiteId, SystemMode};
    use rand::rngs::OsRng;

    #[test]
    fn runtime_integrity_guard_arms_executes_and_locks_on_ram_tamper() {
        let mut rng = OsRng;
        let mut policy = PolicyEngine::new();

        // 1. Arm baseline (POST + OS anti-injection + binary/DLL SHA3-256).
        let baseline = arm_runtime_integrity_guard(&mut policy, &mut rng).unwrap();
        assert_ne!(baseline, [0u8; 32]);
        assert_eq!(policy.integrity_status(), IntegrityStatus::Verified);

        // 2. Execute critical signing under the SPARK integrity lock -> succeeds!
        let kp = hybrid_sig_keygen(
            &policy,
            SecurityProfile::BankingCritical,
            SuiteId::BankingSigHybrid,
            &mut rng,
        )
        .unwrap();
        let env = execute_under_integrity_lock(&mut policy, |p| {
            hybrid_sign(p, SecurityProfile::BankingCritical, &kp, b"guarded-tx", &mut rng)
        })
        .unwrap();
        assert_eq!(env.suite_id, SuiteId::BankingSigHybrid);

        // 3. Simulate RAM injection / memory bit-flip on PolicyStateC.epoch ->
        //    SPARK Guard_Seal immediately detects it and permanently locks out!
        policy.raw_mut_for_tamper_test().epoch = 999;
        assert_eq!(policy.integrity_status(), IntegrityStatus::Tampered);
        assert_eq!(policy.system_mode(), SystemMode::HaltedFailClosed);
        assert!(execute_under_integrity_lock(&mut policy, |p| {
            hybrid_sign(p, SecurityProfile::BankingCritical, &kp, b"blocked", &mut rng)
        })
        .is_err());
    }
}
