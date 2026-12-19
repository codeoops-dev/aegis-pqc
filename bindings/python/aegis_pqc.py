"""
AEGIS-PQC Python 3 SDK (zero external dependencies, pure ctypes over aegis_pqc C-ABI).
"""

from __future__ import annotations

import ctypes
import os
import platform
from enum import IntEnum
from pathlib import Path
from typing import Tuple


class Profile(IntEnum):
    CRYPTO_WEB = 0
    BANKING_CRITICAL = 1
    SINGULARITY_EMERGENCY = 2


class SystemMode(IntEnum):
    NORMAL = 0
    DEGRADED = 1
    SINGULARITY_HASH_ONLY = 2
    HALTED_FAIL_CLOSED = 3


class AlgoId(IntEnum):
    X25519 = 0
    ML_KEM_768 = 1
    ML_KEM_1024 = 2
    ED25519 = 3
    ML_DSA_65 = 4
    ML_DSA_87 = 5
    SLH_DSA_SHAKE_256F = 6
    AES_256_GCM = 7
    CHACHA20_POLY1305 = 8


class AlgoStatus(IntEnum):
    ACTIVE = 0
    DEPRECATED = 1
    COMPROMISED = 2
    REVOKED = 3


class SuiteId(IntEnum):
    NONE = 0
    WEB_KEM_HYBRID = 1
    BANKING_KEM_HYBRID = 2
    WEB_SIG_HYBRID = 3
    BANKING_SIG_HYBRID = 4
    FALLBACK_SIG_ECC_HASH = 5
    FALLBACK_SIG_LATTICE_HASH = 6
    SINGULARITY_SIG_HASH_ONLY = 7


class AegisError(RuntimeError):
    def __init__(self, code: int, msg: str = ""):
        super().__init__(f"AEGIS-PQC error {code}: {msg}")
        self.code = code


class _AegisBytes(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


def _default_lib_path() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    sys_name = platform.system()
    if sys_name == "Windows":
        dll_dir = repo_root / "target" / "release"
        if hasattr(os, "add_dll_directory") and dll_dir.exists():
            os.add_dll_directory(str(dll_dir))
            spark_lib = repo_root / "crates" / "aegis-policy-spark" / "lib"
            if spark_lib.exists():
                os.add_dll_directory(str(spark_lib))
        return dll_dir / "aegis_pqc.dll"
    elif sys_name == "Darwin":
        return repo_root / "target" / "release" / "libaegis_pqc.dylib"
    return repo_root / "target" / "release" / "libaegis_pqc.so"


class AegisPqc:
    """High-level Python binding to the AEGIS-PQC universal C-ABI library."""

    def __init__(self, lib_path: str | Path | None = None):
        path = Path(lib_path) if lib_path else _default_lib_path()
        self._lib = ctypes.CDLL(str(path))
        self._bind_signatures()
        self._policy = self._lib.aegis_policy_create()
        if not self._policy:
            raise AegisError(-1, "failed to initialize SPARK policy engine")

    def _bind_signatures(self) -> None:
        L = self._lib
        c_vp = ctypes.c_void_p
        c_u8 = ctypes.c_uint8
        c_u32 = ctypes.c_uint32
        c_u64 = ctypes.c_uint64
        c_i32 = ctypes.c_int32
        c_sz = ctypes.c_size_t
        c_p8 = ctypes.POINTER(c_u8)

        L.aegis_ffi_abi_version.restype = c_u32
        L.aegis_run_self_test.restype = c_i32
        L.aegis_bytes_free.argtypes = [_AegisBytes]
        L.aegis_policy_create.restype = c_vp
        L.aegis_policy_destroy.argtypes = [c_vp]
        L.aegis_policy_epoch.argtypes = [c_vp]
        L.aegis_policy_epoch.restype = c_u64
        L.aegis_policy_mode.argtypes = [c_vp]
        L.aegis_policy_mode.restype = c_u8
        L.aegis_pqc_select_sig_suite.argtypes = [c_vp, c_u8]
        L.aegis_pqc_select_sig_suite.restype = c_u8
        L.aegis_pqc_select_kem_suite.argtypes = [c_vp, c_u8]
        L.aegis_pqc_select_kem_suite.restype = c_u8
        L.aegis_policy_apply_algo_update.argtypes = [c_vp, c_u64, c_u8, c_u8]
        L.aegis_policy_apply_algo_update.restype = c_i32

        L.aegis_sig_keygen.argtypes = [c_vp, c_u8, c_u8, ctypes.POINTER(c_vp)]
        L.aegis_sig_keygen.restype = c_i32
        L.aegis_sig_keypair_destroy.argtypes = [c_vp]
        L.aegis_sig_public_key.argtypes = [c_vp, ctypes.POINTER(_AegisBytes), ctypes.POINTER(_AegisBytes)]
        L.aegis_sig_public_key.restype = c_i32
        L.aegis_sig_sign.argtypes = [c_vp, c_u8, c_vp, c_p8, c_sz, ctypes.POINTER(_AegisBytes)]
        L.aegis_sig_sign.restype = c_i32
        L.aegis_sig_verify.argtypes = [c_vp, c_u8, c_u8, c_p8, c_sz, c_p8, c_sz, c_p8, c_sz, c_p8, c_sz]
        L.aegis_sig_verify.restype = c_i32

        L.aegis_kem_keygen.argtypes = [c_vp, c_u8, c_u8, ctypes.POINTER(c_vp)]
        L.aegis_kem_keygen.restype = c_i32
        L.aegis_kem_keypair_destroy.argtypes = [c_vp]
        L.aegis_kem_public_key.argtypes = [c_vp, c_p8, ctypes.POINTER(_AegisBytes)]
        L.aegis_kem_public_key.restype = c_i32
        L.aegis_kem_encapsulate.argtypes = [c_vp, c_u8, c_u8, c_p8, c_p8, c_sz, ctypes.POINTER(_AegisBytes), c_p8]
        L.aegis_kem_encapsulate.restype = c_i32
        L.aegis_kem_decapsulate.argtypes = [c_vp, c_u8, c_vp, c_p8, c_sz, c_p8]
        L.aegis_kem_decapsulate.restype = c_i32

    def _take_bytes(self, buf: _AegisBytes) -> bytes:
        try:
            if not buf.ptr or buf.len == 0:
                return b""
            return bytes(ctypes.string_at(buf.ptr, buf.len))
        finally:
            self._lib.aegis_bytes_free(buf)

    def _check(self, rc: int, op: str) -> None:
        if rc != 0:
            raise AegisError(rc, op)

    def close(self) -> None:
        if getattr(self, "_policy", None):
            self._lib.aegis_policy_destroy(self._policy)
            self._policy = None

    def __del__(self) -> None:
        self.close()

    def run_self_test(self) -> None:
        self._check(self._lib.aegis_run_self_test(), "run_self_test (FIPS 140-3 POST)")

    @property
    def epoch(self) -> int:
        return int(self._lib.aegis_policy_epoch(self._policy))

    @property
    def mode(self) -> SystemMode:
        return SystemMode(self._lib.aegis_policy_mode(self._policy))

    def select_sig_suite(self, profile: Profile) -> SuiteId:
        return SuiteId(self._lib.aegis_pqc_select_sig_suite(self._policy, int(profile)))

    def select_kem_suite(self, profile: Profile) -> SuiteId:
        return SuiteId(self._lib.aegis_pqc_select_kem_suite(self._policy, int(profile)))

    def apply_algo_update(self, new_epoch: int, algo: AlgoId, status: AlgoStatus) -> None:
        rc = self._lib.aegis_policy_apply_algo_update(self._policy, new_epoch, int(algo), int(status))
        self._check(rc, "apply_algo_update")

    def sig_keygen(self, profile: Profile, suite: SuiteId) -> ctypes.c_void_p:
        kp = ctypes.c_void_p()
        self._check(self._lib.aegis_sig_keygen(self._policy, int(profile), int(suite), ctypes.byref(kp)), "sig_keygen")
        return kp

    def sig_public_key(self, kp: ctypes.c_void_p) -> Tuple[bytes, bytes]:
        b1, b2 = _AegisBytes(), _AegisBytes()
        self._check(self._lib.aegis_sig_public_key(kp, ctypes.byref(b1), ctypes.byref(b2)), "sig_public_key")
        return self._take_bytes(b1), self._take_bytes(b2)

    def sig_sign(self, profile: Profile, kp: ctypes.c_void_p, msg: bytes) -> bytes:
        out = _AegisBytes()
        arr = (ctypes.c_uint8 * len(msg)).from_buffer_copy(msg)
        self._check(self._lib.aegis_sig_sign(self._policy, int(profile), kp, arr, len(msg), ctypes.byref(out)), "sig_sign")
        return self._take_bytes(out)

    def sig_verify(self, profile: Profile, suite: SuiteId, pk1: bytes, pk2: bytes, msg: bytes, env: bytes) -> None:
        a_pk1 = (ctypes.c_uint8 * len(pk1)).from_buffer_copy(pk1)
        a_pk2 = (ctypes.c_uint8 * len(pk2)).from_buffer_copy(pk2) if pk2 else None
        a_msg = (ctypes.c_uint8 * len(msg)).from_buffer_copy(msg)
        a_env = (ctypes.c_uint8 * len(env)).from_buffer_copy(env)
        rc = self._lib.aegis_sig_verify(
            self._policy, int(profile), int(suite),
            a_pk1, len(pk1), a_pk2, len(pk2),
            a_msg, len(msg), a_env, len(env),
        )
        self._check(rc, "sig_verify")

    def kem_keygen(self, profile: Profile, suite: SuiteId) -> ctypes.c_void_p:
        kp = ctypes.c_void_p()
        self._check(self._lib.aegis_kem_keygen(self._policy, int(profile), int(suite), ctypes.byref(kp)), "kem_keygen")
        return kp

    def kem_public_key(self, kp: ctypes.c_void_p) -> Tuple[bytes, bytes]:
        x_pk = (ctypes.c_uint8 * 32)()
        pqc_ek = _AegisBytes()
        self._check(self._lib.aegis_kem_public_key(kp, x_pk, ctypes.byref(pqc_ek)), "kem_public_key")
        return bytes(x_pk), self._take_bytes(pqc_ek)

    def kem_encapsulate(self, profile: Profile, suite: SuiteId, x_pk: bytes, pqc_ek: bytes) -> Tuple[bytes, bytes]:
        a_x = (ctypes.c_uint8 * 32).from_buffer_copy(x_pk)
        a_ek = (ctypes.c_uint8 * len(pqc_ek)).from_buffer_copy(pqc_ek)
        out_env = _AegisBytes()
        out_ss = (ctypes.c_uint8 * 32)()
        rc = self._lib.aegis_kem_encapsulate(
            self._policy, int(profile), int(suite), a_x, a_ek, len(pqc_ek), ctypes.byref(out_env), out_ss
        )
        self._check(rc, "kem_encapsulate")
        return self._take_bytes(out_env), bytes(out_ss)

    def kem_decapsulate(self, profile: Profile, kp: ctypes.c_void_p, env: bytes) -> bytes:
        a_env = (ctypes.c_uint8 * len(env)).from_buffer_copy(env)
        out_ss = (ctypes.c_uint8 * 32)()
        rc = self._lib.aegis_kem_decapsulate(self._policy, int(profile), kp, a_env, len(env), out_ss)
        self._check(rc, "kem_decapsulate")
        return bytes(out_ss)


if __name__ == "__main__":
    aegis = AegisPqc()
    aegis.run_self_test()
    print(f"[Python] FIPS 140-3 Power-On Self-Test (POST) PASSED | Mode={aegis.mode.name}, Epoch={aegis.epoch}")

    # 1. Hybrid KEM (X25519 + ML-KEM-1024)
    kem_suite = aegis.select_kem_suite(Profile.BANKING_CRITICAL)
    kem_kp = aegis.kem_keygen(Profile.BANKING_CRITICAL, kem_suite)
    x_pk, pqc_ek = aegis.kem_public_key(kem_kp)
    kem_env, alice_ss = aegis.kem_encapsulate(Profile.BANKING_CRITICAL, kem_suite, x_pk, pqc_ek)
    bob_ss = aegis.kem_decapsulate(Profile.BANKING_CRITICAL, kem_kp, kem_env)
    assert alice_ss == bob_ss
    print(f"[Python] Hybrid KEM ({kem_suite.name}) OK: shared_secret={alice_ss.hex()[:16]}... wire={len(kem_env)}B")

    # 2. Hybrid Sig (Ed25519 + ML-DSA-87) + Day-Zero Failover
    sig_suite = aegis.select_sig_suite(Profile.BANKING_CRITICAL)
    sig_kp = aegis.sig_keygen(Profile.BANKING_CRITICAL, sig_suite)
    pk1, pk2 = aegis.sig_public_key(sig_kp)
    env = aegis.sig_sign(Profile.BANKING_CRITICAL, sig_kp, b"hello from Python")
    aegis.sig_verify(Profile.BANKING_CRITICAL, sig_suite, pk1, pk2, b"hello from Python", env)
    print(f"[Python] Hybrid Sig ({sig_suite.name}) OK: wire={len(env)}B")

    # 3. Compromise ML-DSA-87 -> SPARK immediately blocks old suite & fails over!
    aegis.apply_algo_update(1, AlgoId.ML_DSA_87, AlgoStatus.COMPROMISED)
    next_suite = aegis.select_sig_suite(Profile.BANKING_CRITICAL)
    assert next_suite == SuiteId.FALLBACK_SIG_ECC_HASH
    try:
        aegis.sig_sign(Profile.BANKING_CRITICAL, sig_kp, b"must be denied")
        raise AssertionError("SPARK should have denied compromised suite")
    except AegisError as e:
        assert e.code == -3  # AEGIS_ERR_POLICY_DENIED
    print(f"[Python] Day-Zero Failover OK: old suite denied (-3), new suite={next_suite.name}")
    aegis.close()
