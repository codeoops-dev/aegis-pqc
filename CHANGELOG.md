# Changelog

All notable changes to **AEGIS-PQC** are documented in this file.

## [0.1.0] - 2026-12-19

### Added
- **Ada/SPARK Formally Verified Policy Core (`aegis-policy-spark`, ABI v4):**
  - Monotonic revocation lattice (`Active -> Deprecated -> Compromised -> Revoked`) with absorbing `Compromised` state.
  - Orthogonal mathematical family diversity invariant (`Classical_ECC`, `Lattice_ML`, `Hash_SLH`, `Symmetric_AEAD`).
  - Autonomous `Mode_Singularity_Hash_Only` failover to stateless `SLH-DSA-SHAKE-256f`.
  - Keyed **SipHash-2-4 64-bit RAM `Guard_Seal`** with 128-bit CSPRNG boot key and permanent one-way `Integrity_Tampered` lockout latch.
  - **293 / 293 GNATprove checks proved** (`--level=2 --warnings=error`).
- **Hybrid Post-Quantum Engine (`aegis-crypto`, `#![no_std]`):**
  - Hybrid KEM (`X25519 + ML-KEM-768/1024`) with Dual-PRF `HKDF-SHA3-512` combiner and `SessionRatchet` forward secrecy.
  - Hybrid & Singularity Signatures (`Ed25519 + ML-DSA-65/87`, `Ed25519 + SLH-DSA-256f`, `ML-DSA-87 + SLH-DSA-256f`, `SLH-DSA-256f`) with constant-time verification (`subtle::Choice`).
  - OS-locked RAM buffers (`LockedSecret<N>`, `LockedVec` via `VirtualLock`/`mlock`) + `ZeroizeOnDrop`.
  - FIPS 140-3 Power-On Self-Test (`selftest`), hash-chained `AuditChain`, `HsmKeyProvider` + `EncryptedKeyVault` (`AGKV`), and OS anti-debug/anti-injection `integrity` guard.
- **Canary Registry & Multi-Path Sync (`aegis-chain`, `aegis-sync`, `#![no_std]`):**
  - Anti-front-running Commit-Reveal Proof-of-Break canary contract + M-of-N `SLH-DSA` governance + SHA3-256 Merkle proofs + WASM command dispatcher.
  - `OnlineLightClient` with M-of-N `SLH-DSA` header finality (defeats MITM Kill-Switch DoS), Air-Gapped `PolicySnapshotBundle` (`AGSB`), and anti-rollback persistence (`AGPS`).
- **Universal C-ABI & Multi-Language Bindings (`aegis-ffi`, `bindings/`):**
  - Single shared library (`aegis_pqc.dll` / `.so` / `.dylib`) + canonical `aegis_pqc.h` + bindings for C/C++, Python, Go, JS/TS, .NET, Java/Kotlin, Swift, Dart, and PHP.
- **Verification & CLI (`aegis-cli`):**
  - Standalone CLI (`status`, `drill`, `bench`), NIST FIPS 203/204/205 deterministic KATs, 10-vector Red-Team audit suite, and 25,000-iteration adversarial fuzz tests.
