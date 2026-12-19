<p align="center">
  <img src="assets/banner.svg" alt="AEGIS-PQC Banner" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/codeoops-dev/aegis-pqc/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/codeoops-dev/aegis-pqc/ci.yml?label=CI%20%2B%20GNATprove&style=flat-square" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Ada%2FSPARK-293%2F293%20Proved-0ea5e9?style=flat-square" alt="SPARK Proved" />
  <img src="https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-6366f1?style=flat-square" alt="NIST PQC" />
  <img src="https://img.shields.io/badge/Telemetry-Zero%20%2F%20Offline--First-10b981?style=flat-square" alt="Zero Telemetry" />
  <img src="https://img.shields.io/badge/Runtime%20Deps-Zero%20External%20Libs-f59e0b?style=flat-square" alt="Zero Runtime Deps" />
  <img src="https://img.shields.io/badge/no__std-Embedded%20%26%20WASM-8b5cf6?style=flat-square" alt="no_std" />
  <img src="https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-slate?style=flat-square" alt="License" />
</p>

---

**AEGIS-PQC** is a production-oriented, **formally verified, crypto-agile, self-revoking hybrid post-quantum cryptographic engine** engineered for high-assurance systems — financial infrastructure, defense, aerospace, industrial control, and air-gapped environments.

It combines **three orthogonal mathematical hardness families** (`X25519/Ed25519`, NIST `ML-KEM/ML-DSA`, and stateless hash-based `SLH-DSA-SHAKE-256f`) governed by a **mathematically proved Ada/SPARK Trusted Computing Base (TCB)**, an autonomous **On-Chain Canary Proof-of-Break** revocation mechanism, and a **Universal C-ABI** for 10+ programming languages.

---

## Hard Operational Guarantees

> **Zero Telemetry. Zero External Runtime Dependencies. 100% Offline & Air-Gapped Capable.**

- **Zero Telemetry / Zero Phone-Home:** AEGIS-PQC **never** opens outbound network sockets, **never** collects analytics, metrics, or crash reports, and contains zero third-party tracking code.
- **Zero External Runtime Dependencies:** The Ada/SPARK policy core compiles as a self-contained encapsulated shared library (`libaegis_policy`) with zero external GNAT/MinGW/OpenSSL/liboqs runtime DLLs. All NIST PQC primitives (`FIPS 203/204/205`) are pure Rust `#![no_std]`.
- **100% Air-Gapped & Offline Ready:** Every cryptographic operation, FIPS 140-3 Power-On Self-Test (POST), anti-rollback policy persistence (`AGPS`), and `SLH-DSA-SHAKE-256f` multi-sig policy update (`AGSB` bundle via file/USB/optical/QR) executes completely offline.
- **Formally Verified TCB (`293 / 293` GNATprove Checks Proved):** Monotonic revocation lattice, absorbing `Compromised` state, orthogonal family diversity, keyed **SipHash-2-4 RAM `Guard_Seal`**, and permanent one-way `Integrity_Tampered` lockout are mathematically proved at `--level=2 --warnings=error`.

---

## Architecture Overview

```mermaid
flowchart TB
    APP["Applications & SDKs<br/>Rust • C/C++ • Python • Go • JS/TS • .NET • Java/Kotlin • Swift • Dart • PHP"]
    FFI["Universal C-ABI Shared Library (aegis-ffi)<br/>aegis_pqc.dll / libaegis_pqc.so / libaegis_pqc.dylib"]
    CRYPTO["Hybrid Crypto Engine (aegis-crypto, #![no_std])<br/>X25519+ML-KEM • Ed25519+ML-DSA • SLH-DSA-256f • Dual-PRF • Ratchet • POST • HSM/Vault • Anti-Tamper"]
    SPARK["Formally Verified Policy Core (Ada/SPARK — 293/293 Proved)<br/>Monotonic Lattice • Orthogonal Diversity • Singularity Mode • Keyed SipHash-2-4 RAM Seal"]
    SYNC["Multi-Path Sync (aegis-sync, #![no_std])<br/>Authenticated Light Client (SLH-DSA Finality) • Air-Gapped Bundles (AGSB) • Anti-Rollback Persistence (AGPS)"]
    CHAIN["Self-Detecting Canary Registry (aegis-chain, #![no_std] / WASM)<br/>Commit-Reveal Proof-of-Break • SLH-DSA M-of-N Governance • SHA3-256 Merkle State Proofs"]

    APP --> FFI --> CRYPTO
    CRYPTO -->|"Mandatory Authorization Gate"| SPARK
    CHAIN --> SYNC -->|"Verified Updates Only"| SPARK
```

### Autonomous Resilience Modes (Zero Human Intervention)

| Mode | Condition | `BankingCritical` Profile | `SingularityEmergency` Profile |
| :--- | :--- | :--- | :--- |
| **`Normal`** | ECC + Lattice + Hash all `Active` | `Ed25519 + ML-DSA-87` / `X25519 + ML-KEM-1024` | `Ed25519 + ML-DSA-87` |
| **`Degraded`** | One asymmetric family `Compromised` | Auto-failover to `Ed25519 + SLH-DSA-256f` (or `ML-DSA-87 + SLH-DSA-256f`) | Auto-failover to surviving orthogonal pair |
| **`SingularityHashOnly`** | Both ECC **and** Lattice compromised | **Fail-Closed (`Suite_None`)** | Auto-unlocks stateless **`SLH-DSA-SHAKE-256f`** |
| **`HaltedFailClosed`** | `SLH-DSA` compromised, RAM seal broken, or injection detected | **Fail-Closed (`Suite_None`)** | **Fail-Closed (`Suite_None`)** |

---

## Real Release Benchmarks (`aegis-cli bench`)

Measured on Windows x86_64 (`--release`):

| Suite | KeyGen | Enc / Sign | Dec / Verify | Wire Size |
| :--- | ---: | ---: | ---: | ---: |
| **WebKem** (`X25519 + ML-KEM-768`) | 1.32 ms | 0.39 ms | 0.33 ms | 1,144 B |
| **BankKem** (`X25519 + ML-KEM-1024`) | 0.25 ms | 0.40 ms | 0.38 ms | 1,624 B |
| **WebSig** (`Ed25519 + ML-DSA-65`) | 0.93 ms | 0.90 ms | 0.44 ms | 3,397 B |
| **BankSig** (`Ed25519 + ML-DSA-87`) | 0.97 ms | 0.97 ms | 0.63 ms | 4,715 B |
| **Fallback** (`Ed25519 + SLH-DSA-256f`) | 31.5 ms | 619.8 ms | 13.8 ms | 49,944 B |
| **Singularity** (`SLH-DSA-SHAKE-256f`) | 31.6 ms | 739.1 ms | 16.6 ms | 49,880 B |

---

## Quick Start

### 1. Build & Formally Prove the Ada/SPARK Core
- **Windows (PowerShell):**
  ```powershell
  .\scripts\verify-spark.ps1
  ```
- **Linux / macOS:**
  ```bash
  cd crates/aegis-policy-spark
  alr -n build
  alr -n exec -- gnatprove -P aegis_policy.gpr --level=2 --warnings=error --report=all
  ```

### 2. Run Standalone CLI, Tests, NIST KATs & Red-Team Suite
```bash
# Run full workspace tests (40 tests: NIST KATs, 10-vector Red-Team, 25,000 fuzz iterations)
cargo test --workspace --release

# Standalone CLI demos (no external project required)
cargo run --release -p aegis-cli -- status
cargo run --release -p aegis-cli -- drill
cargo run --release -p aegis-cli -- bench
```

### 3. Use from Any Language (Universal C-ABI)
Build the single shared library (`aegis_pqc.dll` / `libaegis_pqc.so` / `libaegis_pqc.dylib`):
```bash
cargo build --release -p aegis-ffi
```

Ready-to-use bindings are included in [`bindings/`](bindings/):

| Language | Binding Path | Mechanism |
| :--- | :--- | :--- |
| **C / C++ / Zig / Ruby** | [`bindings/c/aegis_pqc.h`](bindings/c/aegis_pqc.h) & [`test_aegis.c`](bindings/c/test_aegis.c) | Pure C99/C++11 ABI |
| **Python 3** | [`bindings/python/aegis_pqc.py`](bindings/python/aegis_pqc.py) | Built-in `ctypes` (zero `pip` deps) |
| **Go** | [`bindings/go/aegis.go`](bindings/go/aegis.go) | Direct `cgo` |
| **JS / TS (Node.js)** | [`bindings/node/aegis_pqc.mjs`](bindings/node/aegis_pqc.mjs) & [`aegis_pqc.d.ts`](bindings/node/aegis_pqc.d.ts) | `koffi` FFI + TypeScript types |
| **C# / .NET** | [`bindings/dotnet/AegisPqc.cs`](bindings/dotnet/AegisPqc.cs) | `P/Invoke` + `IDisposable` |
| **Java 22+ / Kotlin** | [`bindings/java/AegisPqc.java`](bindings/java/AegisPqc.java) | `java.lang.foreign` (zero JNI) |
| **Swift (macOS / iOS)** | [`bindings/swift/AegisPqc.swift`](bindings/swift/AegisPqc.swift) | C `module.modulemap` |
| **Dart / Flutter** | [`bindings/dart/aegis_pqc.dart`](bindings/dart/aegis_pqc.dart) | Built-in `dart:ffi` |
| **PHP 8+** | [`bindings/php/AegisPqc.php`](bindings/php/AegisPqc.php) | Built-in PHP `FFI::cdef` |

---

## Verification & Documentation
- **[THREAT_MODEL.md](THREAT_MODEL.md):** Complete adversary matrix, SPARK formal guarantees, and HSM/TPM deployment checklist.
- **[SECURITY.md](SECURITY.md):** Vulnerability disclosure policy and cryptographic assurance posture.
- **[llms.txt](llms.txt) & [AGENTS.md](AGENTS.md):** Machine-readable context and safety rules for local & cloud LLMs (`aegis-cli status --json`).
- **[CHANGELOG.md](CHANGELOG.md):** Release history.
- **[CONTRIBUTING.md](CONTRIBUTING.md):** Build, formal verification, and PR standards.

## License
Dual-licensed under either **[Apache License, Version 2.0](LICENSE-APACHE)** or **[MIT License](LICENSE-MIT)** at your option.
