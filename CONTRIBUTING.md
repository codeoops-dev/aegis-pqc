# Contributing to AEGIS-PQC

Thank you for your interest in contributing to **AEGIS-PQC**. Because this is a high-assurance cryptographic codebase, all pull requests must pass strict formal verification, static analysis, and adversarial testing.

## Mandatory Pre-PR Checklist

1. **Ada/SPARK Formal Proof (100% proved, 0 warnings):**
   - Windows: `.\scripts\verify-spark.ps1`
   - Linux / macOS:
     ```bash
     cd crates/aegis-policy-spark
     alr -n build
     alr -n exec -- gnatprove -P aegis_policy.gpr --level=2 --warnings=error --report=all
     ```
2. **`#![no_std]` Verification:**
   ```bash
   cargo check -p aegis-policy-sys --no-default-features
   cargo check -p aegis-crypto --no-default-features
   cargo check -p aegis-chain --no-default-features
   cargo check -p aegis-sync --no-default-features
   ```
3. **Strict Static Analysis (0 warnings):**
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   ```
4. **Full Release Test Suite (NIST KATs, Red-Team, 25k Fuzz):**
   ```bash
   cargo test --workspace --release
   ```
5. **C-ABI & Python Smoke Tests:**
   ```bash
   cargo build --release -p aegis-ffi
   python bindings/python/aegis_pqc.py
   ```

## Design Rules
- **Zero Telemetry:** Never add outbound network calls, analytics, or telemetry.
- **Zero External Runtime Dependencies:** Keep core crates pure Rust `#![no_std]` and the SPARK library encapsulated.
- **Constant-Time & Zeroization:** All secret key material must reside in `LockedSecret`/`LockedVec` and be wiped on drop.
