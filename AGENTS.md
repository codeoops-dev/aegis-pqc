# AGENTS.md — Guidelines for AI Coding Assistants & Local/Cloud LLMs

This file defines mandatory rules for any AI agent (local or cloud) inspecting, integrating, or modifying **AEGIS-PQC**.

## Hard Security Invariants (Never Violate)
1. **Never Bypass Ada/SPARK Policy Authorization:** Every keygen, KEM, signing, verification, and AEAD operation must remain gated by `PolicyEngine::is_suite_authorized` in `aegis-policy-spark`.
2. **Never Weaken Monotonicity or RAM Integrity:** `Compromised`, `Revoked`, and `Integrity_Tampered` are permanent absorbing states. Never add a reset/un-revoke escape hatch.
3. **Zero Telemetry & Zero External Runtime Dependencies:** Never add telemetry, analytics, HTTP phone-home calls, or dynamic C crypto library dependencies (e.g., OpenSSL/liboqs) to core crates.
4. **Preserve `#![no_std]` Compatibility:** `aegis-policy-sys`, `aegis-crypto`, `aegis-chain`, and `aegis-sync` must continue compiling cleanly with `--no-default-features`.
5. **Memory Safety:** Keep all secret key buffers inside `LockedSecret<N>` / `LockedVec` and zeroize temporary stack key arrays immediately after use.

## Verification Commands
Run all of these before finishing any code change:
- Ada/SPARK proof: `.\scripts\verify-spark.ps1` (Windows) or `cd crates/aegis-policy-spark && alr -n build && alr -n exec -- gnatprove -P aegis_policy.gpr --level=2 --warnings=error --report=all`
- `#![no_std]` check: `cargo check -p aegis-crypto --no-default-features`
- Strict lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Full tests (NIST KATs, Red-Team, 25k Fuzz): `cargo test --workspace --release`
- C-ABI & Python smoke test: `cargo build --release -p aegis-ffi && python bindings/python/aegis_pqc.py`

## Calling AEGIS-PQC from Tool-Calling LLMs / MCP Servers
Use `aegis-cli status --json` for deterministic JSON status inspection, or load `aegis_pqc.dll` / `libaegis_pqc.so` / `libaegis_pqc.dylib` via `bindings/python/aegis_pqc.py` (zero `pip` dependencies) and call `run_self_test()` before operational use.
