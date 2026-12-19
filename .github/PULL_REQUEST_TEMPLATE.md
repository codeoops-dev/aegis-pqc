## Summary
Brief summary of the changes in this pull request.

## Verification Checklist
- [ ] Ada/SPARK builds and `gnatprove --level=2 --warnings=error` passes 100%
- [ ] `#![no_std]` checks pass (`aegis-policy-sys`, `aegis-crypto`, `aegis-chain`, `aegis-sync`)
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cargo test --workspace --release` passes 100%
- [ ] No telemetry, phone-home, or external runtime dependencies introduced
