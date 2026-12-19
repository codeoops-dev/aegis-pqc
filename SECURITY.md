# Security Policy

## Supported Versions

| Version | Supported | Formal SPARK Proof |
| :--- | :---: | :---: |
| `0.1.x` | :white_check_mark: | 293 / 293 checks proved (`--level=2`) |

## Zero-Telemetry & Offline Guarantee
AEGIS-PQC contains **zero telemetry, zero analytics, and zero outbound network calls** by design. All verification, Power-On Self-Tests (POST), and Air-Gapped snapshot ingestion (`AGSB`) run 100% offline.

## Reporting a Vulnerability
If you discover a cryptographic weakness, memory-safety bug, SPARK contract bypass, or C-ABI boundary flaw:

1. **Do not** open a public GitHub issue for unpatched security vulnerabilities.
2. Use **GitHub Private Vulnerability Reporting** under the repository's **Security** tab (or contact the maintainers privately via the `codeoops-dev` organization).
3. Include a minimal reproduction, affected crate/version, and expected vs. actual behavior.

We aim to acknowledge security reports within **48 hours** and provide an initial remediation plan within **7 days**.

## High-Assurance Deployment Checklist
Before deploying AEGIS-PQC in regulated financial, defense, aerospace, or critical-infrastructure environments, review [THREAT_MODEL.md](THREAT_MODEL.md), enforce `aegis_run_self_test()` on startup, back guardian root keys with FIPS 140-3 Level 3 HSMs via `HsmKeyProvider`, and anchor `persistence::restore_policy_state` to a hardware TPM 2.0 monotonic counter.
