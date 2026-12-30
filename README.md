# `ops-11x-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for `ops-11x` (`../ops-11x`).

```bash
./harness/run-lab.sh --json all
./harness/run-lab.sh clean
make qa-all   # Serialized Rule Zero: qa-lint -> qa-test (BATS) -> all (8 scenarios) -> clean
```

## Scenarios (8)
1. `01-virgin-stateless-topology` — Clean v2.0 stateless topology `GO` + `0` live mutations + negative `semaphore_api` rejection.
2. `02-nominal-signed-stateful-deploy` — Signed HMAC attestation + fresh verifiable `--dr-receipt` (`GO`).
3. `03-degraded-cosign-and-hmac-forgery` — Structurally valid forged `.cosign.bundle` reaching `run_cosign_verify_blob()`, forged 64-hex `hmac_sha256` mismatch, forged `.cosign.bundle` + unsigned production attestation end-to-end through `evaluate_deploy_gate()` (`SEG-21`).
4. `04-degraded-dr-self-attestation-trap` — Bare `backup_verified=true`, stale `>24h` DR receipt, and `dry_run=true` DR receipt all fail closed with verified blocker diagnostics (`SEG-21`).
5. `05-synthetic-digest-and-iac-hardening-trap` — `OPS-IMG-SYNTHETIC-DIGEST`, `OPS-CNT-001`, `OPS-CNT-002`, `OPS-EXP-001`, `OPS-SOC-001` plus `SEC-06` SARIF redaction (`ARQ-05`/`SEG-22`).
6. `06-dockerfile-tofu-and-drift-ssrf-trap` — All `22/22` non-synthetic 64-hex `*_SHA256_{AMD64,ARM64}` pins in `base-ops-11x/Dockerfile`, OpenTofu `.tftest.hcl`, drift `SSRF_BLOCKED`, and offline `audit_drift()` SARIF (`SEG-22`).
7. `07-v200-simplified-hybrid-stack-and-verify-deploy` — Wave 3 `ops-11x` `v2.0.0` parity: retired Ansible/Proxmox-Tofu, DEB822 `myapt` cloud-init keyring ordering, SHA-pinned GitHub CD (`ubuntu-24.04`) audited via `audit_github_workflow()`, self-audited bootstrap workspaces (`standalone` + `ops-11x-templates` `include`), `engine.cli.main()`, `verify-deploy` PASS/FAIL, and frozen `v1.0.0`–`v2.1.0` contracts.
8. `08-v210-security-hardening-and-round1-contracts` — `ops-11x` `v2.1.0` freeze (`mcp_tools_catalog_sha256` + `9/9` live SHA-256 verification), `SEC-PATH-01`/`SEC-04` (`_fs_safe` + CLI `--output` symlink rejection), `SEC-12` strict JSON parsing (`duplicate keys`, `NaN`, `±Infinity`), `deploy-gate` `USE_SUDO_EXEC=auto`, Ubuntu 26.04 `sudoers` compatibility, `ops-11x.tmpfiles.conf`, and GitHub/GitLab QA gate parity.
