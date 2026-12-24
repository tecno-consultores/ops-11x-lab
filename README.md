# `ops-11x-lab` — QA-11X Ground-Truth Laboratory

Independent Zero-Footprint laboratory for `ops-11x` (`../ops-11x`).

```bash
./harness/run-lab.sh --json all
./harness/run-lab.sh clean
```

## Scenarios (7)
1. `01-virgin-stateless-topology` — Clean stateless topology `GO` + `0` live mutations.
2. `02-nominal-signed-stateful-deploy` — Signed HMAC attestation + fresh verifiable `--dr-receipt` (`GO`).
3. `03-degraded-cosign-and-hmac-forgery` — Forged `.cosign.bundle` without keys/OIDC fails closed + unconditional production HMAC (`SEG-21`).
4. `04-degraded-dr-self-attestation-trap` — Bare `backup_verified=true` & stale `>24h` DR receipt fail closed (`SEG-21`).
5. `05-synthetic-digest-and-iac-hardening-trap` — `OPS-IMG-SYNTHETIC-DIGEST`, `OPS-CNT-001`, `OPS-EXP-001`, `OPS-SOC-001` (`ARQ-05`/`SEG-22`).
6. `06-dockerfile-tofu-and-drift-ssrf-trap` — Zero TOFU checksums in `base-ops-11x/Dockerfile`, OpenTofu `.tftest.hcl`, drift SSRF blocking (`SEG-22`).
7. `07-v200-simplified-hybrid-stack-and-verify-deploy` — Wave 3 `ops-11x` `v2.0.0` parity: retired Ansible/Proxmox-Tofu, DEB822 `myapt` cloud-init, SHA-pinned GitHub CD, standalone GitLab CI, `verify-deploy` PASS/FAIL, and frozen `v2.0.0` 9-tool MCP contract.
