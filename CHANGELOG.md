# Changelog — `ops-11x-lab`

## [Unreleased]

### Security & Hardening (Convergence Loop Round 1 — `CRITICAL`/`HIGH` Wave)
- **Scenario 07 & Scenario 08 (`ops-11x` `v2.0.0` + `v2.1.0` Contracts):** Updated Scenario 07 to enforce pinned `runs-on: ubuntu-24.04` (rejecting retired `ubuntu-latest`), run `audit_github_workflow()` across all GitHub CD blueprints, check DEB822 keyring-before-sources ordering, self-audit bootstrapped workspaces, test `github_actions` `ci_mode="include"`, invoke `engine.cli.main()`, and verify all 4 `verify-deploy` FAIL checks; added Scenario `08-v210-security-hardening-and-round1-contracts` validating `contracts/v2.1.0-freeze.json` (`9/9` SHA-256), `SEC-PATH-01`/`SEC-04` (`_fs_safe` + CLI `--output` symlink rejection), `SEC-12` strict JSON parsing, `deploy-gate` `USE_SUDO_EXEC=auto`, `sudoers` without `!requiretty`, `ops-11x.tmpfiles.conf`, and GitHub/GitLab QA gate parity.
- **Verifier & Scenario 03/06 Depth:** Replaced all 45 bare `assert` statements with `LabCheckError` + `_expect()` (immune to `python3 -O`/`PYTHONOPTIMIZE=1`); switched CLI parsing to fail-closed `argparse`; enforced `expected-findings.json` manifest schema; migrated `_write_topology()` to canonical `schema_version: "2.0"` + `ssh_forced_command` (plus negative `semaphore_api` test); fixed Scenario 03 with a structurally valid Sigstore bundle reaching `run_cosign_verify_blob()` and end-to-end production `evaluate_deploy_gate()`; upgraded Scenario 06 to verify all `22/22` `*_SHA256_{AMD64,ARM64}` pins, `inventory_output.tftest.hcl` blocks, exact `DriftAuditError("SSRF_BLOCKED")`, and offline `audit_drift()` SARIF output.
- **Bash Harness, CALM & Governance:** Hardened `_sandbox-path-guard.sh`, `spawn-sandbox.sh`, `clean-sandbox.sh`, and `run-lab.sh` (UID-namespaced `0700` sandbox with sentinel verification before `rm -rf`, `--log-dir` Zero-Footprint containment outside both repos, host logs moved outside `/sandbox:rw`, validated `--tail` `1..500`, total-byte `<= 2048 B` PASS / `<= 8192 B` FAIL JSON caps, recursive SEC-01 `.env*` inspection & `/dev/null` masking, removed dead Node verifier branch); added 7 real-world BATS self-tests (`tests/bats/harness.bats`); fixed 2 `UNREFERENCED_CONTROL` violations in `architecture/ops-11x-lab.calm.json`; upgraded `.qa-11x.json` to schema v3 and `.gitignore` to QA-11X hygiene.

## [1.1.0] - 2026-12-24
- Added Scenario `07-v200-simplified-hybrid-stack-and-verify-deploy` validating `ops-11x` `v2.0.0` Wave 3 architecture (retired Ansible/Proxmox-OpenTofu, DEB822 `myapt` cloud-init, SHA-pinned GitHub Actions CD, standalone GitLab CI, read-only `verify-deploy` PASS/FAIL, and frozen `v2.0.0` 9-tool MCP contract).
- Synced default pinned `QA_PYTHON_IMAGE` digest in `harness/run-lab.sh` with `ops-11x` `docker-compose.qa.yml`.

## [1.0.0] - 2026-12-22
- Initial Ground-Truth laboratory with 6 scenarios (`01..06`), FINOS CALM 1.2 model, and Dual-UX `--json` runner.
