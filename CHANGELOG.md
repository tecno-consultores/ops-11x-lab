# Changelog — `ops-11x-lab`

## [Unreleased]

## [1.1.0] - 2026-12-24
- Added Scenario `07-v200-simplified-hybrid-stack-and-verify-deploy` validating `ops-11x` `v2.0.0` Wave 3 architecture (retired Ansible/Proxmox-OpenTofu, DEB822 `myapt` cloud-init, SHA-pinned GitHub Actions CD, standalone GitLab CI, read-only `verify-deploy` PASS/FAIL, and frozen `v2.0.0` 9-tool MCP contract).
- Synced default pinned `QA_PYTHON_IMAGE` digest in `harness/run-lab.sh` with `ops-11x` `docker-compose.qa.yml`.

## [1.0.0] - 2026-12-22
- Initial Ground-Truth laboratory with 6 scenarios (`01..06`), FINOS CALM 1.2 model, and Dual-UX `--json` runner.
