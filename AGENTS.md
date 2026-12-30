# SPDX-License-Identifier: MIT
<!-- QA-11X Standard Governance -->

# AGENTS.md — `ops-11x-lab` (QA-11X Ground-Truth Lab)

<!-- QA_11X_MCP_CONNECTOR_START -->
## QA-11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `ops-11x-lab` enforces **Standard QA-11X** (tier: `enterprise`, stacks: `python`, `bash-scripts`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Rule Zero (`QA_MAX_CONCURRENT_CONTAINERS=1`):** Strictly 1 non-root ephemeral Docker container at a time (`--rm --restart=no --read-only --cap-drop=ALL --network none`), pinned `@sha256:` digests, append-only `flock` mutex, `:ro` upstream mount, zero `/var/run/docker.sock`.
- **Gates:** Co-evolve BATS & scenario verifiers (`QA-TEST-SYNC-01`), clean L1 caches (`clean_workspace_11x`), run `certify_11x_gate`, and stop at certified local `git commit` ONLY (NEVER auto `git push`, `QA-GIT-GATE-01`).
<!-- QA_11X_MCP_CONNECTOR_END -->

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../ops-11x` (`8` scenarios).
- **Dual-UX CLI:** `./harness/run-lab.sh [--json|-q] [--tail <N>] [--log-dir <dir>] <all|scenario <name>|sandbox [--scenario <name>]|clean|help>`.
- **Self-Verification (`Makefile`):** `make qa-lint`, `make qa-test`, `make all`, `make scenario SCENARIO=<name>`, `make qa-all`.
