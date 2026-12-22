# AGENTS.md — `ops-11x-lab` (QA-11X Ground-Truth Lab)

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../ops-11x`.
- **Rule Zero:** Strictly 1 non-root Docker container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), pinned `@sha256:` digests, `:ro` upstream mount, zero `/var/run/docker.sock`.
- **Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|sandbox|clean|help>`.
