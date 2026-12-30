# Testing — `ops-11x-lab`

All verification runs strictly serialized under Rule Zero (`QA_MAX_CONCURRENT_CONTAINERS=1`, `.NOTPARALLEL`, non-root UID, `--read-only`, `--cap-drop=ALL`, `--network none`, `--tmpfs /tmp:rw,noexec,nosuid,nodev`, pinned `@sha256:` images, zero `/var/run/docker.sock`).

## Commands

- **All Ground-Truth Scenarios (`8/8`):** `./harness/run-lab.sh --json all` (or `make all`)
- **Single Scenario:** `./harness/run-lab.sh --json scenario <name>` (or `make scenario SCENARIO=<name>`)
- **Bash & Python Static Gates (`qa-lint`):** `make qa-lint`
  - Bash: `shellcheck -x harness/*.sh` + `shfmt -i 2 -ci -d harness/*.sh` inside `sinfallas/base-bash-qa@sha256:...`
  - Python: `ruff check --select E,F,I,B,S,UP,RUF`, `ruff format --check`, `mypy --strict`, `radon cc --min B` (`CC <= 5`), `radon mi --min B` (`MI >= 20`), and `bandit -q` across `harness/*.py` inside `sinfallas/base-python-uv:3.15@sha256:...` (mounting strictly `../ops-11x/engine:ro`)
- **Bash Harness Self-Tests (`qa-test`):** `make qa-test` runs `bats tests/bats/harness.bats` under strict `noexec /tmp`, covering path-guard containment, sentinel anti-hijack, `CMD` traversal blocking, `flock` serialization, UID `!= 0`, full-depth `SEC-01` `.env*` masking, RFC 8259 control-char stripping, and `<= 2 KB` PASS / `<= 8 KB` FAIL JSON byte budgets.
- **Full Serialized Pipeline:** `make qa-all` (`qa-lint` -> `qa-test` -> `all` -> `clean`)
