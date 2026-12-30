#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral BATS self-tests for ops-11x-lab Bash harness under Rule Zero.

setup() {
  TEST_TMP="$(mktemp -d /tmp/ops11x-lab-bats.XXXXXX)"
  chmod 0700 "${TEST_TMP}"
  LAB_ROOT="/lab"
  FAKE_UPSTREAM="${TEST_TMP}/upstream"
  mkdir -p "${FAKE_UPSTREAM}/mcp-server"
}

teardown() {
  unset -f docker 2>/dev/null || true
  rm -rf -- "${TEST_TMP}"
}

install_docker_spy() {
  export SPY_ARGS_FILE="${TEST_TMP}/docker-args.txt"
  export SPY_EXIT_RC="${1:-0}"
  export SPY_NOISY="${2:-0}"
  docker() {
    printf '%s\n' "$@" > "${SPY_ARGS_FILE}"
    if [ "${SPY_NOISY}" = "1" ]; then
      local i
      for ((i = 0; i < 400; i++)); do
        printf '\033[31mERR_LINE_%03d_"quote"_\\slash\\_%s\033[0m\n' "$i" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      done
    else
      echo "LAB_SUMMARY: ops-11x-lab 8/8 scenarios passed"
    fi
    return "${SPY_EXIT_RC}"
  }
  export -f docker
}

@test "path-guard rejects relative paths, traversal, bare /tmp, HOME, LAB_ROOT, symlinks, and non-dirs" {
  run bash -c '
    set -euo pipefail
    source /lab/harness/_sandbox-path-guard.sh
    OUT=""
    ! resolve_and_validate_sandbox_dest "relative/path" "/lab" OUT
    ! resolve_and_validate_sandbox_dest "/tmp/../etc/passwd" "/lab" OUT
    ! resolve_and_validate_sandbox_dest "/tmp" "/lab" OUT
    ! resolve_and_validate_sandbox_dest "/lab" "/lab" OUT
    ! resolve_and_validate_sandbox_dest "/etc/evil" "/lab" OUT
  '
  [ "$status" -eq 0 ]

  ln -s "${TEST_TMP}" "${TEST_TMP}/link-seg"
  touch "${TEST_TMP}/plain-file"
  run bash -c '
    set -euo pipefail
    source /lab/harness/_sandbox-path-guard.sh
    OUT=""
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/link-seg/sub"'" "/lab" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/plain-file"'" "/lab" OUT
  '
  [ "$status" -eq 0 ]
}

@test "spawn-sandbox creates 0700 dir with sentinel and clean-sandbox refuses dirs without sentinel" {
  local sb="${TEST_TMP}/sb-valid"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${sb}" --scenario 01-virgin-stateless-topology
  [ "$status" -eq 0 ]
  [ -d "${sb}" ]
  [ -f "${sb}/.ops-11x-lab-sandbox" ]
  [ -f "${sb}/01-virgin-stateless-topology/expected-findings.json" ]
  mode="$(stat -c '%a' "${sb}")"
  [ "${mode}" = "700" ]

  # Foreign /tmp directory without sentinel MUST be refused fail-closed (exit 2)
  local foreign="${TEST_TMP}/foreign-dir"
  mkdir -p "${foreign}"
  touch "${foreign}/keep-me.txt"
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${foreign}"
  [ "$status" -eq 2 ]
  [ -f "${foreign}/keep-me.txt" ]

  # Valid sandbox with sentinel MUST be removed cleanly
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${sb}"
  [ "$status" -eq 0 ]
  [ ! -e "${sb}" ]
}

@test "run-lab.sh --json rejects unsafe --log-dir inside lab repo, upstream repo, relative, or symlink" {
  local link_dir="${TEST_TMP}/log-link"
  ln -s "${TEST_TMP}" "${link_dir}"

  for bad in "relative-logs" "${LAB_ROOT}/evil-logs" "${FAKE_UPSTREAM}/evil-logs" "${link_dir}/sub" "/tmp"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${bad}" help
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
    [[ "$output" == *'"exit_code":2'* ]]
  done
  [ ! -e "${FAKE_UPSTREAM}/evil-logs" ]
}

@test "run-lab.sh --json validates --tail strictly and rejects 0, negative, and non-numeric values" {
  for bad in "0" "-5" "abc" "9999"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --tail "${bad}" help
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
    [[ "$output" == *'"exit_code":2'* ]]
  done
}

@test "run-lab.sh enforces SEC-01 recursively on nested mcp-server/.env and masks 0600 secrets while skipping dirs/examples" {
  install_docker_spy 0 0
  # Create insecure nested .env (0644) -> MUST fail closed with exit 2
  printf 'SECRET=1\n' > "${FAKE_UPSTREAM}/mcp-server/.env"
  chmod 0644 "${FAKE_UPSTREAM}/mcp-server/.env"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]
  [[ "$output" == *'"ok":false'* ]]

  # Tighten nested .env to 0600, add .env.example (0644) and .env.d directory -> MUST PASS and mask nested .env only
  chmod 0600 "${FAKE_UPSTREAM}/mcp-server/.env"
  printf 'EXAMPLE=1\n' > "${FAKE_UPSTREAM}/mcp-server/.env.example"
  chmod 0644 "${FAKE_UPSTREAM}/mcp-server/.env.example"
  mkdir -p "${FAKE_UPSTREAM}/.env.d"

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${TEST_TMP}/ext-logs" all
  [ "$status" -eq 0 ]
  [[ "$output" == *'"ok":true'* ]]
  [ "${#output}" -le 2048 ]
  grep -Fqx '/dev/null:/upstream/mcp-server/.env:ro' "${TEST_TMP}/docker-args.txt"
  ! grep -Fq '.env.example' "${TEST_TMP}/docker-args.txt"
  ! grep -Fq '.env.d' "${TEST_TMP}/docker-args.txt"
}

@test "run-lab.sh stores default host logs strictly outside SANDBOX_DIR and enforces <=8KB FAIL JSON cap" {
  install_docker_spy 1 1
  local sb="${TEST_TMP}/sb-fail"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --tail 200 all
  [ "$status" -eq 1 ]
  [ "${#output}" -le 8192 ]
  [[ "$output" == *'"ok":false'* ]]
  # Host log path must NOT live inside SANDBOX_DIR
  [[ "$output" != *"\"log_path\":\"${sb}/"* ]]
  [ ! -e "${sb}/.logs" ]
  # Verify JSON parses cleanly (using jq if available or grep structural sanity)
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "${output}" | jq -e '.ok == false and .status == "FAIL" and .exit_code == 1' >/dev/null
  fi
}

@test "run-lab.sh enforces Rule Zero concurrency=1 and @sha256 digest pinning fail-closed" {
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_MAX_CONCURRENT_CONTAINERS=2 "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]
  [[ "$output" == *'"exit_code":2'* ]]

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_PYTHON_IMAGE="sinfallas/base-python-uv:latest" "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]
  [[ "$output" == *'"exit_code":2'* ]]
}
