#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral BATS self-tests for ops-11x-lab Bash harness under Rule Zero.

setup() {
  TEST_TMP="$(mktemp -d /tmp/ops11x-lab-bats.XXXXXX)"
  chmod 0700 "${TEST_TMP}"
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/../.." && pwd)"
  FAKE_UPSTREAM="${TEST_TMP}/upstream"
  DEFAULT_LOGS="${TEST_TMP}/default-logs"
  LOCK_PATH="${TEST_TMP}/run.lock"
  mkdir -p "${FAKE_UPSTREAM}/mcp-server"
  export LAB_DEFAULT_LOG_DIR="${DEFAULT_LOGS}"
  export LAB_LOCK_FILE="${LOCK_PATH}"
}

teardown() {
  unset -f docker id 2>/dev/null || true
  unset LAB_DEFAULT_LOG_DIR LAB_LOCK_FILE SPY_ARGS_FILE SPY_EXIT_RC SPY_NOISY SPY_CTRL
  rm -rf -- "${TEST_TMP}"
}

install_docker_spy() {
  export SPY_ARGS_FILE="${TEST_TMP}/docker-args.txt"
  export SPY_EXIT_RC="${1:-0}"
  export SPY_NOISY="${2:-0}"
  export SPY_CTRL="${3:-0}"
  docker() {
    printf '%s\n' "$@" > "${SPY_ARGS_FILE}"
    if [ "${SPY_CTRL}" = "1" ]; then
      printf '\033]0;evil-osc-title\007\033[?25l\010\014BAD_CTRL_LINE\033[0m\n'
      return "${SPY_EXIT_RC}"
    fi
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

@test "path-guard rejects relative paths, traversal, bare /tmp, LAB_ROOT, symlinks, non-dirs, and non-dir ancestors" {
  ln -s "${TEST_TMP}" "${TEST_TMP}/link-seg"
  touch "${TEST_TMP}/plain-file"
  run bash -c '
    set -euo pipefail
    source "'"${LAB_ROOT}"'/harness/_sandbox-path-guard.sh"
    OUT=""
    ! resolve_and_validate_sandbox_dest "relative/path" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/tmp/../etc/passwd" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/tmp" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${LAB_ROOT}"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/etc/evil" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/link-seg/sub"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/plain-file"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/plain-file/sub"'" "'"${LAB_ROOT}"'" OUT
    # HIGH-1 regression: non-directory ancestor in validate_log_dir_dest MUST fail closed even with set -e disabled
    ! validate_log_dir_dest "/etc/hosts/var/run/sub" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_log_dir_dest "'"${TEST_TMP}/plain-file/tmp/escape"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
  '
  [ "$status" -eq 0 ]
}

@test "spawn-sandbox creates 0700 dir with sentinel, refuses hijacking non-empty foreign dir, and clean-sandbox verifies sentinel" {
  local sb="${TEST_TMP}/sb-valid"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${sb}" --scenario 01-virgin-stateless-topology
  [ "$status" -eq 0 ]
  [ -d "${sb}" ]
  [ -f "${sb}/.ops-11x-lab-sandbox" ]
  [ -f "${sb}/01-virgin-stateless-topology/expected-findings.json" ]
  mode="$(stat -c '%a' "${sb}")"
  [ "${mode}" = "700" ]

  # HIGH-3 regression: spawn-sandbox MUST refuse to plant sentinel in pre-existing non-empty foreign dir
  local foreign="${TEST_TMP}/foreign-dir"
  mkdir -p "${foreign}"
  touch "${foreign}/keep-me.txt"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${foreign}" --scenario 01-virgin-stateless-topology
  [ "$status" -eq 2 ]
  [ ! -e "${foreign}/.ops-11x-lab-sandbox" ]
  [ -f "${foreign}/keep-me.txt" ]

  # clean-sandbox MUST refuse foreign dir without sentinel or with forged sentinel content
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${foreign}"
  [ "$status" -eq 2 ]
  printf 'lab=forged-other\n' > "${foreign}/.ops-11x-lab-sandbox"
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${foreign}"
  [ "$status" -eq 2 ]
  [ -f "${foreign}/keep-me.txt" ]

  # Valid sandbox with authentic sentinel MUST be removed cleanly
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${sb}"
  [ "$status" -eq 0 ]
  [ ! -e "${sb}" ]
}

@test "run-lab.sh --json rejects unknown/traversal CMD before creating any log file (HIGH-2)" {
  local sb="${TEST_TMP}/sb-cmd"
  for bad_cmd in "../../../home/sinfallas/pwn" "foo/bar" "unknown-cmd"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json "${bad_cmd}"
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
    [[ "$output" == *'"exit_code":2'* ]]
    if command -v jq >/dev/null 2>&1; then
      printf '%s\n' "${output}" | jq -e '.ok == false and .exit_code == 2' >/dev/null
    fi
  done
  [ ! -d "${DEFAULT_LOGS}" ]
}

@test "run-lab.sh --json rejects unsafe --log-dir inside repos, non-dir ancestor, symlink, or overlapping SANDBOX_DIR" {
  local link_dir="${TEST_TMP}/log-link"
  local sb="${TEST_TMP}/sb-overlap"
  ln -s "${TEST_TMP}" "${link_dir}"

  for bad in "relative-logs" "${LAB_ROOT}/evil-logs" "${FAKE_UPSTREAM}/evil-logs" "${link_dir}/sub" "/tmp" "/etc/hosts/var/run/sub"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${bad}" help
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
    [[ "$output" == *'"exit_code":2'* ]]
  done
  [ ! -e "${FAKE_UPSTREAM}/evil-logs" ]

  # M-03: --log-dir overlapping SANDBOX_DIR must fail closed (exit 2)
  for overlap in "${sb}" "${sb}/nested-logs"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${overlap}" sandbox --scenario 01-virgin-stateless-topology
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
  done
}

@test "run-lab.sh --json validates --tail strictly and rejects sandbox --dest override" {
  for bad in "0" "-5" "abc" "9999"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --tail "${bad}" help
    [ "$status" -eq 2 ]
    [[ "$output" == *'"ok":false'* ]]
    [[ "$output" == *'"exit_code":2'* ]]
  done

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-nodest" \
    "${LAB_ROOT}/harness/run-lab.sh" --json sandbox --dest "${TEST_TMP}/override"
  [ "$status" -eq 2 ]
  [ ! -e "${TEST_TMP}/override" ]
}

@test "run-lab.sh enforces full-depth SEC-01 on nested and symlink .env* and masks 0600 secrets" {
  install_docker_spy 0 0 0
  # Deep depth-5 .env (M-04) with 0644 -> MUST fail closed (exit 2)
  mkdir -p "${FAKE_UPSTREAM}/a/b/c/d/e"
  printf 'DEEP=1\n' > "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  chmod 0644 "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  # Symlink .env -> MUST fail closed (exit 2)
  chmod 0600 "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  ln -s "${FAKE_UPSTREAM}/a/b/c/d/e/.env" "${FAKE_UPSTREAM}/mcp-server/.env.link"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]
  rm -f "${FAKE_UPSTREAM}/mcp-server/.env.link"

  # Valid 0600 nested .env + 0400 root .env.prod + .env.example + .env.d dir -> PASS & mask secrets only
  printf 'PROD=1\n' > "${FAKE_UPSTREAM}/.env.prod"
  chmod 0400 "${FAKE_UPSTREAM}/.env.prod"
  printf 'EXAMPLE=1\n' > "${FAKE_UPSTREAM}/mcp-server/.env.example"
  chmod 0644 "${FAKE_UPSTREAM}/mcp-server/.env.example"
  mkdir -p "${FAKE_UPSTREAM}/.env.d"

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${TEST_TMP}/ext-logs" all
  [ "$status" -eq 0 ]
  [[ "$output" == *'"ok":true'* ]]
  [ "$(LC_ALL=C printf '%s' "${output}" | wc -c)" -le 2048 ]
  grep -Fqx '/dev/null:/upstream/a/b/c/d/e/.env:ro' "${TEST_TMP}/docker-args.txt"
  grep -Fqx '/dev/null:/upstream/.env.prod:ro' "${TEST_TMP}/docker-args.txt"
  ! grep -Fq '.env.example' "${TEST_TMP}/docker-args.txt"
  ! grep -Fq '.env.d' "${TEST_TMP}/docker-args.txt"
}

@test "run-lab.sh enforces external host logs, <=8KB FAIL JSON cap, RFC 8259 control-char stripping, and clean" {
  install_docker_spy 1 1 0
  local sb="${TEST_TMP}/sb-fail"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --tail 200 all
  [ "$status" -eq 1 ]
  [ "$(LC_ALL=C printf '%s' "${output}" | wc -c)" -le 8192 ]
  [[ "$output" == *'"ok":false'* ]]
  [[ "$output" != *"\"log_path\":\"${sb}/"* ]]
  [ ! -e "${sb}/.logs" ]
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "${output}" | jq -e '.ok == false and .status == "FAIL" and .exit_code == 1' >/dev/null
  fi

  # M-05: OSC ANSI and ASCII control chars (\x08, \x0c) produce valid RFC 8259 JSON
  install_docker_spy 1 0 1
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 1 ]
  if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "${output}" | jq -e '.ok == false and (.tail | contains("BAD_CTRL_LINE"))' >/dev/null
  fi

  # clean removes both sandbox and sentinel-tagged default logs cleanly
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "$status" -eq 0 ]
  [ ! -e "${sb}" ]
  [ ! -e "${DEFAULT_LOGS}" ]
}

@test "run-lab.sh enforces Rule Zero concurrency=1, flock mutex, UID!=0, and @sha256 digest pinning fail-closed" {
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_MAX_CONCURRENT_CONTAINERS=2 "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_PYTHON_IMAGE="sinfallas/base-python-uv:latest" "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  # LAB1-12: flock contention MUST fail closed with exit 2
  install_docker_spy 0 0 0
  exec 8>"${LOCK_PATH}"
  flock -x 8
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  exec 8>&-
  [ "$status" -eq 2 ]
  [[ "$output" == *'"exit_code":2'* ]]

  # LAB1-11: UID=0 refused fail-closed under Rule Zero (tested via exported id spy)
  id() {
    echo "0"
  }
  export -f id
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  unset -f id
  [ "$status" -eq 2 ]
  [[ "$output" == *'"exit_code":2'* ]]
}
