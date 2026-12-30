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
  chmod -R u+rwx "${TEST_TMP}" 2>/dev/null || true
  rm -rf -- "${TEST_TMP}"
}

assert_valid_json() {
  local payload="$1"
  local jq_expr="$2"
  command -v jq >/dev/null 2>&1 || {
    echo "ERROR: jq is required in base-bash-qa for RFC 8259 JSON verification" >&2
    return 1
  }
  printf '%s\n' "${payload}" | jq -e "${jq_expr}" >/dev/null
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

@test "path-guard rejects traversal, colons, bare /tmp, LAB_ROOT, symlinks, non-dirs, non-dir ancestors, and unsafe lock paths" {
  ln -s "${TEST_TMP}" "${TEST_TMP}/link-seg"
  touch "${TEST_TMP}/plain-file"
  run bash -c '
    set -euo pipefail
    source "'"${LAB_ROOT}"'/harness/_sandbox-path-guard.sh"
    OUT=""
    ! resolve_and_validate_sandbox_dest "relative/path" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/tmp/../etc/passwd" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/tmp/bad:colon" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/tmp" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${LAB_ROOT}"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "/etc/evil" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/link-seg/sub"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/plain-file"'" "'"${LAB_ROOT}"'" OUT
    ! resolve_and_validate_sandbox_dest "'"${TEST_TMP}/plain-file/sub"'" "'"${LAB_ROOT}"'" OUT
    ! validate_log_dir_dest "/etc/hosts/var/run/sub" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_log_dir_dest "'"${TEST_TMP}/plain-file/tmp/escape"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_lock_file_dest "'"${LAB_ROOT}/evil.lock"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_lock_file_dest "'"${FAKE_UPSTREAM}/evil.lock"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_lock_file_dest "'"${TEST_TMP}/link-seg/evil.lock"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
    ! validate_lock_file_dest "'"${TEST_TMP}/not-a-lock.txt"'" "'"${LAB_ROOT}"'" "'"${FAKE_UPSTREAM}"'" OUT
  '
  [ "$status" -eq 0 ]
}

@test "spawn-sandbox creates 0700 dir with sentinel, refuses hijacking non-empty or 0000 foreign dirs, and clean verifies sentinel" {
  local sb="${TEST_TMP}/sb-valid"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${sb}" --scenario 01-virgin-stateless-topology
  [ "$status" -eq 0 ]
  [ -d "${sb}" ]
  [ -f "${sb}/.ops-11x-lab-sandbox" ]
  [ -f "${sb}/01-virgin-stateless-topology/expected-findings.json" ]
  mode="$(stat -c '%a' "${sb}")"
  [ "${mode}" = "700" ]

  # Unknown scenario exits 2 (CLI error consistency)
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${sb}" --scenario 99-nonexistent
  [ "$status" -eq 2 ]

  # Refuse to plant sentinel in pre-existing non-empty foreign dir
  local foreign="${TEST_TMP}/foreign-dir"
  mkdir -p "${foreign}"
  touch "${foreign}/keep-me.txt"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${foreign}" --scenario 01-virgin-stateless-topology
  [ "$status" -eq 2 ]
  [ ! -e "${foreign}/.ops-11x-lab-sandbox" ]
  [ -f "${foreign}/keep-me.txt" ]

  # MEDIUM-4 regression: unreadable 0000 pre-existing foreign dir MUST fail closed (never chmod 0700 + plant sentinel)
  local locked_dir="${TEST_TMP}/locked-0000-dir"
  mkdir -p "${locked_dir}"
  touch "${locked_dir}/secret.txt"
  chmod 0000 "${locked_dir}"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${locked_dir}" --scenario 01-virgin-stateless-topology
  chmod 0700 "${locked_dir}"
  [ "$status" -eq 2 ]
  [ ! -e "${locked_dir}/.ops-11x-lab-sandbox" ]
  [ -f "${locked_dir}/secret.txt" ]

  # clean-sandbox refuses foreign dir without sentinel or with forged sentinel content
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${foreign}"
  [ "$status" -eq 2 ]
  printf 'lab=forged-other\n' > "${foreign}/.ops-11x-lab-sandbox"
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${foreign}"
  [ "$status" -eq 2 ]
  [ -f "${foreign}/keep-me.txt" ]

  # MEDIUM-5 regression: failing run-lab.sh --json clean MUST NOT emit dangling log_path inside deleted TEMP_LOG_DIR
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${foreign}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "$status" -eq 2 ]
  assert_valid_json "${output}" '.ok == false and .exit_code == 2 and (has("log_path") | not)'

  # Valid sandbox with authentic sentinel is removed cleanly
  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${sb}"
  [ "$status" -eq 0 ]
  [ ! -e "${sb}" ]
}

@test "run-lab.sh --json rejects unknown/traversal CMD before creating any log file" {
  local sb="${TEST_TMP}/sb-cmd"
  for bad_cmd in "../../../home/sinfallas/pwn" "foo/bar" "unknown-cmd"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json "${bad_cmd}"
    [ "$status" -eq 2 ]
    assert_valid_json "${output}" '.ok == false and .exit_code == 2'
  done
  [ ! -d "${DEFAULT_LOGS}" ]
}

@test "run-lab.sh --json rejects unsafe --log-dir, overlapping SANDBOX_DIR, and unsafe LAB_DEFAULT_LOG_DIR on clean" {
  local link_dir="${TEST_TMP}/log-link"
  local sb="${TEST_TMP}/sb-overlap"
  ln -s "${TEST_TMP}" "${link_dir}"

  for bad in "relative-logs" "${LAB_ROOT}/evil-logs" "${FAKE_UPSTREAM}/evil-logs" "${link_dir}/sub" "/tmp" "/etc/hosts/var/run/sub"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${bad}" help
    [ "$status" -eq 2 ]
    assert_valid_json "${output}" '.ok == false and .exit_code == 2'
  done
  [ ! -e "${FAKE_UPSTREAM}/evil-logs" ]

  for overlap in "${sb}" "${sb}/nested-logs"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${overlap}" sandbox --scenario 01-virgin-stateless-topology
    [ "$status" -eq 2 ]
    assert_valid_json "${output}" '.ok == false and .exit_code == 2'
  done

  # MEDIUM-7 regression: unsafe LAB_DEFAULT_LOG_DIR MUST fail closed during clean
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" LAB_DEFAULT_LOG_DIR="${FAKE_UPSTREAM}/evil-logs" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "$status" -eq 2 ]
  assert_valid_json "${output}" '.ok == false and .exit_code == 2'
}

@test "run-lab.sh --json validates --tail strictly and rejects sandbox --dest override" {
  for bad in "0" "-5" "abc" "9999"; do
    run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb" \
      "${LAB_ROOT}/harness/run-lab.sh" --json --tail "${bad}" help
    [ "$status" -eq 2 ]
    assert_valid_json "${output}" '.ok == false and .exit_code == 2'
  done

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-nodest" \
    "${LAB_ROOT}/harness/run-lab.sh" --json sandbox --dest "${TEST_TMP}/override"
  [ "$status" -eq 2 ]
  [ ! -e "${TEST_TMP}/override" ]
}

@test "run-lab.sh enforces full-depth SEC-01 on nested, special-bit, and symlink .env* and masks 0600 secrets" {
  install_docker_spy 0 0 0
  mkdir -p "${FAKE_UPSTREAM}/a/b/c/d/e"
  printf 'DEEP=1\n' > "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  chmod 0644 "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  # Sticky/setgid bit (1600) rejected by 07177 bitmask
  chmod 1600 "${FAKE_UPSTREAM}/a/b/c/d/e/.env"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-sec01" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  # Symlink .env -> fail closed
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
  assert_valid_json "${output}" '.ok == true and .status == "PASS"'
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
  [[ "$output" != *"\"log_path\":\"${sb}/"* ]]
  [ ! -e "${sb}/.logs" ]
  assert_valid_json "${output}" '.ok == false and .status == "FAIL" and .exit_code == 1'

  # OSC ANSI and ASCII control chars (\x08, \x0c) produce valid RFC 8259 JSON without raw control bytes
  install_docker_spy 1 0 1
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 1 ]
  assert_valid_json "${output}" '.ok == false and (.tail | contains("BAD_CTRL_LINE")) and (.tail | contains("evil-osc-title") | not)'

  # clean removes both sandbox and sentinel-tagged default logs cleanly
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "$status" -eq 0 ]
  [ ! -e "${sb}" ]
  [ ! -e "${DEFAULT_LOGS}" ]
}

@test "run-lab.sh enforces Rule Zero concurrency=1, flock serialization BEFORE sandbox/clean, safe LAB_LOCK_FILE, UID!=0, and @sha256 pin" {
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_MAX_CONCURRENT_CONTAINERS=2 "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_PYTHON_IMAGE="sinfallas/base-python-uv:latest" "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    QA_PYTHON_IMAGE="@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]

  # HIGH-1 regression: unsafe LAB_LOCK_FILE MUST fail closed without truncating/deleting target
  local precious="${FAKE_UPSTREAM}/precious.lock"
  printf 'KEEP_DATA\n' > "${precious}"
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" LAB_LOCK_FILE="${precious}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "$status" -eq 2 ]
  [ "$(cat "${precious}")" = "KEEP_DATA" ]

  # HIGH-1 regression: flock contention preserves active sandbox, never invokes docker, and blocks clean
  install_docker_spy 0 0 0
  local active_sb="${TEST_TMP}/sb-active"
  "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${active_sb}" --scenario 01-virgin-stateless-topology
  mkdir -p "${active_sb}/01-virgin-stateless-topology/work"
  printf 'ACTIVE_WORK\n' > "${active_sb}/01-virgin-stateless-topology/work/in-flight.txt"
  rm -f "${TEST_TMP}/docker-args.txt"

  exec 8>>"${LOCK_PATH}"
  flock -x 8
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${active_sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "$status" -eq 2 ]
  assert_valid_json "${output}" '.ok == false and .exit_code == 2'
  # Active sandbox MUST be untouched and docker MUST NOT have been invoked
  [ "$(cat "${active_sb}/01-virgin-stateless-topology/work/in-flight.txt")" = "ACTIVE_WORK" ]
  [ ! -e "${TEST_TMP}/docker-args.txt" ]

  # Contended clean MUST fail closed without deleting active sandbox or lock file
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${active_sb}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  exec 8>&-
  [ "$status" -eq 2 ]
  [ -f "${active_sb}/01-virgin-stateless-topology/work/in-flight.txt" ]
  [ -f "${LOCK_PATH}" ]

  # UID=0 refused fail-closed under Rule Zero
  id() {
    echo "0"
  }
  export -f id
  run env LAB_UPSTREAM_DIR="${FAKE_UPSTREAM}" SANDBOX_DIR="${TEST_TMP}/sb-rz" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  unset -f id
  [ "$status" -eq 2 ]
  assert_valid_json "${output}" '.ok == false and .exit_code == 2'
}
