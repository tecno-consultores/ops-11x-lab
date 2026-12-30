#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Zero-dependency Rule Zero Ground-Truth Lab runner (Dual-UX, UID-isolated sandbox, flock mutex, external 0700 host logs).
set -euo pipefail

SECONDS=0
SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="ops-11x-lab"
TARGET_REL="../ops-11x"

DOCKER_UID="$(id -u)"
DOCKER_GID="$(id -g)"
UPSTREAM_DIR="${LAB_UPSTREAM_DIR:-${LAB_ROOT}/${TARGET_REL}}"
SANDBOX_DIR="${SANDBOX_DIR:-/tmp/${LAB_NAME}-sandbox-${DOCKER_UID}}"
DEFAULT_LOG_DIR="${LAB_DEFAULT_LOG_DIR:-/tmp/${LAB_NAME}-logs-${DOCKER_UID}}"
LOCK_FILE="${LAB_LOCK_FILE:-/tmp/${LAB_NAME}-run-${DOCKER_UID}.lock}"
QA_PYTHON_IMAGE="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"

QUIET_MODE=0
JSON_MODE=0
TAIL_LINES=40
CUSTOM_LOG_DIR=""
TEMP_LOG_DIR=""

# shellcheck source=harness/_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

UPSTREAM_ABS="$(cd -P "${UPSTREAM_DIR}" 2>/dev/null && pwd || printf '%s' "${UPSTREAM_DIR}")"
SANDBOX_ABS=""
LOCK_FILE_ABS=""
declare -a VERIFIED_ENV_RELS=()
RULE_ZERO_VERIFIED=0

# shellcheck disable=SC2329
cleanup_temp_log_dir() {
  if [ -n "${TEMP_LOG_DIR}" ] && [ -d "${TEMP_LOG_DIR}" ] && [ ! -L "${TEMP_LOG_DIR}" ] && [ -O "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
  fi
}
trap cleanup_temp_log_dir EXIT

usage() {
  cat <<EOF
Usage: ./harness/run-lab.sh [global-options] <command> [options] [--json]

Global options (QA-AI-TOKEN-ECON-01):
  -q, --quiet            Pass-Quiet / Fail-Verbose mode
  --json                 Minified JSON on stdout (<=2KB PASS, <=8KB FAIL, 0 ANSI)
  --tail <N>             Trailing lines shown on failure in -q/--json mode (1..500, default: 40)
  --log-dir <dir>        Custom host log directory for -q/--json strictly outside lab, upstream & sandbox (mode 0700)

Commands:
  sandbox [--scenario <name>]   Copy immutable scenarios into disposable 0700 sandbox
  scenario <name>               Run a single scenario in ephemeral non-root Docker (:ro upstream)
  all                           Run all Ground-Truth scenarios sequentially
  clean                         Safely purge disposable sandbox & default host logs
  help                          Show this help message

Exit codes: 0=PASS | 1=FAIL | 2=CLI/Rule-Zero error
EOF
}

strip_ansi() {
  LC_ALL=C sed -E \
    -e $'s/\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)//g' \
    -e $'s/\x1b\\[[0-9;?]*[ -/]*[@-~]//g' \
    -e $'s/\x1b[@-Z\\\\-_]//g' |
    LC_ALL=C tr -d '\000-\010\013\014\016-\037\177'
}

json_escape() {
  local s
  s="$(printf '%s' "$1" | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177')"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

utf8_byte_len() {
  LC_ALL=C printf '%s' "$1" | wc -c | tr -d ' '
}

emit_error_json() {
  local rc="$1" cmd="$2" msg="$3"
  local esc_cmd esc_msg
  esc_cmd="$(json_escape "${cmd}")"
  esc_msg="$(json_escape "$(printf '%s' "${msg}" | strip_ansi | tr '\n' ' ' | LC_ALL=C head -c 400)")"
  printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s"}\n' \
    "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_msg}"
}

is_env_template_name() {
  case "$1" in
    *.example | *.sample | *.template) return 0 ;;
    *) return 1 ;;
  esac
}

# Collect all regular or symlink .env* files under UPSTREAM_ABS (full depth), skipping template examples.
scan_upstream_env_files() {
  local -n out_arr="$1"
  out_arr=()
  local entry base rel
  while IFS= read -r -d '' entry; do
    base="$(basename "${entry}")"
    if is_env_template_name "${base}"; then
      continue
    fi
    if [ -L "${entry}" ]; then
      echo "ERROR [SEC-01]: Upstream symlink secret file refused: '${entry}'" >&2
      return 2
    fi
    [ -f "${entry}" ] || continue
    rel="${entry#"${UPSTREAM_ABS}/"}"
    if [[ "${rel}" == *":"* ]] || [[ "${rel}" == *$'\n'* ]]; then
      echo "ERROR [SEC-01]: Unsafe character in upstream secret path: '${rel}'" >&2
      return 2
    fi
    out_arr+=("${rel}")
  done < <(
    find "${UPSTREAM_ABS}" \
      \( -name .git -o -name node_modules -o -name .venv -o -name __pycache__ \) -prune \
      -o \( -type f -o -type l \) -name '.env*' -print0 2>/dev/null
  )
}

assert_rule_zero() {
  if [ "${RULE_ZERO_VERIFIED}" -eq 1 ]; then
    return 0
  fi
  if [ "${DOCKER_UID}" -eq 0 ]; then
    echo "ERROR: Rule Zero forbids executing as root (UID 0)." >&2
    return 2
  fi
  if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
    echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
    return 2
  fi
  if ! [[ "${QA_PYTHON_IMAGE}" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$ ]]; then
    echo "ERROR: Container image must be pinned by @sha256:<64-hex> digest (got '${QA_PYTHON_IMAGE}')." >&2
    return 2
  fi
  if [ ! -d "${UPSTREAM_ABS}" ]; then
    echo "ERROR: Upstream sibling repo not found: ${UPSTREAM_ABS}" >&2
    return 1
  fi
  VERIFIED_ENV_RELS=()
  scan_upstream_env_files VERIFIED_ENV_RELS || return $?
  local rel envf mode
  for rel in "${VERIFIED_ENV_RELS[@]+"${VERIFIED_ENV_RELS[@]}"}"; do
    envf="${UPSTREAM_ABS}/${rel}"
    mode="$(stat -c '%a' "${envf}" 2>/dev/null || echo '777')"
    if ! [[ "${mode}" =~ ^[0-7]{1,4}$ ]] || (((8#${mode} & 07177) != 0)); then
      echo "ERROR [SEC-01]: Upstream secret file '${envf}' has insecure mode ${mode} (expected <=0600, no special bits)." >&2
      return 2
    fi
  done
  RULE_ZERO_VERIFIED=1
}

resolve_sandbox() {
  if [ -z "${SANDBOX_ABS}" ]; then
    resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" || return 2
  fi
}

resolve_lock_file() {
  if [ -z "${LOCK_FILE_ABS}" ]; then
    validate_lock_file_dest "${LOCK_FILE}" "${LAB_ROOT}" "${UPSTREAM_ABS}" LOCK_FILE_ABS || return 2
  fi
}

# Serialize sandbox mutation, container runs, and cleanup via non-blocking flock opened append-only (never O_TRUNC, never unlinked).
run_locked_command() {
  resolve_lock_file || return $?
  (
    umask 0077
    exec 9>>"${LOCK_FILE_ABS}"
    chmod 0600 "${LOCK_FILE_ABS}" 2>/dev/null || true
    if ! flock -n 9; then
      echo "ERROR: Rule Zero concurrency lock active (QA_MAX_CONCURRENT_CONTAINERS=1): '${LOCK_FILE_ABS}'." >&2
      exit 2
    fi
    case "$1" in
      sandbox) _do_sandbox ;;
      scenario) _do_scenario ;;
      all) _do_all ;;
      clean) _do_clean ;;
      *) exit 2 ;;
    esac
  )
}

run_verifier_locked() {
  local -a env_masks=()
  local rel
  for rel in "${VERIFIED_ENV_RELS[@]+"${VERIFIED_ENV_RELS[@]}"}"; do
    env_masks+=(-v "/dev/null:/upstream/${rel}:ro")
  done

  docker run --rm --restart=no --init --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true \
    --cap-drop=ALL \
    -u "${DOCKER_UID}:${DOCKER_GID}" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e NO_COLOR=1 \
    -e TERM=dumb \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e LAB_UPSTREAM_DIR=/upstream \
    -e LAB_SANDBOX_DIR=/sandbox \
    -e LAB_ROOT_DIR=/lab \
    -v "${UPSTREAM_ABS}:/upstream:ro" \
    -v "${LAB_ROOT}:/lab:ro" \
    -v "${SANDBOX_ABS}:/sandbox:rw" \
    "${env_masks[@]+"${env_masks[@]}"}" \
    -w /lab \
    "${QA_PYTHON_IMAGE}" \
    python3 /lab/harness/verify-lab.py "$@"
}

# Parse global options before or after command
POSITIONAL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -q | --quiet)
      QUIET_MODE=1
      shift
      ;;
    --json)
      JSON_MODE=1
      QUIET_MODE=1
      shift
      ;;
    --tail)
      [ "$#" -ge 2 ] || {
        [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "--tail requires value" || echo "ERROR: --tail requires a numeric value" >&2
        exit 2
      }
      TAIL_LINES="$2"
      shift 2
      ;;
    --log-dir)
      [ "$#" -ge 2 ] || {
        [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "--log-dir requires value" || echo "ERROR: --log-dir requires a directory path" >&2
        exit 2
      }
      CUSTOM_LOG_DIR="$2"
      shift 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if ! [[ "${TAIL_LINES}" =~ ^[1-9][0-9]*$ ]] || [ "${TAIL_LINES}" -gt 500 ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    emit_error_json 2 "cli" "Invalid --tail value (expected integer 1..500)"
  else
    echo "ERROR: Invalid --tail value '${TAIL_LINES}' (expected integer 1..500)." >&2
  fi
  exit 2
fi

CMD="${POSITIONAL[0]:-help}"
CMD_ARGS=("${POSITIONAL[@]:1}")

# Validate CMD against strict allowlist BEFORE any log path construction (prevents LOG_FILE traversal)
case "${CMD}" in
  sandbox | scenario | all | clean | help | -h | --help) ;;
  *)
    if [ "${JSON_MODE}" -eq 1 ]; then
      emit_error_json 2 "cli" "Unknown command"
    else
      echo "ERROR: Unknown command '${CMD}'." >&2
    fi
    exit 2
    ;;
esac

LOG_DIR=""
if [ -n "${CUSTOM_LOG_DIR}" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    if ! validate_log_dir_dest "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" LOG_DIR 2>/dev/null; then
      emit_error_json 2 "${CMD}" "Refused unsafe --log-dir path"
      exit 2
    fi
    if resolve_sandbox 2>/dev/null && ! assert_disjoint_paths "${LOG_DIR}" "${SANDBOX_ABS}" "log directory" "sandbox destination" 2>/dev/null; then
      emit_error_json 2 "${CMD}" "Refused --log-dir overlapping sandbox"
      exit 2
    fi
  else
    validate_log_dir_dest "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" LOG_DIR || exit 2
    if resolve_sandbox 2>/dev/null; then
      assert_disjoint_paths "${LOG_DIR}" "${SANDBOX_ABS}" "log directory" "sandbox destination" || exit 2
    fi
  fi
fi

clean_default_logs() {
  local clean_log_dir=""
  if ! validate_log_dir_dest "${DEFAULT_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" clean_log_dir; then
    echo "ERROR: Refusing unsafe default log directory during clean: '${DEFAULT_LOG_DIR}'" >&2
    return 2
  fi
  if verify_lab_sentinel "${clean_log_dir}" "${LOG_DIR_SENTINEL}"; then
    rm -rf -- "${clean_log_dir}"
  fi
  return 0
}

_do_sandbox() {
  if [ "${#CMD_ARGS[@]}" -eq 0 ]; then
    "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}"
  else
    "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[1]}"
  fi
}

_do_scenario() {
  "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[0]}" || return $?
  run_verifier_locked --scenario "${CMD_ARGS[0]}"
}

_do_all() {
  "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" || return $?
  run_verifier_locked --all
}

_do_clean() {
  "${SCRIPT_DIR}/clean-sandbox.sh" --dest "${SANDBOX_ABS}" || return $?
  clean_default_logs
}

dispatch() {
  case "${CMD}" in
    sandbox)
      resolve_sandbox || return $?
      if [ "${#CMD_ARGS[@]}" -ne 0 ] && ! { [ "${#CMD_ARGS[@]}" -eq 2 ] && [ "${CMD_ARGS[0]}" = "--scenario" ]; }; then
        echo "ERROR: sandbox accepts only optional '--scenario <name>'" >&2
        return 2
      fi
      run_locked_command sandbox
      ;;
    scenario)
      [ "${#CMD_ARGS[@]}" -eq 1 ] || {
        echo "ERROR: scenario requires exactly 1 scenario name" >&2
        return 2
      }
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      run_locked_command scenario
      ;;
    all)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || {
        echo "ERROR: all accepts no extra arguments" >&2
        return 2
      }
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      run_locked_command all
      ;;
    clean)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || {
        echo "ERROR: clean accepts no extra arguments" >&2
        return 2
      }
      resolve_sandbox || return $?
      run_locked_command clean
      ;;
  esac
}

if [ "${CMD}" = "help" ] || [ "${CMD}" = "-h" ] || [ "${CMD}" = "--help" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"help","exit_code":0,"commands":["sandbox","scenario","all","clean","help"]}\n' "${LAB_NAME}"
    exit 0
  fi
  usage
  exit 0
fi

if [ "${QUIET_MODE}" -eq 0 ]; then
  dispatch
  exit $?
fi

if [ -n "${CUSTOM_LOG_DIR}" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    ensure_secure_dir "${LOG_DIR}" "log directory" 2>/dev/null || {
      emit_error_json 2 "${CMD}" "Unable to secure --log-dir"
      exit 2
    }
  else
    ensure_secure_dir "${LOG_DIR}" "log directory" || exit 2
  fi
elif [ "${CMD}" = "clean" ]; then
  TEMP_LOG_DIR="$(mktemp -d "/tmp/${LAB_NAME}-clean.XXXXXX")"
  chmod 0700 "${TEMP_LOG_DIR}"
  LOG_DIR="${TEMP_LOG_DIR}"
else
  # Store default host logs strictly outside SANDBOX_ABS so container cannot mutate host logs.
  if [ "${JSON_MODE}" -eq 1 ]; then
    validate_log_dir_dest "${DEFAULT_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" LOG_DIR 2>/dev/null || {
      emit_error_json 2 "${CMD}" "Refused unsafe default log directory"
      exit 2
    }
    if resolve_sandbox 2>/dev/null && ! assert_disjoint_paths "${LOG_DIR}" "${SANDBOX_ABS}" "default log directory" "sandbox destination" 2>/dev/null; then
      emit_error_json 2 "${CMD}" "Refused log directory overlapping sandbox"
      exit 2
    fi
    ensure_secure_dir "${LOG_DIR}" "default log directory" "${LOG_DIR_SENTINEL}" 2>/dev/null || {
      emit_error_json 2 "${CMD}" "Unable to secure log directory"
      exit 2
    }
  else
    validate_log_dir_dest "${DEFAULT_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" LOG_DIR || exit 2
    if resolve_sandbox 2>/dev/null; then
      assert_disjoint_paths "${LOG_DIR}" "${SANDBOX_ABS}" "default log directory" "sandbox destination" || exit 2
    fi
    ensure_secure_dir "${LOG_DIR}" "default log directory" "${LOG_DIR_SENTINEL}" || exit 2
  fi
fi

LOG_FILE="${LOG_DIR}/${CMD}-$(date -u +'%Y%m%dT%H%M%SZ')-$$.log"
(umask 0077 && : >"${LOG_FILE}")
set +e
(
  set -euo pipefail
  NO_COLOR=1 TERM=dumb COMPOSE_ANSI=never dispatch
) >"${LOG_FILE}" 2>&1
RUN_RC=$?
set -e
chmod 0600 "${LOG_FILE}" 2>/dev/null || true

if [ "${RUN_RC}" -eq 0 ]; then
  RAW_SUMMARY="$(grep -E 'LAB_SUMMARY:|Cleaned sandbox|Sandbox already clean|Spawned ' "${LOG_FILE}" | tail -n 1 | strip_ansi || true)"
  [ -n "${RAW_SUMMARY}" ] || RAW_SUMMARY="${CMD} completed successfully"
  if [ -n "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
    TEMP_LOG_DIR=""
    LOG_FILE=""
  fi
  if [ "${JSON_MODE}" -eq 1 ]; then
    ESC_CMD="$(json_escape "${CMD}")"
    ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | LC_ALL=C head -c 240)")"
    if [ -n "${LOG_FILE}" ]; then
      ESC_LOG="$(json_escape "${LOG_FILE}")"
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s","log_path":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}" "${ESC_LOG}")"
      if [ "$(utf8_byte_len "${PAYLOAD}")" -gt 2040 ]; then
        ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | LC_ALL=C head -c 120)")"
        PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"}' \
          "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}")"
      fi
      printf '%s\n' "${PAYLOAD}"
    else
      printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"}\n' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}"
    fi
  else
    printf 'PASS %-16s (%ds) %s\n' "${CMD}" "${SECONDS}" "${RAW_SUMMARY}"
  fi
  exit 0
fi

RAW_TAIL="$(tail -n "${TAIL_LINES}" "${LOG_FILE}" | strip_ansi | LC_ALL=C tail -c 4096)"
if [ -n "${TEMP_LOG_DIR}" ]; then
  rm -rf -- "${TEMP_LOG_DIR}"
  TEMP_LOG_DIR=""
  LOG_FILE=""
fi
if [ "${JSON_MODE}" -eq 1 ]; then
  ESC_CMD="$(json_escape "${CMD}")"
  ESC_LOG="$(json_escape "${LOG_FILE}")"
  TAIL_BUDGET=4096
  while true; do
    BOUNDED_TAIL="$(printf '%s' "${RAW_TAIL}" | LC_ALL=C tail -c "${TAIL_BUDGET}")"
    ESC_TAIL="$(json_escape "${BOUNDED_TAIL}")"
    if [ -n "${LOG_FILE}" ]; then
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_LOG}" "${ESC_TAIL}")"
    else
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","tail":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_TAIL}")"
    fi
    if [ "$(utf8_byte_len "${PAYLOAD}")" -le 8191 ] || [ "${TAIL_BUDGET}" -le 128 ]; then
      if [ "$(utf8_byte_len "${PAYLOAD}")" -gt 8191 ]; then
        PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","tail":"%s"}' \
          "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_TAIL}")"
      fi
      printf '%s\n' "${PAYLOAD}"
      break
    fi
    TAIL_BUDGET=$((TAIL_BUDGET / 2))
  done
else
  if [ -n "${LOG_FILE}" ]; then
    printf 'FAIL %-16s (exit=%d, duration=%ds, log=%s)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "${LOG_FILE}" "${RAW_TAIL}" >&2
  else
    printf 'FAIL %-16s (exit=%d, duration=%ds)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "${RAW_TAIL}" >&2
  fi
fi
exit "${RUN_RC}"
