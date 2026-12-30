#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Shared path containment, ownership, sentinel, and anti-symlink guards for QA-11X Ground-Truth Lab.

# shellcheck disable=SC2034
SANDBOX_SENTINEL=".ops-11x-lab-sandbox"
# shellcheck disable=SC2034
LOG_DIR_SENTINEL=".ops-11x-lab-logs"

_has_unsafe_path_syntax() {
  local raw="$1"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *$'\r'* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    return 0
  fi
  if [[ "${raw}" =~ [[:cntrl:]] ]]; then
    return 0
  fi
  return 1
}

_normalize_abs_path() {
  local norm="$1"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done
  printf '%s' "${norm}"
}

_check_no_symlink_segments() {
  local base="$1"
  local rel_tail="$2"
  local label="$3"
  local raw="$4"

  local -a segments=()
  IFS='/' read -r -a segments <<<"${rel_tail}"
  local cur="${base}"
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
      return 1
    fi
    if [ "${cur}" = "/" ]; then
      cur="/${seg}"
    else
      cur="${cur}/${seg}"
    fi
    if [ -L "${cur}" ]; then
      echo "ERROR: Refusing symlink segment '${cur}' in ${label}: '${raw}'" >&2
      return 1
    fi
  done
  return 0
}

# Usage: ensure_secure_dir <path> <label> [sentinel_name]
ensure_secure_dir() {
  local target="$1"
  local label="$2"
  local sentinel="${3:-}"

  if [ -L "${target}" ]; then
    echo "ERROR: Refusing symlink ${label}: '${target}'" >&2
    return 1
  fi
  if [ -e "${target}" ] && [ ! -d "${target}" ]; then
    echo "ERROR: Refusing non-directory ${label}: '${target}'" >&2
    return 1
  fi
  if [ ! -d "${target}" ]; then
    (umask 0077 && mkdir -p -- "${target}")
  fi
  if [ ! -d "${target}" ] || [ -L "${target}" ] || [ ! -O "${target}" ]; then
    echo "ERROR: ${label} must be an owned non-symlink directory: '${target}'" >&2
    return 1
  fi
  chmod 0700 "${target}"
  if [ -n "${sentinel}" ]; then
    local spath="${target}/${sentinel}"
    if [ -L "${spath}" ]; then
      echo "ERROR: Refusing symlink sentinel '${spath}'" >&2
      return 1
    fi
    (umask 0077 && printf 'lab=ops-11x-lab\nuid=%s\n' "$(id -u)" >"${spath}")
    chmod 0600 "${spath}"
  fi
}

# Usage: resolve_and_validate_sandbox_dest <raw_path> <lab_root> <out_var> [label]
resolve_and_validate_sandbox_dest() {
  local raw="$1"
  local lab_root="$2"
  local out_var="$3"
  local label="${4:-sandbox destination}"

  if _has_unsafe_path_syntax "${raw}"; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm
  norm="$(_normalize_abs_path "${raw}")"

  local canon_tmp canon_lab
  canon_tmp="$(cd -P /tmp && pwd)"
  canon_lab="$(cd -P "${lab_root}" && pwd)"

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ] || [ "${norm}" = "${lab_root}" ] || [ "${norm}" = "${canon_lab}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_base="" rel_tail="" allow_kind=""
  if [[ "${norm}" == /tmp/* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#/tmp/}"
    allow_kind="tmp"
  elif [[ "${norm}" == "${canon_tmp}/"* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#"${canon_tmp}/"}"
    allow_kind="tmp"
  elif [ "${norm}" = "${lab_root}/.sandbox" ] || [[ "${norm}" == "${lab_root}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${lab_root}/"}"
    allow_kind="lab_sandbox"
  elif [ "${norm}" = "${canon_lab}/.sandbox" ] || [[ "${norm}" == "${canon_lab}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${canon_lab}/"}"
    allow_kind="lab_sandbox"
  else
    echo "ERROR: ${label} must live under /tmp/ or ${lab_root}/.sandbox: '${norm}'" >&2
    return 1
  fi

  if [ -z "${rel_tail}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  _check_no_symlink_segments "${canon_base}" "${rel_tail}" "${label}" "${raw}" || return 1

  local resolved="${canon_base}/${rel_tail}"
  if [ -e "${resolved}" ] && [ ! -d "${resolved}" ]; then
    echo "ERROR: Refusing non-directory ${label}: '${resolved}'" >&2
    return 1
  fi

  local probe="${resolved}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ "${probe}" != "${canon_base}" ] && [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  local dir_to_resolve="${probe}"
  if [ ! -d "${dir_to_resolve}" ]; then
    dir_to_resolve="${dir_to_resolve%/*}"
    [ -n "${dir_to_resolve}" ] || dir_to_resolve="/"
  fi

  local canon_existing
  canon_existing="$(cd -P "${dir_to_resolve}" && pwd)"
  if [ "${allow_kind}" = "tmp" ]; then
    if [ "${canon_existing}" != "${canon_tmp}" ] && [[ "${canon_existing}" != "${canon_tmp}/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_tmp}: '${canon_existing}'" >&2
      return 1
    fi
  else
    if [ "${canon_existing}" != "${canon_lab}" ] && [ "${canon_existing}" != "${canon_lab}/.sandbox" ] && [[ "${canon_existing}" != "${canon_lab}/.sandbox/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_lab}/.sandbox: '${canon_existing}'" >&2
      return 1
    fi
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}

# Usage: validate_log_dir_dest <raw_path> <lab_root> <upstream_abs> <out_var>
validate_log_dir_dest() {
  local raw="$1"
  local lab_root="$2"
  local upstream_abs="$3"
  local out_var="$4"
  local label="log directory"

  if _has_unsafe_path_syntax "${raw}"; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm
  norm="$(_normalize_abs_path "${raw}")"

  local canon_tmp canon_lab canon_up=""
  canon_tmp="$(cd -P /tmp && pwd)"
  canon_lab="$(cd -P "${lab_root}" && pwd)"
  if [ -d "${upstream_abs}" ]; then
    canon_up="$(cd -P "${upstream_abs}" && pwd)"
  else
    canon_up="$(_normalize_abs_path "${upstream_abs}")"
  fi

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  # Check every path component for symlinks starting from /
  local rel_from_root="${norm#/}"
  _check_no_symlink_segments "/" "${rel_from_root}" "${label}" "${raw}" || return 1

  if [ -e "${norm}" ] && [ ! -d "${norm}" ]; then
    echo "ERROR: Refusing non-directory ${label}: '${norm}'" >&2
    return 1
  fi

  local probe="${norm}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  local canon_existing
  canon_existing="$(cd -P "${probe}" && pwd)"
  local suffix="${norm#"${probe}"}"
  local resolved="${canon_existing}${suffix}"
  resolved="$(_normalize_abs_path "${resolved}")"

  # Enforce Zero-Footprint: strictly outside lab_root and upstream_abs
  if [ "${resolved}" = "${canon_lab}" ] || [[ "${resolved}" == "${canon_lab}/"* ]] || [ "${norm}" = "${lab_root}" ] || [[ "${norm}" == "${lab_root}/"* ]]; then
    echo "ERROR: ${label} must be outside lab repo '${canon_lab}': '${raw}'" >&2
    return 1
  fi
  if [ -n "${canon_up}" ] && { [ "${resolved}" = "${canon_up}" ] || [[ "${resolved}" == "${canon_up}/"* ]] || [ "${norm}" = "${upstream_abs}" ] || [[ "${norm}" == "${upstream_abs}/"* ]]; }; then
    echo "ERROR: ${label} must be outside upstream repo '${canon_up}': '${raw}'" >&2
    return 1
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}
