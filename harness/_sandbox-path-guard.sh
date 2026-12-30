#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Shared path containment, ownership, sentinel, lock-path, and anti-symlink guards for QA-11X Ground-Truth Lab.

# shellcheck disable=SC2034
SANDBOX_SENTINEL=".ops-11x-lab-sandbox"
# shellcheck disable=SC2034
LOG_DIR_SENTINEL=".ops-11x-lab-logs"

_has_unsafe_path_syntax() {
  local raw="$1"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *$'\r'* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]] || [[ "${raw}" == *":"* ]]; then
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

# Usage: verify_lab_sentinel <dir> <sentinel_name>
verify_lab_sentinel() {
  local target="$1"
  local sentinel="$2"
  local spath="${target}/${sentinel}"
  [ -d "${target}" ] && [ ! -L "${target}" ] && [ -O "${target}" ] || return 1
  [ -f "${spath}" ] && [ ! -L "${spath}" ] && [ -O "${spath}" ] || return 1
  grep -Fqx 'lab=ops-11x-lab' "${spath}" 2>/dev/null
}

# Usage: assert_disjoint_paths <path_a> <path_b> <label_a> <label_b>
assert_disjoint_paths() {
  local a b la lb
  a="$(_normalize_abs_path "$1")"
  b="$(_normalize_abs_path "$2")"
  la="$3"
  lb="$4"
  if [ "${a}" = "${b}" ] || [[ "${a}" == "${b}/"* ]] || [[ "${b}" == "${a}/"* ]]; then
    echo "ERROR: ${la} ('${a}') must not overlap ${lb} ('${b}')" >&2
    return 1
  fi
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

  if [ -d "${target}" ]; then
    if [ ! -O "${target}" ]; then
      echo "ERROR: ${label} must be owned by current user: '${target}'" >&2
      return 1
    fi
    # Anti-sentinel-hijack: fail closed if pre-existing dir is unreadable or non-empty without valid sentinel
    if [ -n "${sentinel}" ] && ! verify_lab_sentinel "${target}" "${sentinel}"; then
      local entries
      if ! entries="$(ls -A "${target}" 2>/dev/null)"; then
        echo "ERROR: Refusing unreadable pre-existing ${label}: '${target}'" >&2
        return 1
      fi
      if [ -n "${entries}" ]; then
        echo "ERROR: Refusing to plant sentinel in pre-existing non-empty ${label}: '${target}'" >&2
        return 1
      fi
    fi
  else
    (umask 0077 && mkdir -p -- "${target}") || return 1
  fi

  if [ ! -d "${target}" ] || [ -L "${target}" ] || [ ! -O "${target}" ]; then
    echo "ERROR: ${label} must be an owned non-symlink directory: '${target}'" >&2
    return 1
  fi
  chmod 0700 "${target}" || return 1

  if [ -n "${sentinel}" ]; then
    local spath="${target}/${sentinel}"
    if [ -e "${spath}" ] || [ -L "${spath}" ]; then
      if [ -L "${spath}" ] || [ ! -f "${spath}" ] || [ ! -O "${spath}" ]; then
        echo "ERROR: Refusing unsafe sentinel path '${spath}'" >&2
        return 1
      fi
    fi
    (umask 0077 && printf 'lab=ops-11x-lab\nuid=%s\n' "$(id -u)" >"${spath}") || return 1
    chmod 0600 "${spath}" || return 1
  fi
  return 0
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
  canon_tmp="$(cd -P /tmp && pwd)" || return 1
  canon_lab="$(cd -P "${lab_root}" && pwd)" || return 1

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
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ] && [ ! -L "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ "${probe}" != "${canon_base}" ] && [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  if [ ! -d "${probe}" ]; then
    echo "ERROR: Refusing non-directory ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_existing
  canon_existing="$(cd -P "${probe}" && pwd)" || return 1
  [ -n "${canon_existing}" ] || return 1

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
  canon_tmp="$(cd -P /tmp && pwd)" || return 1
  canon_lab="$(cd -P "${lab_root}" && pwd)" || return 1
  if [ -d "${upstream_abs}" ]; then
    canon_up="$(cd -P "${upstream_abs}" && pwd)" || return 1
  else
    canon_up="$(_normalize_abs_path "${upstream_abs}")"
  fi

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local walk_base="/" walk_rel="${norm#/}"
  if [[ "${norm}" == /tmp/* ]]; then
    walk_base="${canon_tmp}"
    walk_rel="${norm#/tmp/}"
    norm="${canon_tmp}/${walk_rel}"
  elif [[ "${norm}" == "${canon_tmp}/"* ]]; then
    walk_base="${canon_tmp}"
    walk_rel="${norm#"${canon_tmp}/"}"
  fi

  _check_no_symlink_segments "${walk_base}" "${walk_rel}" "${label}" "${raw}" || return 1

  if [ -e "${norm}" ] && [ ! -d "${norm}" ]; then
    echo "ERROR: Refusing non-directory ${label}: '${norm}'" >&2
    return 1
  fi

  local probe="${norm}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ] && [ ! -L "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  if [ ! -d "${probe}" ]; then
    echo "ERROR: Refusing non-directory ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_existing
  canon_existing="$(cd -P "${probe}" && pwd)" || return 1
  [ -n "${canon_existing}" ] || return 1

  local suffix="${norm#"${probe}"}"
  local resolved="${canon_existing}${suffix}"
  resolved="$(_normalize_abs_path "${resolved}")"
  if [ -n "${suffix#/}" ]; then
    _check_no_symlink_segments "${canon_existing}" "${suffix#/}" "${label}" "${raw}" || return 1
  fi

  assert_disjoint_paths "${resolved}" "${canon_lab}" "${label}" "lab repo" || return 1
  assert_disjoint_paths "${norm}" "${lab_root}" "${label}" "lab repo" || return 1
  if [ -n "${canon_up}" ]; then
    assert_disjoint_paths "${resolved}" "${canon_up}" "${label}" "upstream repo" || return 1
    assert_disjoint_paths "${norm}" "${upstream_abs}" "${label}" "upstream repo" || return 1
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}

# Usage: validate_lock_file_dest <raw_path> <lab_root> <upstream_abs> <out_var>
# Enforces Zero-Footprint: lock file must live strictly under /tmp/, outside both repos, with no symlink ancestors/leaf.
validate_lock_file_dest() {
  local raw="$1"
  local lab_root="$2"
  local upstream_abs="$3"
  local out_var="$4"
  local label="lock file"

  if _has_unsafe_path_syntax "${raw}"; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm
  norm="$(_normalize_abs_path "${raw}")"
  local canon_tmp canon_lab canon_up=""
  canon_tmp="$(cd -P /tmp && pwd)" || return 1
  canon_lab="$(cd -P "${lab_root}" && pwd)" || return 1
  if [ -d "${upstream_abs}" ]; then
    canon_up="$(cd -P "${upstream_abs}" && pwd)" || return 1
  else
    canon_up="$(_normalize_abs_path "${upstream_abs}")"
  fi

  local rel_tail=""
  if [[ "${norm}" == /tmp/* ]]; then
    rel_tail="${norm#/tmp/}"
  elif [[ "${norm}" == "${canon_tmp}/"* ]]; then
    rel_tail="${norm#"${canon_tmp}/"}"
  else
    echo "ERROR: ${label} must live under /tmp/: '${norm}'" >&2
    return 1
  fi

  if [ -z "${rel_tail}" ] || [[ "${rel_tail}" != *.lock ]]; then
    echo "ERROR: ${label} must end with '.lock' under /tmp/: '${raw}'" >&2
    return 1
  fi

  _check_no_symlink_segments "${canon_tmp}" "${rel_tail}" "${label}" "${raw}" || return 1

  local resolved="${canon_tmp}/${rel_tail}"
  local parent="${resolved%/*}"
  if [ ! -d "${parent}" ] || [ -L "${parent}" ]; then
    echo "ERROR: Parent directory of ${label} must be an existing non-symlink directory: '${parent}'" >&2
    return 1
  fi
  local canon_parent
  canon_parent="$(cd -P "${parent}" && pwd)" || return 1
  if [ "${canon_parent}" != "${canon_tmp}" ] && [[ "${canon_parent}" != "${canon_tmp}/"* ]]; then
    echo "ERROR: Resolved ${label} escapes ${canon_tmp}: '${canon_parent}'" >&2
    return 1
  fi
  if [ -e "${resolved}" ] || [ -L "${resolved}" ]; then
    if [ -L "${resolved}" ] || [ ! -f "${resolved}" ] || [ ! -O "${resolved}" ]; then
      echo "ERROR: Existing ${label} must be an owned regular non-symlink file: '${resolved}'" >&2
      return 1
    fi
  fi

  assert_disjoint_paths "${resolved}" "${canon_lab}" "${label}" "lab repo" || return 1
  if [ -n "${canon_up}" ]; then
    assert_disjoint_paths "${resolved}" "${canon_up}" "${label}" "upstream repo" || return 1
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}
