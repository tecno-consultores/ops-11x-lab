#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Safely purges the disposable UID-namespaced Ground-Truth Lab sandbox directory after sentinel & ownership checks.
set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="ops-11x-lab"
DEST="/tmp/${LAB_NAME}-sandbox-$(id -u)"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dest)
      [ "$#" -ge 2 ] || {
        echo "ERROR: --dest requires a path argument" >&2; exit 2
      }
      DEST="$2"
      shift 2
      ;;
    -h | --help)
      echo "Usage: clean-sandbox.sh [--dest <path>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

# shellcheck source=harness/_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

NORM_DEST=""
resolve_and_validate_sandbox_dest "${DEST}" "${LAB_ROOT}" NORM_DEST "clean destination" || exit 2

if [ -e "${NORM_DEST}" ] || [ -L "${NORM_DEST}" ]; then
  if [ -L "${NORM_DEST}" ] || [ ! -d "${NORM_DEST}" ] || [ ! -O "${NORM_DEST}" ]; then
    echo "ERROR: Refusing to clean non-owned or non-directory path: '${NORM_DEST}'" >&2
    exit 2
  fi
  if [ ! -f "${NORM_DEST}/${SANDBOX_SENTINEL}" ] || [ -L "${NORM_DEST}/${SANDBOX_SENTINEL}" ]; then
    echo "ERROR: Refusing to clean directory without lab sentinel '${SANDBOX_SENTINEL}': '${NORM_DEST}'" >&2
    exit 2
  fi
  rm -rf -- "${NORM_DEST}"
  echo "Cleaned sandbox: ${NORM_DEST}"
else
  echo "Sandbox already clean: ${NORM_DEST}"
fi
