#!/bin/bash
#
# Shared constants and utility functions for Kernel Dashboard build scripts.
# Sourced by scripts/*.sh.

if [[ -n "${_DASHBOARD_COMMON_SH_LOADED:-}" ]]; then
  return 0
fi
readonly _DASHBOARD_COMMON_SH_LOADED=1

SCRIPTS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd -- "${SCRIPTS_DIR}/.." && pwd)"
readonly SCRIPTS_DIR
readonly REPO_ROOT

if [[ -z "${WORKSPACE_DIR:-}" ]]; then
  if [[ -d "${HOME}/kernel_codeql_workspace" ]]; then
    WORKSPACE_DIR="${HOME}/kernel_codeql_workspace"
  else
    WORKSPACE_DIR="${REPO_ROOT}/kernel_codeql_workspace"
  fi
fi
export WORKSPACE_DIR

readonly CODEQL_DIR="${WORKSPACE_DIR}/codeql-home"

# The 16 CodeQL query stems corresponding to the 17 CodeQL dashboard tables,
# ordered from fastest foundational queries to heaviest global queries for
# fail-fast validation. All 16 queries decode to CSV.
readonly DASHBOARD_QUERY_STEMS=(
  "functions"
  "structs"
  "kernel-configs-needed"
  "ops_edges"
  "async-edges"
  "allocs"
  "allocations"
  "field-acces-type"
  "macro-locations"
  "macro-invocations"
  "syscall-node-pairs"
  "syscall-node-locs"
  "entry-node-pairs"
  "condition-graph-direct"
  "condition-graph-all"
  "all-calls"
)

#######################################
# Prints a formatted error message to stderr.
# Arguments:
#   Error message strings.
# Outputs:
#   Writes error message to stderr.
#######################################
err() {
  echo "[!] Error: $*" >&2
}

#######################################
# Prints a formatted warning message to stderr.
# Arguments:
#   Warning message strings.
# Outputs:
#   Writes warning message to stderr.
#######################################
warn() {
  echo "[!] Warning: $*" >&2
}

#######################################
# Prints a formatted duration string (e.g., "1h 05m 12s (3912s)").
# Arguments:
#   $1 - Duration in seconds.
# Outputs:
#   Writes formatted duration to stdout.
#######################################
fmt_duration() {
  local total_seconds="${1:-0}"
  local hours=$((total_seconds / 3600))
  local minutes=$(((total_seconds % 3600) / 60))
  local seconds=$((total_seconds % 60))

  if ((hours > 0)); then
    printf "%dh %02dm %02ds (%ds)" \
      "${hours}" "${minutes}" "${seconds}" "${total_seconds}"
  else
    printf "%dm %02ds (%ds)" "${minutes}" "${seconds}" "${total_seconds}"
  fi
}

#######################################
# Computes default CodeQL RAM budget in MB (CODEQL_RAM or 80% of MemTotal).
# Globals:
#   CODEQL_RAM
# Outputs:
#   Writes RAM limit in MB to stdout.
#######################################
default_codeql_ram_mb() {
  if [[ -n "${CODEQL_RAM:-}" ]]; then
    echo "${CODEQL_RAM}"
    return 0
  fi
  local total_mem_mb
  total_mem_mb="$(
    awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null \
      || echo 16384
  )"
  local ram_mb=$((total_mem_mb * 80 / 100))
  if ((ram_mb < 8192)); then
    ram_mb=8192
  fi
  echo "${ram_mb}"
}

#######################################
# Resolves the CodeQL CLI executable into CODEQL_BIN and adds it to PATH.
# Globals:
#   CODEQL_BIN
#   CODEQL_DIR
#   PATH
# Returns:
#   0 if codeql is found, exits with 1 otherwise.
#######################################
resolve_codeql_bin() {
  if [[ -n "${CODEQL_BIN:-}" ]]; then
    if [[ ! -x "${CODEQL_BIN}" ]]; then
      err "Specified CODEQL_BIN is not executable: ${CODEQL_BIN}"
      exit 1
    fi
    local codeql_bin_dir
    codeql_bin_dir="$(dirname "${CODEQL_BIN}")"
    export CODEQL_BIN
    export PATH="${codeql_bin_dir}:${PATH}"
    return 0
  fi

  if command -v codeql &>/dev/null; then
    CODEQL_BIN="$(command -v codeql)"
    export CODEQL_BIN
    return 0
  fi

  if [[ -x "${CODEQL_DIR}/codeql/codeql" ]]; then
    CODEQL_BIN="${CODEQL_DIR}/codeql/codeql"
    export CODEQL_BIN
    export PATH="${CODEQL_DIR}/codeql:${PATH}"
    return 0
  fi

  err "'codeql' CLI binary not found in PATH or ${CODEQL_DIR}/codeql."
  err "Install the CodeQL CLI or pass --codeql-bin / set CODEQL_BIN."
  exit 1
}

#######################################
# Backwards-compatible wrapper ensuring CODEQL_BIN is resolved and on PATH.
# Globals:
#   CODEQL_BIN
#   CODEQL_DIR
#   PATH
# Returns:
#   0 if codeql is found, exits with 1 otherwise.
#######################################
ensure_codeql_in_path() {
  resolve_codeql_bin
}

#######################################
# Checks whether the resolved CodeQL CLI is at least as new as the target
# database's cliVersion. When AUTO_UPGRADE_CODEQL=1 (or $2 == 1), downloads
# the matching release into CODEQL_DIR and refreshes qlpack lockfiles;
# otherwise emits a warning without performing network downloads or mutating
# repository lockfiles.
# Globals:
#   AUTO_UPGRADE_CODEQL
#   CODEQL_BIN
#   CODEQL_DIR
#   PATH
#   REPO_ROOT
#   WORKSPACE_DIR
# Arguments:
#   $1 - Path to the CodeQL database directory.
#   $2 - Optional auto-upgrade flag (1 to download/upgrade, 0 to warn only).
#######################################
ensure_codeql_compatible_with_db() {
  local db_dir="$1"
  local auto_upgrade="${2:-${AUTO_UPGRADE_CODEQL:-0}}"
  local db_yml="${db_dir}/codeql-database.yml"
  resolve_codeql_bin
  if [[ ! -f "${db_yml}" ]]; then
    return 0
  fi

  local db_ver local_ver newest
  db_ver="$(awk '/cliVersion:/ {print $2; exit}' "${db_yml}" | tr -d '"\r')"
  local_ver="$(
    "${CODEQL_BIN}" version --format=terse 2>/dev/null || echo "0.0.0"
  )"
  if [[ -z "${db_ver}" || "${db_ver}" == "${local_ver}" ]]; then
    return 0
  fi

  newest="$(
    printf '%s\n%s\n' "${local_ver}" "${db_ver}" | sort -V | tail -n 1
  )"
  if [[ "${newest}" != "${db_ver}" ]]; then
    return 0
  fi

  if ((!auto_upgrade)); then
    warn "CodeQL DB uses CLI ${db_ver}, but local CLI is ${local_ver}."
    echo "    Upgrade CodeQL CLI, pass --codeql-bin <path>," >&2
    echo "    or pass --auto-upgrade-codeql." >&2
    return 0
  fi

  echo "[*] CodeQL DB uses CLI ${db_ver} (local is ${local_ver});"
  echo "    upgrading ${CODEQL_DIR}..."
  local base_url="https://github.com/github/codeql-cli-binaries/releases"
  local zip_tmp="${WORKSPACE_DIR}/codeql-linux64-${db_ver}.zip"
  local stage_dir="${CODEQL_DIR}.new"
  rm -rf "${stage_dir}" "${zip_tmp}"
  mkdir -p "${stage_dir}"
  if ! wget -qO "${zip_tmp}" \
      "${base_url}/download/v${db_ver}/codeql-linux64.zip"; then
    wget -qO "${zip_tmp}" \
      "${base_url}/latest/download/codeql-linux64.zip"
  fi
  unzip -q "${zip_tmp}" -d "${stage_dir}"
  rm -f "${zip_tmp}"
  rm -rf "${CODEQL_DIR}"
  mv "${stage_dir}" "${CODEQL_DIR}"
  CODEQL_BIN="${CODEQL_DIR}/codeql/codeql"
  export CODEQL_BIN
  export PATH="${CODEQL_DIR}/codeql:${PATH}"
  echo "    Upgraded CodeQL CLI to: $("${CODEQL_BIN}" --version | head -n 1)"

  local pack_dir
  for pack_dir in "${REPO_ROOT}/codeql_db_test" "${REPO_ROOT}/queries"; do
    if [[ -f "${pack_dir}/qlpack.yml" ]]; then
      echo "    Upgrading CodeQL packs in ${pack_dir}..."
      (cd "${pack_dir}" && "${CODEQL_BIN}" pack upgrade)
    fi
  done
}

#######################################
# Resolves an existing CodeQL database directory in WORKSPACE_DIR for a given
# kernel version or prefix.
# Globals:
#   WORKSPACE_DIR
# Arguments:
#   $1 - Kernel version (with or without leading 'v').
# Outputs:
#   Prints resolved directory path to stdout if found.
# Returns:
#   0 if a valid CodeQL database directory was found, 1 otherwise.
#######################################
resolve_codeql_db() {
  local clean_ver="${1#v}"
  local exact_dir="${WORKSPACE_DIR}/linux_codeql_db_v${clean_ver}"

  if [[ -d "${exact_dir}/db-cpp" \
      || -f "${exact_dir}/codeql-database.yml" ]]; then
    echo "${exact_dir}"
    return 0
  fi

  local pattern="linux_codeql_db_v${clean_ver}*"
  local matched
  matched="$(
    find "${WORKSPACE_DIR}" -maxdepth 1 -type d -name "${pattern}" \
      2>/dev/null \
      | sort -V \
      | tail -n 1 || true
  )"
  if [[ -n "${matched}" \
      && (-d "${matched}/db-cpp" \
        || -f "${matched}/codeql-database.yml") ]]; then
    echo "${matched}"
    return 0
  fi
  return 1
}

#######################################
# Resolves the local Linux kernel git repository path for a kernel version.
# Globals:
#   WORKSPACE_DIR
# Arguments:
#   $1 - Kernel version (with or without leading 'v').
# Outputs:
#   Prints resolved repository directory to stdout if found.
# Returns:
#   0 if found, 1 otherwise.
#######################################
resolve_kernel_repo() {
  local clean_ver="${1#v}"
  if [[ -d "${WORKSPACE_DIR}/linux_v${clean_ver}" ]]; then
    echo "${WORKSPACE_DIR}/linux_v${clean_ver}"
    return 0
  fi
  return 1
}
