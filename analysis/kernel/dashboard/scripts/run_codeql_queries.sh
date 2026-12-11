#!/bin/bash
#
# run_codeql_queries.sh - Execute Kernel Dashboard CodeQL queries, decode
#                         BQRS outputs, and run per-query data_test checks.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

CODEQL_DB_PATH=""
BTF_DB_PATH=""
TARGET_PATH=""
BASE_OUTPUT_DIR=""
KERNEL_SRC_DIR_OPT=""
TEST_CONFIG_OPT=""
CODEQL_SEARCH_PATH="${CODEQL_SEARCH_PATH:-}"
CODEQL_THREADS_OPT="${CODEQL_THREADS:-0}"
CODEQL_RAM_OPT="${CODEQL_RAM:-}"
AUTO_UPGRADE_OPT=0
SKIP_TESTS=0
QUERIES_DIR=""
RUN_DIR=""
LOG_FILE=""
TIMING_FILE=""
QUERY_FILES=()

#######################################
# Prints CLI usage instructions and exits.
# Globals:
#   REPO_ROOT
# Outputs:
#   Writes usage text to stdout.
#######################################
usage() {
  cat <<EOF
==============================================================================
Usage: $0 --codeql-db <dir> [options]

Required Arguments:
  --codeql-db <dir>          Path to the compiled CodeQL database directory.

Optional Arguments:
  --btf-db <sqlite_file>     Path to BTF SQLite DB (e.g. btf.db or unified DB)
                             for data_test BTF cross-validation.
  --query <path_or_name>     Single .ql file, query name (e.g. 'allocs.ql'),
                             OR a directory of .ql files.
                             Defaults to '${REPO_ROOT}/queries' (16 queries).
  --output <dir>             Exact directory to store BQRS/CSV results.
                             Defaults to '<queries_dir>/results/run_<ts>'.
  --kernel-src-dir <dir>     Optional kernel C source checkout for data_test.
  --test-config <json>       Optional JSON config for data_test overrides.
  --codeql-search-path <dir> Additional CodeQL pack search path (skips online
                             'codeql pack install' when specified).
  --codeql-bin <path>        Explicit path to the codeql CLI binary.
  --threads <N>              CodeQL thread count (default: 0 = all cores).
  --ram <MB>                 CodeQL RAM limit in MB (default: 80% MemTotal).
  --auto-upgrade-codeql      Download/upgrade CodeQL CLI if DB is newer.
  --skip-tests               Skip per-query data_test quality validation.
  -h, --help                 Show this help message.

Examples:
  # Run all 16 dashboard queries with immediate per-query decode & validation:
  $0 --codeql-db /path/to/linux_codeql_db_v6.18.55 --btf-db btf.db

  # Run a single selected query:
  $0 --codeql-db /path/to/linux_codeql_db_v6.18.55 --query queries/allocs.ql
==============================================================================
EOF
  exit 1
}

#######################################
# Parses command-line options into global configuration variables.
# Globals:
#   AUTO_UPGRADE_OPT
#   BASE_OUTPUT_DIR
#   BTF_DB_PATH
#   CODEQL_BIN
#   CODEQL_DB_PATH
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   KERNEL_SRC_DIR_OPT
#   SKIP_TESTS
#   TARGET_PATH
#   TEST_CONFIG_OPT
# Arguments:
#   "$@" - Command-line arguments.
#######################################
parse_args() {
  while (($# > 0)); do
    case "$1" in
      --codeql-db|--codeql_db)
        CODEQL_DB_PATH="$(realpath "$2")"
        shift 2
        ;;
      --btf-db|--btf_db|--btf)
        BTF_DB_PATH="$(realpath -m "$2")"
        shift 2
        ;;
      --db)
        if [[ -d "$2" && -z "${CODEQL_DB_PATH}" ]]; then
          CODEQL_DB_PATH="$(realpath "$2")"
        else
          BTF_DB_PATH="$(realpath -m "$2")"
        fi
        shift 2
        ;;
      --query)
        TARGET_PATH="$2"
        shift 2
        ;;
      --output)
        BASE_OUTPUT_DIR="$(realpath -m "$2")"
        shift 2
        ;;
      --kernel-src-dir|--kernel_src_dir)
        KERNEL_SRC_DIR_OPT="$(realpath "$2")"
        shift 2
        ;;
      --test-config|--test_config)
        TEST_CONFIG_OPT="$(realpath "$2")"
        shift 2
        ;;
      --codeql-search-path|--search-path)
        CODEQL_SEARCH_PATH="$2"
        shift 2
        ;;
      --codeql-bin|--codeql_bin)
        CODEQL_BIN="$2"
        shift 2
        ;;
      --threads)
        CODEQL_THREADS_OPT="$2"
        shift 2
        ;;
      --ram)
        CODEQL_RAM_OPT="$2"
        shift 2
        ;;
      --auto-upgrade-codeql)
        AUTO_UPGRADE_OPT=1
        shift
        ;;
      --skip-tests)
        SKIP_TESTS=1
        shift
        ;;
      -h|--help)
        usage
        ;;
      *)
        err "Unknown parameter passed: $1"
        usage
        ;;
    esac
  done

  if [[ -z "${CODEQL_DB_PATH}" ]]; then
    usage
  fi
  if [[ ! -d "${CODEQL_DB_PATH}" ]]; then
    err "CodeQL database directory does not exist: ${CODEQL_DB_PATH}"
    exit 1
  fi
}

#######################################
# Resolves TARGET_PATH into QUERIES_DIR and QUERY_FILES array.
# Globals:
#   DASHBOARD_QUERY_STEMS
#   QUERIES_DIR
#   QUERY_FILES
#   REPO_ROOT
#   TARGET_PATH
#######################################
resolve_query_files() {
  local target="${TARGET_PATH:-${REPO_ROOT}/queries}"
  QUERY_FILES=()

  if [[ -d "${target}" ]]; then
    QUERIES_DIR="$(realpath "${target}")"
    local stem
    for stem in "${DASHBOARD_QUERY_STEMS[@]}"; do
      if [[ -f "${QUERIES_DIR}/${stem}.ql" ]]; then
        QUERY_FILES+=("${QUERIES_DIR}/${stem}.ql")
      else
        warn "Dashboard query not found in ${QUERIES_DIR}: ${stem}.ql"
      fi
    done
  elif [[ -f "${target}" ]]; then
    local full_target
    full_target="$(realpath "${target}")"
    QUERIES_DIR="$(dirname "${full_target}")"
    QUERY_FILES=("${full_target}")
  elif [[ -f "${REPO_ROOT}/queries/${target}" ]]; then
    local full_target
    full_target="$(realpath "${REPO_ROOT}/queries/${target}")"
    QUERIES_DIR="$(dirname "${full_target}")"
    QUERY_FILES=("${full_target}")
  elif [[ -f "${REPO_ROOT}/queries/${target}.ql" ]]; then
    local full_target
    full_target="$(realpath "${REPO_ROOT}/queries/${target}.ql")"
    QUERIES_DIR="$(dirname "${full_target}")"
    QUERY_FILES=("${full_target}")
  else
    err "Query target does not exist: ${target}"
    exit 1
  fi

  if ((${#QUERY_FILES[@]} == 0)); then
    err "No .ql files found to execute."
    exit 1
  fi
}

#######################################
# Ensures qlpack.yml and pack dependencies are installed in QUERIES_DIR
# (skipped when --codeql-search-path supplies offline packs).
# Globals:
#   CODEQL_BIN
#   CODEQL_SEARCH_PATH
#   QUERIES_DIR
#######################################
ensure_qlpack() {
  if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
    echo "[*] Using offline CodeQL pack search path: ${CODEQL_SEARCH_PATH}"
    return 0
  fi

  echo "[*] Checking CodeQL pack configuration in ${QUERIES_DIR}..."
  if [[ ! -f "${QUERIES_DIR}/qlpack.yml" \
      && ! -f "${QUERIES_DIR}/codeql-pack.yml" ]]; then
    cat > "${QUERIES_DIR}/qlpack.yml" <<EOF
name: custom-kernel-queries
version: 1.0.0
dependencies:
  codeql/cpp-all: "*"
EOF
  fi

  (
    cd "${QUERIES_DIR}"
    if [[ ! -f "codeql-pack.lock.yml" ]]; then
      "${CODEQL_BIN}" pack install || true
    else
      "${CODEQL_BIN}" pack install --mode=use-lock >/dev/null 2>&1 || true
    fi
  )
}

#######################################
# Validates a single decoded query output via pytest data_test.
# Globals:
#   BTF_DB_PATH
#   CODEQL_DB_PATH
#   KERNEL_SRC_DIR_OPT
#   LOG_FILE
#   REPO_ROOT
#   RUN_DIR
#   SKIP_TESTS
#   TEST_CONFIG_OPT
#   TIMING_FILE
# Arguments:
#   $1 - Query filename (e.g. allocs.ql).
#   $2 - Query stem (e.g. allocs).
#   $3 - Query execution time in seconds.
#   $4 - BQRS decode time in seconds.
#######################################
validate_query_output() {
  local query_name="$1"
  local query_base="$2"
  local query_time="$3"
  local decode_time="$4"

  if ((SKIP_TESTS)); then
    echo "${query_name},${query_time},${decode_time},0,SUCCESS,SKIPPED" \
      >> "${TIMING_FILE}"
    return 0
  fi

  echo -n "       [3/3] Validating output (data_test: ${query_base})... "
  local test_start=${SECONDS}
  local pytest_args=(
    "${REPO_ROOT}/data_test"
    "--query" "${query_base}"
    "--results-dir" "${RUN_DIR}"
  )

  local db_name db_ker_ver
  db_name="$(basename "${CODEQL_DB_PATH}")"
  db_ker_ver="$(
    echo "${db_name}" \
      | sed -nE \
        's/^linux_codeql_db_v?([0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9.]+)?)$/\1/p'
  )"
  if [[ -z "${db_ker_ver}" ]]; then
    db_ker_ver="$(
      echo "${db_name}" \
        | sed -nE 's/.*_v?([0-9]+\.[0-9]+\.[0-9]+(-[0-9.]+)?).*/\1/p'
    )"
  fi
  if [[ -n "${db_ker_ver}" ]]; then
    pytest_args+=("--kernel" "${db_ker_ver}")
  fi
  if [[ -f "${REPO_ROOT}/data_test/6.1.111.json" ]]; then
    pytest_args+=("--baseline" "${REPO_ROOT}/data_test/6.1.111.json")
  fi
  if [[ -n "${BTF_DB_PATH}" && -f "${BTF_DB_PATH}" ]]; then
    pytest_args+=("--btf-db" "${BTF_DB_PATH}")
  fi
  if [[ -n "${KERNEL_SRC_DIR_OPT}" ]]; then
    pytest_args+=("--kernel-src-dir" "${KERNEL_SRC_DIR_OPT}")
  fi
  if [[ -n "${TEST_CONFIG_OPT}" ]]; then
    pytest_args+=("--test-config" "${TEST_CONFIG_OPT}")
  fi

  local pytest_out
  pytest_out="$(mktemp)"
  local csv_prefix="${query_name},${query_time},${decode_time}"
  if python3 -m pytest "${pytest_args[@]}" > "${pytest_out}" 2>&1; then
    local test_time=$((SECONDS - test_start))
    cat "${pytest_out}" >> "${LOG_FILE}"
    if grep -qE "No (quality test implemented|tests collected) for query" \
        "${pytest_out}"; then
      echo "SKIPPED (no test, ${test_time}s)"
      echo "${csv_prefix},${test_time},SUCCESS,SKIPPED_NO_TEST" \
        >> "${TIMING_FILE}"
    else
      echo "PASS (${test_time}s)"
      echo "${csv_prefix},${test_time},SUCCESS,PASS" >> "${TIMING_FILE}"
    fi
    rm -f "${pytest_out}"
  else
    local test_time=$((SECONDS - test_start))
    cat "${pytest_out}" >> "${LOG_FILE}"
    rm -f "${pytest_out}"
    echo "FAIL! (${test_time}s)"
    echo "${csv_prefix},${test_time},SUCCESS,FAILED_VALIDATION" \
      >> "${TIMING_FILE}"
    cat >&2 <<EOF
==============================================================================
[!] CRITICAL: Data quality check FAILED for query '${query_name}'!
    Aborting pipeline early to prevent wasting compute on subsequent queries.
    Re-run test verbose to inspect failure details:
      python3 -m pytest ${pytest_args[*]} -v -s
==============================================================================
EOF
    exit 1
  fi
}

#######################################
# Executes, decodes, and validates a single .ql file.
# Globals:
#   CODEQL_BIN
#   CODEQL_DB_PATH
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   LOG_FILE
#   RUN_DIR
#   SCRIPTS_DIR
#   TIMING_FILE
# Arguments:
#   $1 - Path to .ql file.
#   $2 - CodeQL RAM limit in MB.
#######################################
process_query() {
  local ql_file="$1"
  local codeql_ram="$2"
  local query_name
  query_name="$(basename -- "${ql_file}")"
  local query_base="${query_name%.*}"
  local bqrs_file="${RUN_DIR}/${query_base}.bqrs"
  local csv_file="${RUN_DIR}/${query_base}.csv"
  local query_time=0
  local decode_time=0

  if [[ -s "${bqrs_file}" && -s "${csv_file}" ]]; then
    if grep -q "^${query_name},.*,SUCCESS,PASS$" "${TIMING_FILE}" \
        2>/dev/null; then
      echo "    -> [1-3/3] Reusing validated ${query_name} in ${RUN_DIR}"
      return 0
    fi
    echo "    -> [1/3] Reusing existing ${query_name} output in ${RUN_DIR}"
    echo "       [2/3] Decoded output already present (${query_base})"
  else
    echo -n "    -> [1/3] Executing ${query_name}... "
    local query_start=${SECONDS}
    local run_cmd=(
      "${CODEQL_BIN}" query run "${ql_file}"
      "--database=${CODEQL_DB_PATH}"
      "--output=${bqrs_file}"
      "--ram=${codeql_ram}"
      "--threads=${CODEQL_THREADS_OPT}"
    )
    if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
      run_cmd+=("--search-path=${CODEQL_SEARCH_PATH}")
    fi

    if "${run_cmd[@]}" >> "${LOG_FILE}" 2>&1; then
      query_time=$((SECONDS - query_start))
      echo "Done (${query_time}s)"
    else
      query_time=$((SECONDS - query_start))
      echo "${query_name},${query_time},0,0,FAILED_EXECUTION,NONE" \
        >> "${TIMING_FILE}"
      err "FAILED execution of ${query_name} after ${query_time}s" \
        "(Check ${LOG_FILE})"
      exit 1
    fi

    echo -n "       [2/3] Decoding ${query_base}.bqrs... "
    local decode_start=${SECONDS}
    if "${SCRIPTS_DIR}/convert_bqrs_results.sh" \
        --codeql-bin "${CODEQL_BIN}" \
        --input "${bqrs_file}" \
        --output "${RUN_DIR}" >> "${LOG_FILE}" 2>&1; then
      decode_time=$((SECONDS - decode_start))
      echo "Done (${decode_time}s)"
    else
      decode_time=$((SECONDS - decode_start))
      local row="${query_name},${query_time},${decode_time},0"
      echo "${row},FAILED_DECODE,NONE" >> "${TIMING_FILE}"
      err "FAILED decoding ${bqrs_file} after ${decode_time}s" \
        "(Check ${LOG_FILE})"
      exit 1
    fi
  fi

  validate_query_output \
    "${query_name}" "${query_base}" "${query_time}" "${decode_time}"
}

#######################################
# Entry point: runs selected CodeQL queries, decodes BQRS, and validates data.
# Globals:
#   AUTO_UPGRADE_OPT
#   BASE_OUTPUT_DIR
#   BTF_DB_PATH
#   CODEQL_DB_PATH
#   CODEQL_RAM_OPT
#   LOG_FILE
#   QUERIES_DIR
#   QUERY_FILES
#   RUN_DIR
#   TIMING_FILE
# Arguments:
#   "$@" - Command-line arguments.
#######################################
main() {
  parse_args "$@"
  ensure_codeql_compatible_with_db "${CODEQL_DB_PATH}" "${AUTO_UPGRADE_OPT}"
  resolve_query_files
  ensure_qlpack

  if [[ -n "${BASE_OUTPUT_DIR}" ]]; then
    RUN_DIR="${BASE_OUTPUT_DIR}"
  else
    local timestamp
    timestamp="$(date +"%Y%m%d_%H%M%S")"
    RUN_DIR="${QUERIES_DIR}/results/run_${timestamp}"
  fi
  mkdir -p "${RUN_DIR}"
  LOG_FILE="${RUN_DIR}/execution.log"
  TIMING_FILE="${RUN_DIR}/timing_summary.csv"

  if [[ ! -f "${TIMING_FILE}" ]]; then
    local header="Query_Name,Query_Time_Seconds,Decode_Time_Seconds,"
    header+="Test_Time_Seconds,Status,Validation"
    echo "${header}" > "${TIMING_FILE}"
  fi

  local codeql_ram
  codeql_ram="${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"

  echo "=========================================="
  echo "[*] Starting Analysis"
  echo "    CodeQL DB: ${CODEQL_DB_PATH}"
  if [[ -n "${BTF_DB_PATH}" ]]; then
    echo "    BTF DB:    ${BTF_DB_PATH}"
  fi
  if ((${#QUERY_FILES[@]} == 1)); then
    echo "    Target:    Single Query ($(basename "${QUERY_FILES[0]}"))"
  else
    echo "    Target:    Dashboard Queries (${#QUERY_FILES[@]} queries)"
  fi
  echo "    Results:   ${RUN_DIR}"
  echo "=========================================="

  local total_start=${SECONDS}
  local ql_file
  for ql_file in "${QUERY_FILES[@]}"; do
    [[ -e "${ql_file}" ]] || continue
    process_query "${ql_file}" "${codeql_ram}"
  done

  local total_dur
  total_dur="$(fmt_duration $((SECONDS - total_start)))"
  echo "=========================================="
  echo "[+] Analysis and Data Quality Validation finished cleanly!"
  echo "    Total execution time: ${total_dur}"
  echo "    Results directory:    ${RUN_DIR}"
  echo "=========================================="
}

main "$@"
