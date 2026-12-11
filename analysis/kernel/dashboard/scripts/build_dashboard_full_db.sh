#!/bin/bash
#
# build_dashboard_full_db.sh - End-to-end master pipeline that builds a unified
#   Dashboard SQLite database (kernel_dashboard_v<ver>.db).
#
# Stages:
#   [1/8] Build or locate Linux tree + vmlinux + CodeQL DB (build_codeql_db.sh)
#   [2/8] Extract BTF struct/field layout from vmlinux (extract_btf.py)
#   [3/8] Validate raw CodeQL DB quality (pytest codeql_db_test)
#   [4/8] Run 16 CodeQL queries & decode BQRS outputs (run_codeql_queries.sh)
#   [5/8] Import all 17 CodeQL tables & Kconfig into unified SQLite DB
#   [6/8] Dump Git commit & function source metadata (git_log_dump.py)
#   [7/8] Import Syzkaller coverage report (optional; skipped if not provided)
#   [8/8] Validate unified SQLite database quality (pytest data_test)

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

BANNER="$(printf '=%.0s' {1..78})"
DIVIDER="$(printf -- '-%.0s' {1..78})"
readonly BANNER
readonly DIVIDER

KERNEL_ARG=""
CLEAN_VERSION=""
OUTPUT_DB=""
SYZKALLER_COV=""
CODEQL_DB_DIR=""
KERNEL_REPO_DIR=""
KERNEL_SRC_DIR_OPT=""
VMLINUX_PATH=""
RESULTS_DIR=""
CONFIG_FILE=""
DEFCONFIG_TARGET=""
FORCE_COS_CONFIG=0
INSTALL_DEPS=0
TEST_CONFIG_OPT=""
CODEQL_SEARCH_PATH="${CODEQL_SEARCH_PATH:-}"
CODEQL_THREADS_OPT="${CODEQL_THREADS:-0}"
CODEQL_RAM_OPT="${CODEQL_RAM:-}"
AUTO_UPGRADE_OPT=0
SKIP_GIT_LOG=0
SKIP_TESTS=0

#######################################
# Prints CLI usage instructions and exits.
# Globals:
#   BANNER
# Outputs:
#   Writes usage text to stdout.
#######################################
usage() {
  cat <<EOF
${BANNER}
Usage: $0 --kernel <version> [options]

Description:
  End-to-end master pipeline that builds a complete, unified Dashboard SQLite
  database containing BTF struct layouts, all 17 CodeQL query tables (from 16
  queries), Kconfig symbols, Git log history, and optional Syzkaller coverage,
  validated by codeql_db_test and data_test.

Required Arguments:
  --kernel <version>             Target Linux kernel version (e.g. 6.18.55)

Optional Arguments:
  --output, -o <db_path>         Output unified SQLite DB path or directory
                                 (default: <results_dir>/kernel_dashboard_v...)
  --syzkaller-coverage <src>     Path or URL to Syzkaller HTML/JSON report
  --codeql-db <dir>              Reuse an existing CodeQL database directory
  --kernel-repo <dir>            Path to built Linux kernel git repository
  --kernel-src-dir <dir>         Kernel C source checkout for data_test
                                 (default: --kernel-repo if set)
  --vmlinux <path>               Explicit path to vmlinux binary with BTF
                                 (default: <kernel-repo>/vmlinux)
  --results-dir <dir>            Reuse/store decoded query outputs in <dir>
  --config <path>                Local kernel .config for Stage 1 (no curl)
  --defconfig <name>             Kernel defconfig target for Stage 1 (no curl)
  --cos-config                   Require COS lakitu_defconfig for Stage 1
  --install-deps                 Allow Stage 1 to install missing packages
  --test-config <json>           Optional JSON config for codeql_db_test and
                                 data_test overrides
  --codeql-search-path <dir>     Offline CodeQL pack search path
  --codeql-bin <path>            Explicit path to codeql CLI binary
  --threads <N>                  CodeQL thread count (default: 0 = all cores)
  --ram <MB>                     CodeQL RAM limit in MB (default: 80% MemTotal)
  --auto-upgrade-codeql          Download/upgrade CodeQL CLI if DB is newer
  --skip-git-log                 Skip git_log_dump.py table generation
  --skip-tests                   Skip codeql_db_test and data_test suites
  -h, --help                     Show this help message

Examples:
  $0 --kernel 6.18.55
  $0 --kernel 6.18.55 --config /path/to/kernel.config
  $0 --kernel 6.18.55 --codeql-db /path/to/db --kernel-repo /path/to/linux
${BANNER}
EOF
  exit 1
}

#######################################
# Parses command-line flags into global configuration variables.
# Globals:
#   AUTO_UPGRADE_OPT
#   CLEAN_VERSION
#   CODEQL_BIN
#   CODEQL_DB_DIR
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   CONFIG_FILE
#   DEFCONFIG_TARGET
#   FORCE_COS_CONFIG
#   INSTALL_DEPS
#   KERNEL_ARG
#   KERNEL_REPO_DIR
#   KERNEL_SRC_DIR_OPT
#   OUTPUT_DB
#   RESULTS_DIR
#   SKIP_GIT_LOG
#   SKIP_TESTS
#   SYZKALLER_COV
#   TEST_CONFIG_OPT
#   VMLINUX_PATH
# Arguments:
#   "$@" - Command-line arguments.
#######################################
parse_args() {
  while (($# > 0)); do
    case "$1" in
      --kernel)
        KERNEL_ARG="$2"
        shift 2
        ;;
      --output|-o)
        OUTPUT_DB="$(realpath -m "$2")"
        shift 2
        ;;
      --syzkaller-coverage|--syzkaller_coverage)
        SYZKALLER_COV="$2"
        shift 2
        ;;
      --codeql-db|--codeql_db)
        CODEQL_DB_DIR="$(realpath "$2")"
        shift 2
        ;;
      --kernel-repo|--kernel_repo)
        KERNEL_REPO_DIR="$(realpath "$2")"
        shift 2
        ;;
      --kernel-src-dir|--kernel_src_dir)
        KERNEL_SRC_DIR_OPT="$(realpath "$2")"
        shift 2
        ;;
      --vmlinux)
        VMLINUX_PATH="$(realpath "$2")"
        shift 2
        ;;
      --results-dir|--results_dir)
        RESULTS_DIR="$(realpath -m "$2")"
        shift 2
        ;;
      --config)
        CONFIG_FILE="$(realpath "$2")"
        shift 2
        ;;
      --defconfig)
        DEFCONFIG_TARGET="$2"
        shift 2
        ;;
      --cos-config)
        FORCE_COS_CONFIG=1
        shift
        ;;
      --install-deps)
        INSTALL_DEPS=1
        shift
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
      --skip-git-log)
        SKIP_GIT_LOG=1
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

  if [[ -z "${KERNEL_ARG}" ]]; then
    err "--kernel <version> is required."
    usage
  fi

  CLEAN_VERSION="${KERNEL_ARG#v}"
}

#######################################
# Stage 1: Builds or locates the Linux kernel tree and CodeQL database.
# Globals:
#   CLEAN_VERSION
#   CODEQL_BIN
#   CODEQL_DB_DIR
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   CONFIG_FILE
#   DEFCONFIG_TARGET
#   FORCE_COS_CONFIG
#   INSTALL_DEPS
#   KERNEL_REPO_DIR
#   KERNEL_SRC_DIR_OPT
#   SCRIPTS_DIR
#   VMLINUX_PATH
#######################################
stage_1_prepare_codeql_db() {
  if [[ -n "${CODEQL_DB_DIR}" ]]; then
    echo "[1/8] Using specified CodeQL database: ${CODEQL_DB_DIR}"
  elif CODEQL_DB_DIR="$(resolve_codeql_db "${CLEAN_VERSION}")"; then
    echo "[1/8] Reusing existing CodeQL database: ${CODEQL_DB_DIR}"
  else
    echo "[1/8] Building Linux kernel & CodeQL DB via build_codeql_db.sh..."
    local build_args=(
      --kernel "${CLEAN_VERSION}"
      --skip-tests
      --threads "${CODEQL_THREADS_OPT}"
      --ram "${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"
    )
    if [[ -n "${CONFIG_FILE}" ]]; then
      build_args+=(--config "${CONFIG_FILE}")
    fi
    if [[ -n "${DEFCONFIG_TARGET}" ]]; then
      build_args+=(--defconfig "${DEFCONFIG_TARGET}")
    fi
    if ((FORCE_COS_CONFIG)); then
      build_args+=(--cos-config)
    fi
    if ((INSTALL_DEPS)); then
      build_args+=(--install-deps)
    fi
    if [[ -n "${CODEQL_BIN:-}" ]]; then
      build_args+=(--codeql-bin "${CODEQL_BIN}")
    fi
    if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
      build_args+=(--codeql-search-path "${CODEQL_SEARCH_PATH}")
    fi
    "${SCRIPTS_DIR}/build_codeql_db.sh" "${build_args[@]}"
    CODEQL_DB_DIR="$(resolve_codeql_db "${CLEAN_VERSION}" || true)"
  fi

  if [[ -z "${CODEQL_DB_DIR}" || ! -d "${CODEQL_DB_DIR}" ]]; then
    err "CodeQL database directory not found for kernel '${CLEAN_VERSION}'."
    exit 1
  fi

  local db_base
  db_base="$(basename "${CODEQL_DB_DIR}")"
  if [[ "${db_base}" == linux_codeql_db_v* ]]; then
    CLEAN_VERSION="${db_base#linux_codeql_db_v}"
  fi

  if [[ -z "${KERNEL_REPO_DIR}" ]]; then
    KERNEL_REPO_DIR="$(resolve_kernel_repo "${CLEAN_VERSION}" || true)"
  fi
  if [[ -z "${KERNEL_SRC_DIR_OPT}" && -n "${KERNEL_REPO_DIR}" ]]; then
    KERNEL_SRC_DIR_OPT="${KERNEL_REPO_DIR}"
  fi

  if [[ -z "${VMLINUX_PATH}" && -n "${KERNEL_REPO_DIR}" \
      && -f "${KERNEL_REPO_DIR}/vmlinux" ]]; then
    VMLINUX_PATH="${KERNEL_REPO_DIR}/vmlinux"
  fi

  if [[ -n "${VMLINUX_PATH}" && -f "${VMLINUX_PATH}" ]]; then
    echo "      Kernel repository : ${KERNEL_REPO_DIR:-(none)}"
    echo "      vmlinux binary    : ${VMLINUX_PATH}"
  else
    warn "vmlinux not found under '${KERNEL_REPO_DIR:-<unset>}'."
  fi
}

#######################################
# Stage 2: Extracts BTF struct/field layouts from vmlinux into OUTPUT_DB.
# Globals:
#   OUTPUT_DB
#   REPO_ROOT
#   VMLINUX_PATH
#######################################
stage_2_extract_btf() {
  if [[ -n "${VMLINUX_PATH}" && -f "${VMLINUX_PATH}" ]]; then
    echo "[2/8] Extracting BTF layout from vmlinux into ${OUTPUT_DB}..."
    python3 "${REPO_ROOT}/data/btf_data/extract_btf.py" \
      "${VMLINUX_PATH}" \
      --db_file "${OUTPUT_DB}"
  elif [[ -f "${OUTPUT_DB}" ]]; then
    echo "[2/8] No vmlinux binary found; keeping existing DB: ${OUTPUT_DB}"
  else
    err "Cannot initialize BTF types table without vmlinux or existing DB."
    exit 1
  fi
}

#######################################
# Stage 3: Runs codeql_db_test against the raw CodeQL database and BTF types.
# Globals:
#   CODEQL_BIN
#   CODEQL_DB_DIR
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   OUTPUT_DB
#   REPO_ROOT
#   SKIP_TESTS
#   TEST_CONFIG_OPT
#######################################
stage_3_validate_codeql_db() {
  if ((SKIP_TESTS)); then
    echo "[3/8] Skipping codeql_db_test validation (--skip-tests)."
    return 0
  fi
  echo "[3/8] Running CodeQL database quality test suite (codeql_db_test)..."
  local pytest_args=(
    "${REPO_ROOT}/codeql_db_test"
    -v
    --codeql-db "${CODEQL_DB_DIR}"
    --codeql-bin "${CODEQL_BIN}"
    --btf-db "${OUTPUT_DB}"
    --threads "${CODEQL_THREADS_OPT}"
    --ram "${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"
  )
  if [[ -n "${TEST_CONFIG_OPT}" ]]; then
    pytest_args+=(--test-config "${TEST_CONFIG_OPT}")
  fi
  if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
    pytest_args+=(--search-path "${CODEQL_SEARCH_PATH}")
  fi
  python3 -m pytest "${pytest_args[@]}"
}

#######################################
# Stage 4: Runs all 16 CodeQL queries and decodes BQRS outputs via
# run_codeql_queries.sh.
# Globals:
#   AUTO_UPGRADE_OPT
#   CODEQL_BIN
#   CODEQL_DB_DIR
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   KERNEL_SRC_DIR_OPT
#   OUTPUT_DB
#   RESULTS_DIR
#   SCRIPTS_DIR
#   SKIP_TESTS
#   TEST_CONFIG_OPT
#######################################
stage_4_run_queries() {
  echo "[4/8] Executing Dashboard CodeQL queries & converting BQRS outputs..."
  local query_args=(
    --codeql-db "${CODEQL_DB_DIR}"
    --codeql-bin "${CODEQL_BIN}"
    --btf-db "${OUTPUT_DB}"
    --output "${RESULTS_DIR}"
    --threads "${CODEQL_THREADS_OPT}"
    --ram "${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"
  )
  if [[ -n "${KERNEL_SRC_DIR_OPT}" ]]; then
    query_args+=(--kernel-src-dir "${KERNEL_SRC_DIR_OPT}")
  fi
  if [[ -n "${TEST_CONFIG_OPT}" ]]; then
    query_args+=(--test-config "${TEST_CONFIG_OPT}")
  fi
  if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
    query_args+=(--codeql-search-path "${CODEQL_SEARCH_PATH}")
  fi
  if ((AUTO_UPGRADE_OPT)); then
    query_args+=(--auto-upgrade-codeql)
  fi
  if ((SKIP_TESTS)); then
    query_args+=(--skip-tests)
  fi
  "${SCRIPTS_DIR}/run_codeql_queries.sh" "${query_args[@]}"
}

#######################################
# Runs a single Python importer and records its timing to importer_timings.csv.
# Globals:
#   RESULTS_DIR
# Arguments:
#   $1 - Importer script display name.
#   $2 - Target SQLite table(s).
#   $3... - Command and arguments to execute.
#######################################
run_importer() {
  local name="$1"
  local table="$2"
  shift 2
  local t_start=${SECONDS}
  echo -n "      -> Running ${name} (${table})... "
  "$@"
  local dur=$((SECONDS - t_start))
  echo "Done (${dur}s)"
  echo "${name},${table},${dur}" >> "${RESULTS_DIR}/importer_timings.csv"
}

#######################################
# Stage 5: Imports all decoded CodeQL query outputs and Kconfig into OUTPUT_DB.
# Globals:
#   KERNEL_REPO_DIR
#   OUTPUT_DB
#   REPO_ROOT
#   RESULTS_DIR
#######################################
stage_5_import_tables() {
  echo "[5/8] Importing CodeQL outputs & Kconfig into ${OUTPUT_DB}..."
  local importers_dir="${REPO_ROOT}/data/codeql_importers"
  local timing_csv="${RESULTS_DIR}/importer_timings.csv"
  echo "Importer_Name,Target_Table,Execution_Time_Seconds" > "${timing_csv}"

  run_importer "import_functions.py" "function_locations" \
    python3 "${importers_dir}/import_functions.py" \
    "${RESULTS_DIR}/functions.csv" "${OUTPUT_DB}"

  run_importer "import_configs.py" "configs" \
    python3 "${importers_dir}/import_configs.py" \
    "${RESULTS_DIR}/kernel-configs-needed.csv" "${OUTPUT_DB}"

  if [[ -n "${KERNEL_REPO_DIR}" && -d "${KERNEL_REPO_DIR}" ]]; then
    run_importer "kconfig_dump.py" "configs+kconfig_symbols" \
      python3 "${REPO_ROOT}/data/kconfig/kconfig_dump.py" \
      --repo_dir "${KERNEL_REPO_DIR}" \
      --db_file "${OUTPUT_DB}"
  fi

  # Positional (<input_file> <db_file>) importers: "script|table|input_file"
  local macro_inv_spec="import_macro_invocations.py"
  macro_inv_spec+="|macroinvocation_locations|macro-invocations.csv"
  local standard_importers=(
    "import_structs.py|struct_locations+struct_fields|structs.csv"
    "import_ops_targets.py|ops_targets|ops_edges.csv"
    "import_async_edges.py|async_edges|async-edges.csv"
    "import_allocs.py|allocs|allocs.csv"
    "import_allocations.py|kmalloc_calls|allocations.csv"
    "import_field_access.py|field_access|field-acces-type.csv"
    "import_macros.py|macro_locations|macro-locations.csv"
    "${macro_inv_spec}"
    "import_conditions.py|conditions|condition-graph-direct.csv"
    "import_conditions_reachable.py|conditions_node|condition-graph-all.csv"
    "import_all_calls.py|locations+edges|all-calls.csv"
  )
  local entry script table input_file
  for entry in "${standard_importers[@]}"; do
    IFS='|' read -r script table input_file <<< "${entry}"
    run_importer "${script}" "${table}" \
      python3 "${importers_dir}/${script}" \
      "${RESULTS_DIR}/${input_file}" "${OUTPUT_DB}"
  done

  run_importer "import_syscall_node.py" "syscall_node" \
    python3 "${importers_dir}/import_syscall_node.py" \
    --pairs "${RESULTS_DIR}/syscall-node-pairs.csv" \
    --locs "${RESULTS_DIR}/syscall-node-locs.csv" \
    --db "${OUTPUT_DB}"

  run_importer "import_entry_node.py" "entry_node" \
    python3 "${importers_dir}/import_entry_node.py" \
    --pairs "${RESULTS_DIR}/entry-node-pairs.csv" \
    --locs "${RESULTS_DIR}/syscall-node-locs.csv" \
    --db "${OUTPUT_DB}"
}

#######################################
# Stage 6: Populates git_log table from the Linux kernel git repository.
# Globals:
#   KERNEL_REPO_DIR
#   OUTPUT_DB
#   REPO_ROOT
#   SKIP_GIT_LOG
#######################################
stage_6_dump_git_log() {
  if ((!SKIP_GIT_LOG)) \
      && [[ -n "${KERNEL_REPO_DIR}" && -e "${KERNEL_REPO_DIR}/.git" ]]; then
    echo "[6/8] Dumping Git metadata & source into ${OUTPUT_DB} (git_log)..."
    python3 "${REPO_ROOT}/data/git_log/git_log_dump.py" \
      --repo_dir "${KERNEL_REPO_DIR}" \
      --codeql_db "${OUTPUT_DB}" \
      --db_file "${OUTPUT_DB}" \
      --force
  else
    echo "[6/8] Skipping Git log dump (--skip-git-log or repo unavailable)."
  fi
}

#######################################
# Stage 7: Imports optional Syzkaller coverage report into OUTPUT_DB.
# Globals:
#   KERNEL_REPO_DIR
#   OUTPUT_DB
#   REPO_ROOT
#   SYZKALLER_COV
#######################################
stage_7_import_syzkaller() {
  if [[ -z "${SYZKALLER_COV}" ]]; then
    echo "[7/8] No --syzkaller-coverage provided; skipping Syzkaller tables."
    return 0
  fi
  echo "[7/8] Importing Syzkaller report '${SYZKALLER_COV}' -> ${OUTPUT_DB}..."
  local syzk_args=("${SYZKALLER_COV}" --db_file "${OUTPUT_DB}")
  if [[ -n "${KERNEL_REPO_DIR}" && -e "${KERNEL_REPO_DIR}/.git" ]]; then
    syzk_args+=(--repo_dir "${KERNEL_REPO_DIR}")
  fi
  python3 "${REPO_ROOT}/data/syzkaller_coverage/syzkaller_coverage.py" \
    "${syzk_args[@]}"
}

#######################################
# Stage 8: Runs full unified SQLite database validation suite (data_test).
# Globals:
#   CLEAN_VERSION
#   KERNEL_SRC_DIR_OPT
#   OUTPUT_DB
#   REPO_ROOT
#   SKIP_TESTS
#   TEST_CONFIG_OPT
#######################################
stage_8_validate_sqlite_db() {
  if ((SKIP_TESTS)); then
    echo "[8/8] Skipping data_test validation (--skip-tests)."
    return 0
  fi
  echo "[8/8] Running unified SQLite database validation suite (data_test)..."
  local pytest_args=(
    "${REPO_ROOT}/data_test"
    -v
    --sqlite-db "${OUTPUT_DB}"
    --kernel "${CLEAN_VERSION}"
  )
  if [[ -n "${KERNEL_SRC_DIR_OPT}" ]]; then
    pytest_args+=(--kernel-src-dir "${KERNEL_SRC_DIR_OPT}")
  fi
  if [[ -n "${TEST_CONFIG_OPT}" ]]; then
    pytest_args+=(--test-config "${TEST_CONFIG_OPT}")
  fi
  python3 -m pytest "${pytest_args[@]}"
}

#######################################
# Entry point: orchestrates Stages 1-8 and writes timing summaries.
# Globals:
#   AUTO_UPGRADE_OPT
#   BANNER
#   CLEAN_VERSION
#   CODEQL_DB_DIR
#   DIVIDER
#   OUTPUT_DB
#   PYTHONPATH
#   REPO_ROOT
#   RESULTS_DIR
#   SYZKALLER_COV
#   WORKSPACE_DIR
# Arguments:
#   "$@" - Command-line arguments.
#######################################
main() {
  local pipeline_start=${SECONDS}
  parse_args "$@"
  export PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"

  local syzk_desc="${SYZKALLER_COV:-(not provided -- will skip syzkaller)}"
  echo "${BANNER}"
  echo "[*] Starting Master Unified Dashboard Database Pipeline"
  echo "    Kernel Version     : ${CLEAN_VERSION}"
  echo "    Workspace Dir      : ${WORKSPACE_DIR}"
  echo "    Syzkaller Coverage : ${syzk_desc}"
  echo "${BANNER}"

  local t0=${SECONDS}
  stage_1_prepare_codeql_db
  local t_stage1=$((SECONDS - t0))
  echo "      -> Stage 1 completed in $(fmt_duration "${t_stage1}")"

  ensure_codeql_compatible_with_db "${CODEQL_DB_DIR}" "${AUTO_UPGRADE_OPT}"

  if [[ -z "${RESULTS_DIR}" ]]; then
    RESULTS_DIR="${REPO_ROOT}/queries/results/run_$(date +"%Y%m%d_%H%M%S")"
  fi
  mkdir -p "${RESULTS_DIR}"

  if [[ -z "${OUTPUT_DB}" ]]; then
    OUTPUT_DB="${RESULTS_DIR}/kernel_dashboard_v${CLEAN_VERSION}.db"
  elif [[ -d "${OUTPUT_DB}" ]]; then
    OUTPUT_DB="${OUTPUT_DB%/}/kernel_dashboard_v${CLEAN_VERSION}.db"
  fi
  mkdir -p "$(dirname "${OUTPUT_DB}")"

  echo "      Results directory : ${RESULTS_DIR}"
  echo "      Target Unified DB : ${OUTPUT_DB}"

  local stage_funcs=(
    "2|stage_2_extract_btf"
    "3|stage_3_validate_codeql_db"
    "4|stage_4_run_queries"
    "5|stage_5_import_tables"
    "6|stage_6_dump_git_log"
    "7|stage_7_import_syzkaller"
    "8|stage_8_validate_sqlite_db"
  )
  local stage_times=("" "${t_stage1}")
  local item idx fn dur
  for item in "${stage_funcs[@]}"; do
    IFS='|' read -r idx fn <<< "${item}"
    echo "${DIVIDER}"
    t0=${SECONDS}
    "${fn}"
    dur=$((SECONDS - t0))
    stage_times[idx]="${dur}"
    echo "      -> Stage ${idx} completed in $(fmt_duration "${dur}")"
  done

  local total_elapsed=$((SECONDS - pipeline_start))
  local stage_timings_csv="${RESULTS_DIR}/stage_timings.csv"
  cat > "${stage_timings_csv}" <<EOF
Stage,Description,Execution_Time_Seconds
Stage_1,Kernel_and_CodeQL_DB_Build,${stage_times[1]}
Stage_2,BTF_Extraction,${stage_times[2]}
Stage_3,codeql_db_test_Validation,${stage_times[3]}
Stage_4,CodeQL_Queries_and_BQRS_Conversion,${stage_times[4]}
Stage_5,SQLite_Importers_and_Kconfig,${stage_times[5]}
Stage_6,Git_Log_Dump,${stage_times[6]}
Stage_7,Syzkaller_Coverage_Import,${stage_times[7]}
Stage_8,data_test_SQLite_Validation,${stage_times[8]}
Total,Total_Pipeline_Elapsed,${total_elapsed}
EOF

  cat <<EOF
${BANNER}
[+] Master Unified Database Pipeline Completed Successfully!
    Stage 1 (Kernel + CodeQL DB)  : $(fmt_duration "${stage_times[1]}")
    Stage 2 (BTF Extraction)      : $(fmt_duration "${stage_times[2]}")
    Stage 3 (codeql_db_test)      : $(fmt_duration "${stage_times[3]}")
    Stage 4 (16 CodeQL Queries)   : $(fmt_duration "${stage_times[4]}")
    Stage 5 (SQLite Importers)    : $(fmt_duration "${stage_times[5]}")
    Stage 6 (Git Log Dump)        : $(fmt_duration "${stage_times[6]}")
    Stage 7 (Syzkaller Coverage)  : $(fmt_duration "${stage_times[7]}")
    Stage 8 (data_test Suite)     : $(fmt_duration "${stage_times[8]}")
    --------------------------------------------------------------------------
    TOTAL ELAPSED TIME            : $(fmt_duration "${total_elapsed}")
    Unified SQLite DB             : ${OUTPUT_DB}
    Stage Timings CSV             : ${stage_timings_csv}
    Importer Timings CSV          : ${RESULTS_DIR}/importer_timings.csv
    Query Timings CSV             : ${RESULTS_DIR}/timing_summary.csv
${BANNER}
EOF
}

main "$@"
