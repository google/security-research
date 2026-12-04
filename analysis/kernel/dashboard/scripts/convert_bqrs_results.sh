#!/bin/bash
#
# convert_bqrs_results.sh - Decode CodeQL BQRS outputs into CSV files for a
#                           single .bqrs file or a results directory.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

readonly QUERIES_DIR="${REPO_ROOT}/queries"

INPUT_PATH=""
OUTPUT_PATH=""
SKIP_EXISTING=0

#######################################
# Prints CLI usage instructions and exits.
#######################################
usage() {
  cat <<EOF
==============================================================================
Usage: $0 [--input <dir_or_bqrs_file>] [--output <path>] [--codeql-bin <path>] [--skip-existing]

Description:
  Decodes CodeQL .bqrs files into .csv files using 'codeql bqrs decode'.

Arguments:
  --input, --bqrs <path>  Directory containing .bqrs files, OR a single .bqrs file.
                          Defaults to the latest '${QUERIES_DIR}/results/run_*'.
  --output, -o <path>     (Optional) Output directory or file path.
  --codeql-bin <path>     (Optional) Explicit path to codeql CLI binary.
  --skip-existing         (Optional) Skip decoding if a non-empty .csv exists.

Examples:
  $0 --input queries/results/run_20260916_120000
  $0 --input queries/results/run_20260916_120000/allocs.bqrs
==============================================================================
EOF
  exit 1
}

#######################################
# Parses command-line options.
#######################################
parse_args() {
  while (($# > 0)); do
    case "$1" in
      --input|--bqrs)
        INPUT_PATH="$2"
        shift 2
        ;;
      --output|-o)
        OUTPUT_PATH="$2"
        shift 2
        ;;
      --codeql-bin|--codeql_bin)
        CODEQL_BIN="$2"
        shift 2
        ;;
      --skip-existing)
        SKIP_EXISTING=1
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

  if [[ -z "${INPUT_PATH}" ]]; then
    local results_base="${QUERIES_DIR}/results"
    if [[ -d "${results_base}" ]]; then
      INPUT_PATH="$(find "${results_base}" -maxdepth 1 -type d -name "run_*" | sort | tail -n 1 || true)"
    fi
    if [[ -z "${INPUT_PATH}" ]]; then
      err "No --input specified and no 'run_*' directories found in ${results_base}."
      usage
    fi
  fi

  if [[ ! -e "${INPUT_PATH}" ]]; then
    err "Input path does not exist: ${INPUT_PATH}"
    exit 1
  fi
}

#######################################
# Decodes a single BQRS file to CSV.
# Arguments:
#   $1 - Path to input .bqrs file.
#   $2 - Destination directory or file path (optional).
# Returns:
#   0 on success, 1 on failure.
#######################################
decode_single_bqrs() {
  local bqrs_file="$1"
  local dest_path="${2:-}"
  local stem
  stem="$(basename "${bqrs_file}" .bqrs)"

  local out_file
  if [[ -z "${dest_path}" ]]; then
    out_file="$(dirname "${bqrs_file}")/${stem}.csv"
  elif [[ -d "${dest_path}" ]]; then
    out_file="${dest_path}/${stem}.csv"
  else
    out_file="${dest_path}"
  fi
  mkdir -p "$(dirname "${out_file}")"

  if ((SKIP_EXISTING)) && [[ -s "${out_file}" ]]; then
    echo "    -> Skipping $(basename "${bqrs_file}") (CSV already exists: $(basename "${out_file}"))"
    return 0
  fi

  echo -n "    -> Decoding $(basename "${bqrs_file}") to $(basename "${out_file}")... "
  local start_t=${SECONDS}

  if "${CODEQL_BIN}" bqrs decode "${bqrs_file}" \
      --format=csv \
      --output="${out_file}" >/dev/null 2>&1; then
    echo "Done in $((SECONDS - start_t))s"
    return 0
  fi

  echo "FAILED!"
  return 1
}

main() {
  parse_args "$@"
  resolve_codeql_bin

  local total_start=${SECONDS}
  local success_count=0
  local fail_count=0

  if [[ -f "${INPUT_PATH}" ]]; then
    local full_bqrs
    full_bqrs="$(realpath "${INPUT_PATH}")"
    if decode_single_bqrs "${full_bqrs}" "${OUTPUT_PATH}"; then
      ((++success_count))
    else
      ((++fail_count))
    fi
  elif [[ -d "${INPUT_PATH}" ]]; then
    local in_dir out_dir
    in_dir="$(realpath "${INPUT_PATH}")"
    out_dir="${OUTPUT_PATH:-${in_dir}}"
    mkdir -p "${out_dir}"

    echo "=============================================================================="
    echo "[*] Decoding Dashboard BQRS Results in ${in_dir}"
    echo "=============================================================================="

    local stem bqrs_path
    for stem in "${DASHBOARD_QUERY_STEMS[@]}"; do
      bqrs_path="${in_dir}/${stem}.bqrs"
      if [[ -f "${bqrs_path}" ]]; then
        if decode_single_bqrs "${bqrs_path}" "${out_dir}"; then
          ((++success_count))
        else
          ((++fail_count))
        fi
      fi
    done

    if ((success_count == 0 && fail_count == 0)); then
      echo "[!] Warning: No Dashboard .bqrs files were found in ${in_dir}."
    fi
  fi

  echo "=============================================================================="
  echo "[+] Decoding Complete! (${success_count} succeeded, ${fail_count} failed in $((SECONDS - total_start))s)"
  echo "=============================================================================="
  ((fail_count == 0))
}

main "$@"
