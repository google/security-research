#!/bin/bash
#
# convert_bqrs_results.sh - Decode CodeQL BQRS outputs into CSV files for a
#                           single .bqrs file or a results directory.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

readonly QUERIES_DIR="${REPO_ROOT}/queries"
BANNER="$(printf '=%.0s' {1..78})"
readonly BANNER

INPUT_PATH=""
OUTPUT_PATH=""
SKIP_EXISTING=0

#######################################
# Prints CLI usage instructions and exits.
# Globals:
#   QUERIES_DIR
# Outputs:
#   Writes usage text to stdout.
#######################################
usage() {
  cat <<EOF
${BANNER}
Usage: $0 [--input <dir_or_bqrs_file>] [--output <path>]
          [--codeql-bin <path>] [--skip-existing]

Description:
  Decodes CodeQL .bqrs files into .csv files using 'codeql bqrs decode'.

Arguments:
  --input, --bqrs <path>  Directory of .bqrs files, OR a single .bqrs file.
                          Defaults to latest '${QUERIES_DIR}/results/run_*'.
  --output, -o <path>     (Optional) Output directory or file path.
  --codeql-bin <path>     (Optional) Explicit path to codeql CLI binary.
  --skip-existing         (Optional) Skip if a non-empty .csv already exists.

Examples:
  $0 --input queries/results/run_20260916_120000
  $0 --input queries/results/run_20260916_120000/allocs.bqrs
${BANNER}
EOF
  exit 1
}

#######################################
# Parses command-line options into global configuration variables.
# Globals:
#   CODEQL_BIN
#   INPUT_PATH
#   OUTPUT_PATH
#   QUERIES_DIR
#   SKIP_EXISTING
# Arguments:
#   "$@" - Command-line arguments.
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
      INPUT_PATH="$(
        find "${results_base}" -maxdepth 1 -type d -name "run_*" \
          | sort \
          | tail -n 1 || true
      )"
    fi
    if [[ -z "${INPUT_PATH}" ]]; then
      err "No --input specified and no 'run_*' directories in ${results_base}."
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
# Globals:
#   CODEQL_BIN
#   SKIP_EXISTING
# Arguments:
#   $1 - Path to input .bqrs file.
#   $2 - Destination directory or file path (optional).
# Returns:
#   0 on success, 1 on failure.
#######################################
decode_single_bqrs() {
  local bqrs_file="$1"
  local dest_path="${2:-}"
  local stem bqrs_base out_base
  stem="$(basename "${bqrs_file}" .bqrs)"
  bqrs_base="$(basename "${bqrs_file}")"

  local out_file
  if [[ -z "${dest_path}" ]]; then
    out_file="$(dirname "${bqrs_file}")/${stem}.csv"
  elif [[ -d "${dest_path}" ]]; then
    out_file="${dest_path}/${stem}.csv"
  else
    out_file="${dest_path}"
  fi
  out_base="$(basename "${out_file}")"
  mkdir -p "$(dirname "${out_file}")"

  if ((SKIP_EXISTING)) && [[ -s "${out_file}" ]]; then
    echo "    -> Skipping ${bqrs_base} (CSV already exists: ${out_base})"
    return 0
  fi

  echo -n "    -> Decoding ${bqrs_base} to ${out_base}... "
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

#######################################
# Entry point: decodes a single BQRS file or all dashboard BQRS files in a dir.
# Globals:
#   BANNER
#   DASHBOARD_QUERY_STEMS
#   INPUT_PATH
#   OUTPUT_PATH
# Arguments:
#   "$@" - Command-line arguments.
# Returns:
#   0 if all decodes succeeded, 1 otherwise.
#######################################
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

    echo "${BANNER}"
    echo "[*] Decoding Dashboard BQRS Results in ${in_dir}"
    echo "${BANNER}"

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
      warn "No Dashboard .bqrs files were found in ${in_dir}."
    fi
  fi

  local elapsed=$((SECONDS - total_start))
  echo "${BANNER}"
  echo "[+] Decoding Complete! (${success_count} succeeded," \
    "${fail_count} failed in ${elapsed}s)"
  echo "${BANNER}"
  ((fail_count == 0))
}

main "$@"
