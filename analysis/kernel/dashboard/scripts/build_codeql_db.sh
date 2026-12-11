#!/bin/bash
#
# build_codeql_db.sh - Checkout, configure, and build an upstream Linux Kernel
#                      CodeQL database using Clang and CodeQL's C extractor.

set -euo pipefail

# shellcheck source=scripts/lib/common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

readonly UPSTREAM_KERNEL_REPO=\
"https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git"
readonly CODEQL_CLI_URL=\
"https://github.com/github/codeql-cli-binaries/releases/latest/download/codeql-linux64.zip"

# Global state populated by parse_args and checkout helpers.
RAW_VERSION=""
BASE_VERSION=""
KERNEL_VERSION=""
COS_VERSION=""
CONFIG_FILE=""
DEFCONFIG_TARGET=""
FORCE_COS_CONFIG=0
INSTALL_DEPS=0
SKIP_PREFLIGHT_TESTS=0
TEST_CONFIG_OPT=""
CODEQL_SEARCH_PATH="${CODEQL_SEARCH_PATH:-}"
CODEQL_THREADS_OPT="${CODEQL_THREADS:-0}"
CODEQL_RAM_OPT="${CODEQL_RAM:-}"
KERNEL_DIR=""
DB_PATH=""
CONFIG_SOURCE_DESC=""
DB_CREATE_CMD=()

#######################################
# Prints CLI usage instructions and exits.
# Outputs:
#   Writes usage text to stdout.
#######################################
usage() {
  cat <<EOF
Usage: $0 [--kernel] <version> [options]

Required Arguments:
  --kernel <version>         Target upstream Linux kernel version or series
                             (e.g., 6.18.55, v6.12, 7.0)

Kernel Configuration Options (mutually exclusive):
  --config <path>            Use a local kernel .config file (disables network
                             config fetch / curl)
  --defconfig <name>         Use a kernel make defconfig target such as
                             'defconfig' or 'x86_64_defconfig' with BTF enabled
                             (disables network config fetch / curl)
  --cos-config               Require public Container-Optimized OS
                             lakitu_defconfig (fail if unavailable for branch)
  (default)                  Try public COS lakitu_defconfig for cos-<X.Y>;
                             fall back to defconfig + BTF + BPF if unavailable

Other Options:
  --install-deps             Install missing host build packages via sudo
                             apt-get and download CodeQL CLI if absent
  --codeql-bin <path>        Explicit path to codeql CLI binary
  --codeql-search-path <dir> Additional CodeQL pack search path for pre-flight
                             codeql_db_test validation
  --test-config <json>       Optional JSON override config for codeql_db_test
  --threads <N>              CodeQL extractor/test thread count (default: 0)
  --ram <MB>                 CodeQL RAM budget in MB (default: 80% MemTotal)
  --skip-tests               Skip Stage 6 codeql_db_test verification
  -h, --help                 Show this help message

Examples:
  $0 --kernel 6.18.55
  $0 --kernel 6.18.55 --config /path/to/my.config
  $0 --kernel 7.0 --defconfig x86_64_defconfig
EOF
  exit 1
}

#######################################
# Parses CLI flags and initializes version globals.
# Globals:
#   BASE_VERSION
#   CODEQL_BIN
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   CONFIG_FILE
#   COS_VERSION
#   DEFCONFIG_TARGET
#   FORCE_COS_CONFIG
#   INSTALL_DEPS
#   RAW_VERSION
#   SKIP_PREFLIGHT_TESTS
#   TEST_CONFIG_OPT
# Arguments:
#   "$@" - Command-line arguments.
#######################################
parse_args() {
  while (($# > 0)); do
    case "$1" in
      --kernel)
        RAW_VERSION="${2:-}"
        shift 2
        ;;
      --config)
        CONFIG_FILE="$(realpath "${2:-}")"
        shift 2
        ;;
      --defconfig)
        DEFCONFIG_TARGET="${2:-}"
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
      --codeql-bin|--codeql_bin)
        CODEQL_BIN="$2"
        shift 2
        ;;
      --codeql-search-path|--search-path)
        CODEQL_SEARCH_PATH="$2"
        shift 2
        ;;
      --test-config|--test_config)
        TEST_CONFIG_OPT="$(realpath "$2")"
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
      --skip-tests)
        SKIP_PREFLIGHT_TESTS=1
        shift
        ;;
      -h|--help)
        usage
        ;;
      -*)
        err "Unknown option: $1"
        usage
        ;;
      *)
        if [[ -z "${RAW_VERSION}" ]]; then
          RAW_VERSION="$1"
          shift
        else
          err "Unexpected positional argument: $1"
          usage
        fi
        ;;
    esac
  done

  if [[ -z "${RAW_VERSION}" ]]; then
    err "Kernel version or tag is required."
    usage
  fi

  local cfg_modes=0
  if [[ -n "${CONFIG_FILE}" ]]; then
    ((++cfg_modes))
  fi
  if [[ -n "${DEFCONFIG_TARGET}" ]]; then
    ((++cfg_modes))
  fi
  if ((FORCE_COS_CONFIG)); then
    ((++cfg_modes))
  fi
  if ((cfg_modes > 1)); then
    err "--config, --defconfig, and --cos-config are mutually exclusive."
    exit 1
  fi

  if [[ -n "${CONFIG_FILE}" && ! -f "${CONFIG_FILE}" ]]; then
    err "Kernel config file not found: ${CONFIG_FILE}"
    exit 1
  fi

  BASE_VERSION="v${RAW_VERSION#v}"
  COS_VERSION="$(
    echo "${BASE_VERSION}" | sed -E 's/^v?([0-9]+\.[0-9]+).*/\1/'
  )"
}

#######################################
# Checks host build tools and CodeQL CLI; only invokes sudo apt-get or
# downloads CodeQL CLI when --install-deps is explicitly passed.
# Globals:
#   CODEQL_BIN
#   CODEQL_CLI_URL
#   CODEQL_DIR
#   INSTALL_DEPS
#   WORKSPACE_DIR
#######################################
ensure_dependencies() {
  echo "[*] Step 1: Checking kernel build dependencies..."
  local required_cmds=(flex bison bc clang make zstd git pahole)
  local missing=()
  local cmd
  for cmd in "${required_cmds[@]}"; do
    if ! command -v "${cmd}" &>/dev/null; then
      missing+=("${cmd}")
    fi
  done

  if ((${#missing[@]} > 0)); then
    if ((INSTALL_DEPS)); then
      echo "    Installing missing build dependencies (${missing[*]})..."
      sudo apt-get update
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
        build-essential clang lld llvm flex bison bc libssl-dev libelf-dev \
        dwarves wget git unzip zstd curl coreutils cpio rsync
    else
      err "Missing required host build tools: ${missing[*]}"
      err "Install them manually or re-run with --install-deps."
      exit 1
    fi
  else
    echo "    All required build tools (${required_cmds[*]}) are installed."
  fi

  echo "[*] Step 2: Checking CodeQL CLI..."
  if [[ -z "${CODEQL_BIN:-}" ]] \
      && ! command -v codeql &>/dev/null \
      && [[ ! -x "${CODEQL_DIR}/codeql/codeql" ]]; then
    if ((INSTALL_DEPS)); then
      echo "    Downloading and extracting CodeQL CLI into ${CODEQL_DIR}..."
      mkdir -p "${CODEQL_DIR}"
      local zip_tmp="${WORKSPACE_DIR}/codeql-linux64.zip"
      wget -qO "${zip_tmp}" "${CODEQL_CLI_URL}"
      unzip -q "${zip_tmp}" -d "${CODEQL_DIR}"
      rm -f "${zip_tmp}"
    else
      err "CodeQL CLI not found in PATH or ${CODEQL_DIR}/codeql."
      err "Install CodeQL CLI, pass --codeql-bin, or pass --install-deps."
      exit 1
    fi
  fi
  resolve_codeql_bin
  "${CODEQL_BIN}" --version | head -n 1
}

#######################################
# Resolves and clones the upstream Linux stable repository.
# Globals:
#   BASE_VERSION
#   DB_PATH
#   KERNEL_DIR
#   KERNEL_VERSION
#   UPSTREAM_KERNEL_REPO
#   WORKSPACE_DIR
#######################################
checkout_upstream_kernel() {
  local t_start=${SECONDS}
  echo "[*] Resolving upstream kernel release for ${BASE_VERSION}..."

  if [[ "${BASE_VERSION}" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] \
      && git ls-remote --exit-code --refs --tags "${UPSTREAM_KERNEL_REPO}" \
        "refs/tags/${BASE_VERSION}" &>/dev/null; then
    KERNEL_VERSION="${BASE_VERSION}"
  else
    KERNEL_VERSION="$(
      git ls-remote --refs --tags "${UPSTREAM_KERNEL_REPO}" \
        "${BASE_VERSION}.*" \
        | awk -F/ '{print $3}' \
        | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
        | sort -V \
        | tail -n 1
    )"
    KERNEL_VERSION="${KERNEL_VERSION:-${BASE_VERSION}}"
  fi

  if [[ -z "${KERNEL_VERSION}" ]]; then
    err "Could not find any kernel tags matching ${BASE_VERSION}"
    exit 1
  fi

  echo "    Resolved to: ${KERNEL_VERSION}"
  KERNEL_DIR="${WORKSPACE_DIR}/linux_${KERNEL_VERSION}"
  DB_PATH="${WORKSPACE_DIR}/linux_codeql_db_${KERNEL_VERSION}"

  echo "[*] Step 3: Downloading Linux kernel (${KERNEL_VERSION})..."
  if [[ -f "${KERNEL_DIR}/.git/objects/info/alternates" ]]; then
    echo "    Removing non-standalone checkout (alternates): ${KERNEL_DIR}"
    rm -rf "${KERNEL_DIR}"
  fi
  if [[ ! -d "${KERNEL_DIR}" ]]; then
    git clone --depth 1 --branch "${KERNEL_VERSION}" \
      "${UPSTREAM_KERNEL_REPO}" "${KERNEL_DIR}"
  else
    echo "    Kernel directory exists at ${KERNEL_DIR}. Skipping clone."
  fi
  echo "    -> Step 3 (Kernel Clone) completed in $((SECONDS - t_start))s"
}

#######################################
# Cleans the checked-out kernel tree and applies universal source-level
# workarounds required for CodeQL's EDG C frontend on Linux 6.13+.
# Globals:
#   CCACHE_DIR
#   CCACHE_DISABLE
#   KERNEL_DIR
#######################################
prepare_kernel_source() {
  cd "${KERNEL_DIR}"
  git reset --hard
  git clean -fdx

  # Make sure ccache isn't wrapping the compiler for the extraction build.
  unset CCACHE_DIR
  export CCACHE_DISABLE=1

  # libbpf's Makefile forces -Werror (override CFLAGS += -Werror), and newer
  # clang versions error on warnings in libbpf.c, aborting resolve_btfids.
  if [[ -f tools/lib/bpf/Makefile ]] \
      && grep -q -- '-Werror' tools/lib/bpf/Makefile; then
    sed -i 's/ -Werror//g' tools/lib/bpf/Makefile
  fi

  # Linux 6.13+ rewrote include/linux/packing.h so pack_fields()/unpack_fields()
  # invoke CHECK_PACKED_FIELDS(fields), a 50-arm nested __builtin_choose_expr
  # pyramid (~1,275 assertions per call). CodeQL's EDG frontend materializes
  # all 50 arms into ~54k IR basic blocks, causing multi-hour SSA fixed-point
  # blowups. Replacing the compile-time assertion with (void)(fields) preserves
  # all runtime control and data flow while eliminating the synthetic CFG.
  if [[ -f include/linux/packing.h ]] \
      && grep -q 'CHECK_PACKED_FIELDS(fields);' include/linux/packing.h; then
    echo "    Neutralizing CHECK_PACKED_FIELDS in include/linux/packing.h..."
    sed -i 's/CHECK_PACKED_FIELDS(fields);/(void)(fields);/g' \
      include/linux/packing.h
  fi
}

#######################################
# Clears distro-specific certificate paths from .config so out-of-distro
# kernel builds do not fail on missing signing keys.
# Arguments:
#   None
#######################################
clear_distro_cert_keys() {
  if [[ -x scripts/config ]]; then
    echo "    Clearing distro-specific certificate paths in .config..."
    scripts/config --set-str SYSTEM_TRUSTED_KEYS ""
    scripts/config --set-str SYSTEM_REVOCATION_KEYS ""
  fi
}

#######################################
# Enables DWARF/BTF debug info (and optionally BPF syscall) via scripts/config.
# Arguments:
#   $1 - Optional "with-bpf" to also enable CONFIG_BPF_SYSCALL.
#######################################
enable_btf_kconfig() {
  local with_bpf="${1:-}"
  if [[ -x scripts/config ]]; then
    scripts/config --disable DEBUG_INFO_NONE
    scripts/config --enable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT
    scripts/config --enable DEBUG_INFO_BTF
    if [[ "${with_bpf}" == "with-bpf" ]]; then
      scripts/config --enable BPF_SYSCALL
    fi
  fi
}

#######################################
# Configures the upstream kernel tree according to --config, --defconfig,
# --cos-config, or the default COS-with-defconfig-fallback policy.
# Globals:
#   CONFIG_FILE
#   CONFIG_SOURCE_DESC
#   COS_VERSION
#   DEFCONFIG_TARGET
#   FORCE_COS_CONFIG
#######################################
configure_upstream_kernel() {
  make mrproper

  local make_cc=(LLVM=1 CC="clang -std=gnu11" HOSTCC="clang -std=gnu11")

  if [[ -n "${CONFIG_FILE}" ]]; then
    echo "    Using custom kernel config: ${CONFIG_FILE} (curl disabled)"
    cp -f "${CONFIG_FILE}" .config
    clear_distro_cert_keys
    make "${make_cc[@]}" olddefconfig
    if ! grep -q '^CONFIG_DEBUG_INFO_BTF=y' .config; then
      warn "CONFIG_DEBUG_INFO_BTF is not enabled in ${CONFIG_FILE}."
      echo "    Stage 2 BTF extraction requires CONFIG_DEBUG_INFO_BTF=y." >&2
    fi
    CONFIG_SOURCE_DESC="Custom config (${CONFIG_FILE})"
    return 0
  fi

  if [[ -n "${DEFCONFIG_TARGET}" ]]; then
    echo "    Using defconfig '${DEFCONFIG_TARGET}' + BTF (curl disabled)..."
    make "${make_cc[@]}" "${DEFCONFIG_TARGET}"
    enable_btf_kconfig
    clear_distro_cert_keys
    make "${make_cc[@]}" olddefconfig
    CONFIG_SOURCE_DESC="Upstream ${DEFCONFIG_TARGET} + BTF"
    return 0
  fi

  local cos_base="https://cos.googlesource.com/third_party/kernel/+/refs/heads"
  local config_url="${cos_base}/cos-${COS_VERSION}/arch/x86/configs/"
  config_url+="lakitu_defconfig?format=TEXT"
  local http_code="000"
  if command -v curl &>/dev/null; then
    http_code="$(
      curl -sL -w "%{http_code}" "${config_url}" \
        -o downloaded_config.b64 || echo "000"
    )"
  fi

  if [[ "${http_code}" == "200" && -s downloaded_config.b64 ]]; then
    echo "    Fetched public COS lakitu_defconfig (cos-${COS_VERSION})."
    base64 --decode < downloaded_config.b64 \
      > arch/x86/configs/lakitu_defconfig
    rm -f downloaded_config.b64
    make "${make_cc[@]}" lakitu_defconfig
    clear_distro_cert_keys
    make "${make_cc[@]}" olddefconfig
    CONFIG_SOURCE_DESC="Upstream Stable + COS lakitu_defconfig"
    CONFIG_SOURCE_DESC+=" (cos-${COS_VERSION})"
    return 0
  fi

  rm -f downloaded_config.b64
  if ((FORCE_COS_CONFIG)); then
    err "Failed to download COS lakitu_defconfig from ${config_url}" \
      "(HTTP ${http_code})."
    exit 1
  fi

  warn "COS lakitu_defconfig unavailable for cos-${COS_VERSION}" \
    "(HTTP ${http_code});"
  echo "    falling back to upstream defconfig + BTF + BPF_SYSCALL." >&2
  make "${make_cc[@]}" defconfig
  enable_btf_kconfig "with-bpf"
  clear_distro_cert_keys
  make "${make_cc[@]}" olddefconfig
  CONFIG_SOURCE_DESC="Upstream defconfig + BTF + BPF_SYSCALL (fallback)"
}

#######################################
# Builds the upstream kernel CodeQL database via 'codeql database create'.
#
# Passes universal EDG C frontend compatibility flags across Linux 6.1-7.0+:
#   - LLVM=1 CC="clang -std=gnu11 ...": avoids GCC-only named address spaces
#     (__seg_gs/__seg_fs) in arch/x86/include/asm/percpu.h.
#   - -D__typeof_unqual__=__typeof__: rewrites C23 __typeof_unqual__ (6.10+)
#     for EDG, avoiding per-TU error-limit aborts.
#   - --gnu_version 140000, --error_limit=10000, -Dnonstring=__unused__:
#     enables modern GNU C extensions and kernel attribute compatibility.
# Globals:
#   CODEQL_BIN
#   CODEQL_RAM_OPT
#   CODEQL_THREADS_OPT
#   DB_CREATE_CMD
#   DB_PATH
#   KERNEL_DIR
#   KERNEL_VERSION
#######################################
build_codeql_database() {
  local t_start=${SECONDS}
  local ram_mb
  ram_mb="${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"

  echo "[*] Step 5: Building the CodeQL database for ${KERNEL_VERSION}..."
  rm -rf "${DB_PATH}"

  cat > "${KERNEL_DIR}/build_wrapper.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
make LLVM=1 \
  CC="clang -std=gnu11 -D__typeof_unqual__=__typeof__ -Wno-error -fno-builtin-wcslen" \
  HOSTCC="clang -std=gnu11" \
  KCFLAGS="-Wno-error -fno-builtin-wcslen -D__typeof_unqual__=__typeof__" \
  -j"$(nproc)"
EOF
  chmod +x "${KERNEL_DIR}/build_wrapper.sh"

  DB_CREATE_CMD=(
    "${CODEQL_BIN}" database create "${DB_PATH}"
    --language=cpp
    "--command=${KERNEL_DIR}/build_wrapper.sh"
    "--threads=${CODEQL_THREADS_OPT}"
    "--ram=${ram_mb}"
    --overwrite
    --extractor-option "cpp.frontend_options=--gnu_version"
    --extractor-option "cpp.frontend_options=140000"
    --extractor-option "cpp.frontend_options=--error_limit=10000"
    --extractor-option "cpp.frontend_options=-D__typeof_unqual__=__typeof__"
    --extractor-option "cpp.frontend_options=-Dnonstring=__unused__"
  )
  "${DB_CREATE_CMD[@]}"
  local elapsed=$((SECONDS - t_start))
  echo "    -> Step 5 (codeql database create) completed in ${elapsed}s"
}

#######################################
# Saves kernel.config and BUILD_INFO.txt inside DB_PATH for archival reuse.
# Globals:
#   CODEQL_BIN
#   CONFIG_SOURCE_DESC
#   DB_CREATE_CMD
#   DB_PATH
#   KERNEL_DIR
#   KERNEL_VERSION
#######################################
write_build_provenance() {
  if [[ -f "${KERNEL_DIR}/.config" ]]; then
    cp -f "${KERNEL_DIR}/.config" "${DB_PATH}/kernel.config"
  fi

  local git_sha git_url codeql_ver build_cmd
  git_sha="$(
    git -C "${KERNEL_DIR}" rev-parse HEAD 2>/dev/null || echo "unknown"
  )"
  git_url="$(
    git -C "${KERNEL_DIR}" config remote.origin.url 2>/dev/null \
      || echo "unknown"
  )"
  codeql_ver="$("${CODEQL_BIN}" --version | head -n 1 || echo "unknown")"
  build_cmd="$(
    grep -vE '^(#|set |cd )' "${KERNEL_DIR}/build_wrapper.sh" \
      | tr '\n' ' ' \
      | sed 's/  */ /g' || true
  )"

  cat > "${DB_PATH}/BUILD_INFO.txt" <<EOF
================================================================================
Linux Kernel CodeQL Database Build Provenance
================================================================================
Kernel Tag / Version : ${KERNEL_VERSION}
Kernel Variant       : ${CONFIG_SOURCE_DESC}
Git Commit SHA       : ${git_sha}
Git Remote URL       : ${git_url}
Build Date (UTC)     : $(date -u +"%Y-%m-%dT%H:%M:%SZ")
CodeQL CLI Version   : ${codeql_ver}

Kernel Build Command (build_wrapper.sh):
  ${build_cmd}

CodeQL Database Creation Command:
  ${DB_CREATE_CMD[*]}
================================================================================
EOF
}

#######################################
# Entry point: checks out, configures, builds, and verifies a kernel CodeQL DB.
# Globals:
#   CODEQL_BIN
#   CODEQL_RAM_OPT
#   CODEQL_SEARCH_PATH
#   CODEQL_THREADS_OPT
#   DB_PATH
#   KERNEL_DIR
#   REPO_ROOT
#   SKIP_PREFLIGHT_TESTS
#   TEST_CONFIG_OPT
#   WORKSPACE_DIR
# Arguments:
#   "$@" - Command-line arguments.
#######################################
main() {
  local start_time=${SECONDS}
  parse_args "$@"

  mkdir -p "${WORKSPACE_DIR}"
  echo "Setting up workspace in ${WORKSPACE_DIR}"
  cd "${WORKSPACE_DIR}"

  ensure_dependencies
  checkout_upstream_kernel

  echo "[*] Step 4: Cleaning kernel and preparing configuration..."
  local t_config_start=${SECONDS}
  prepare_kernel_source
  configure_upstream_kernel
  local cfg_elapsed=$((SECONDS - t_config_start))
  echo "    -> Step 4 (Kernel Config) completed in ${cfg_elapsed}s"
  local cfg_re='CC_HAS_NAMED_AS|CC_HAS_ASM_INLINE'
  cfg_re+='|CC_HAS_TYPEOF_UNQUAL|DEBUG_INFO_BTF'
  grep -E "${cfg_re}" .config || true

  build_codeql_database
  write_build_provenance

  echo "[+] Success! CodeQL database created at ${DB_PATH}"
  echo "    Total build time: $(fmt_duration $((SECONDS - start_time)))"

  if ((!SKIP_PREFLIGHT_TESTS)) \
      && [[ -f "${REPO_ROOT}/codeql_db_test/test_codeql_db.py" ]]; then
    echo ""
    echo "[*] Step 6: Running codeql_db_test pre-flight verification..."
    local pytest_args=(
      "${REPO_ROOT}/codeql_db_test"
      -v
      --codeql-db "${DB_PATH}"
      --codeql-bin "${CODEQL_BIN}"
      --threads "${CODEQL_THREADS_OPT}"
      --ram "${CODEQL_RAM_OPT:-$(default_codeql_ram_mb)}"
    )
    if [[ -f "${KERNEL_DIR}/vmlinux" ]]; then
      pytest_args+=(--vmlinux "${KERNEL_DIR}/vmlinux")
    fi
    if [[ -n "${TEST_CONFIG_OPT}" ]]; then
      pytest_args+=(--test-config "${TEST_CONFIG_OPT}")
    fi
    if [[ -n "${CODEQL_SEARCH_PATH}" ]]; then
      pytest_args+=(--search-path "${CODEQL_SEARCH_PATH}")
    fi
    python3 -m pytest "${pytest_args[@]}"
  fi
}

main "$@"
