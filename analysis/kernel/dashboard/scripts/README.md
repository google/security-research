# Kernel Dashboard Build & Analysis Scripts

End-to-end shell scripts for building Linux kernel CodeQL databases, executing
all 16 dashboard CodeQL queries, populating a unified SQLite database
(`kernel_dashboard_v<version>.db`), and running `codeql_db_test` and
`data_test`.

## Prerequisites

- **Kernel build toolchain** (only required for Stage 1 / `build_codeql_db.sh`):
  `clang`, `lld`, `llvm`, `make`, `flex`, `bison`, `bc`, `pahole` (`dwarves`),
  `libssl-dev`, `libelf-dev`, `git`, `zstd`
- **BTF extraction tools**: `bpftool`, `readelf` (or `llvm-readelf`)
- **CodeQL CLI**: `codeql` in `PATH`, `${WORKSPACE_DIR}/codeql-home/codeql`,
  or passed via `--codeql-bin` / `CODEQL_BIN`
- **Python 3.10+** with `pytest`, `GitPython`, and `lxml`

## Scripts Overview

| Script | Purpose |
| :--- | :--- |
| `build_dashboard_full_db.sh` | End-to-end 8-stage pipeline producing `kernel_dashboard_v<ver>.db` |
| `build_codeql_db.sh` | Checkout, configure, compile, and extract a Linux kernel CodeQL DB |
| `run_codeql_queries.sh` | Run all 16 queries (or one `--query`), decode CSVs, and run `data_test` |
| `convert_bqrs_results.sh` | Decode `.bqrs` result file(s) to `.csv` |
| `lib/common.sh` | Shared constants, `CODEQL_BIN` resolution, and workspace helpers |

## Quickstart

### 1. Build a Complete Unified Dashboard Database (End-to-End)

```bash
# Build upstream Linux 6.18.55 from scratch and produce a validated SQLite DB:
scripts/build_dashboard_full_db.sh --kernel 6.18.55

# Use a local kernel .config (disables any network config fetch / curl):
scripts/build_dashboard_full_db.sh --kernel 6.18.55 --config /path/to/kernel.config

# Use an upstream make defconfig target (disables curl; enables BTF automatically):
scripts/build_dashboard_full_db.sh --kernel 7.0 --defconfig x86_64_defconfig
```

### 2. Reuse an Existing CodeQL Database & Kernel Checkout

```bash
scripts/build_dashboard_full_db.sh \
  --kernel 6.18.55 \
  --codeql-db ~/kernel_codeql_workspace/linux_codeql_db_v6.18.55 \
  --kernel-repo ~/kernel_codeql_workspace/linux_v6.18.55 \
  --results-dir /tmp/dashboard_run \
  --threads 16 \
  --ram 32768
```

### 3. Run a Single CodeQL Query with Per-Query Validation

```bash
scripts/run_codeql_queries.sh \
  --codeql-db ~/kernel_codeql_workspace/linux_codeql_db_v6.18.55 \
  --btf-db /tmp/dashboard_run/kernel_dashboard_v6.18.55.db \
  --query allocs.ql \
  --output /tmp/single_query_out
```

## Configuration & Offline Options

- **Kernel `.config` policy (`build_codeql_db.sh`)**:
  - `--config <path>`: copies your `.config` and runs `olddefconfig` (no `curl`).
  - `--defconfig <name>`: runs `make LLVM=1 <name>` with BTF enabled (no `curl`).
  - `--cos-config`: strictly fetches public Container-Optimized OS `lakitu_defconfig`.
  - Default (no config flag): tries public COS `lakitu_defconfig` for the kernel's
    `cos-<X.Y>` branch and falls back cleanly to `defconfig` + BTF + `BPF_SYSCALL`
    if unavailable (e.g., offline or newer kernel branches).
- **Opt-in dependency installation**: `build_codeql_db.sh` never invokes `sudo`
  or downloads CodeQL CLI unless `--install-deps` is explicitly passed.
- **Offline CodeQL packs**: pass `--codeql-search-path <dir>` to resolve
  `codeql/cpp-all` from a local pack directory and skip `codeql pack install`.
- **Custom build-profile test overrides**: pass `--test-config <path.json>` to
  customize `codeql_db_test` and `data_test` thresholds for out-of-tree modules
  or custom kernel configurations:

  ```json
  {
    "codeql_db_test": {
      "ast_corruption_warn_limit": 0
    },
    "data_test": {
      "extra_cap_source_tokens": [],
      "async_mechanism_min_counts": {}
    }
  }
  ```

- **Environment variables**: `WORKSPACE_DIR`, `CODEQL_BIN`, `CODEQL_SEARCH_PATH`,
  `CODEQL_THREADS`, `CODEQL_RAM`, `READELF_BIN`, `AUTO_UPGRADE_CODEQL=1`.
