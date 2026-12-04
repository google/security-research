# Linux Kernel Security Research Dashboard

The **Linux Kernel Security Research Dashboard** builds a unified, queryable
SQLite database (`kernel_dashboard_v<version>.db`) for any compiled Linux
kernel and provides **6 analysis CLI tools** for vulnerability triage,
attack-surface reachability, privilege-gate verification, and heap/struct
lifecycle inspection.

## What You Can Do With It

- **Attack-Surface Reachability (`find_paths.py`)**: Find shortest call chains
  from syscalls (`__do_sys_*`) and non-syscall entry points (`compat_syscall`,
  `page_fault`, `net_rx`, `vfs_writeback`, `vfs_reclaim`, `io_uring`,
  `bpf_entry`, `device_usb`) across direct calls, indirect function-pointer
  tables (`ops_targets`), and deferred/asynchronous callbacks (`async_edges`).
- **Privilege & Precondition Verification (`check_privilege.py`)**: Determine
  whether a function or line is reachable by an unprivileged user or gated by
  `capable()` / `ns_capable()`, `.open`/`.proc_open` handle-acquisition gates,
  Generic Netlink flags, `Kconfig` options, or runtime tunables (`sysctl` /
  module parameters).
- **Call & Vtable Neighborhood Inspection (`inspect_calls.py`)**: Inspect
  callers, callees, operations-table registrations (`file_operations`,
  `proto_ops`, `genl_ops`, etc.), sibling callbacks, and async callback edges.
- **Struct Layout & Heap Lifecycle Analysis (`inspect_struct.py`)**: Inspect
  exact struct byte/bitfield layouts cross-checked against `vmlinux` BTF debug
  info, heap allocation sites (`kmalloc`/`kcalloc`/flexible arrays with size
  and `GFP_*` ranges), and capability-gated `read`/`write`/`exec` field
  accesses.
- **Symbol Resolution & Annotated Source (`locate_function.py`, `fetch_body.py`)**:
  Disambiguate static symbols across translation units, diagnose why an
  uncompiled function was excluded by `Kconfig`, and retrieve line-numbered C
  source with inline `[GATE]`, `[CALLEE]`, `[KCONFIG]`, and `[SYZKALLER]`
  annotations.

## Architecture

```text
Linux Kernel Source + .config + vmlinux (BTF)
  │
  ├──► scripts/build_codeql_db.sh ──► CodeQL DB ──► codeql_db_test/ (28 checks)
  │                                       │
  │                                       ▼
  │                         queries/ (16 CodeQL queries -> CSV)
  │                                       │
  │                                       ▼
  ├──► data/btf_data/           (vmlinux BTF -> types)              ──┐
  ├──► data/codeql_importers/   (15 importers -> 17 CodeQL tables)  ──┼──► kernel_dashboard_v<ver>.db
  ├──► data/kconfig/            (Kbuild/Kconfig -> configs/symbols) ──┤          │
  ├──► data/git_log/            (Git history + bodies -> git_log)   ──┤          ├──► data_test/ (90 checks)
  └──► data/syzkaller_coverage/ (optional coverage reports)         ──┘          └──► tools/ (6 analysis CLIs)
```

## Repository Layout

| Directory | Documentation | Purpose |
| :--- | :--- | :--- |
| **`scripts/`** | [`scripts/README.md`](scripts/README.md) | End-to-end build, query execution, BQRS decoding, and full DB pipeline scripts |
| **`queries/`** | [`queries/README.md`](queries/README.md) | 16 CodeQL queries and shared `.qll` libraries for call graphs, ops/async edges, allocations, structs, conditions, macros, and configs |
| **`data/`** | [`data/README.md`](data/README.md) | Data ingestion pipelines (`btf_data/`, `codeql_importers/`, `kconfig/`, `git_log/`, `syzkaller_coverage/`) and shared helpers (`lib/`) |
| **`tools/`** | [`tools/README.md`](tools/README.md) | Six Python CLI tools and shared `tools/lib/` libraries for querying the unified SQLite DB |
| **`codeql_db_test/`** | [`codeql_db_test/README.md`](codeql_db_test/README.md) | 6-domain (28-check) intrinsic health test suite for raw Linux kernel CodeQL databases |
| **`data_test/`** | [`data_test/README.md`](data_test/README.md) | 90-check per-query and unified SQLite data-quality test suite with BTF and compiled-C recall checks |

## Quickstart

### 1. Build a Unified Dashboard Database

Run the end-to-end 8-stage pipeline (kernel checkout & CodeQL DB creation, BTF
extraction, `codeql_db_test`, all 16 CodeQL queries, SQLite import + Kconfig,
Git log metadata, optional Syzkaller coverage, and `data_test`):

```bash
# Build upstream Linux 6.18.55 end-to-end:
scripts/build_dashboard_full_db.sh --kernel 6.18.55

# Or supply a local kernel .config (no network config fetch):
scripts/build_dashboard_full_db.sh --kernel 6.18.55 --config /path/to/kernel.config

# Or reuse an existing CodeQL database and kernel checkout:
scripts/build_dashboard_full_db.sh \
  --kernel 6.18.55 \
  --codeql-db ~/kernel_codeql_workspace/linux_codeql_db_v6.18.55 \
  --kernel-repo ~/kernel_codeql_workspace/linux_v6.18.55
```

See [`scripts/README.md`](scripts/README.md) for prerequisites, offline
`--codeql-search-path`, `--defconfig`, and custom `--test-config` options.

### 2. Query the Database with the CLI Tools

Run any CLI tool from the `dashboard/` root (`python3 -m tools.<tool>`):

```bash
# Locate a function (or diagnose which Kconfig disabled it):
python3 -m tools.locate_function --db kernel_dashboard_v6.18.55.db --name vfs_read

# Find shortest syscall / entry paths to a function or file:line:
python3 -m tools.find_paths --db kernel_dashboard_v6.18.55.db --target sk_setsockopt

# Check least-privileged paths and capability / Kconfig / tunable gates:
python3 -m tools.check_privilege --db kernel_dashboard_v6.18.55.db --target do_sys_openat2

# Inspect direct, ops-table (vtable), and async callers/callees:
python3 -m tools.inspect_calls --db kernel_dashboard_v6.18.55.db --target tcp_sendmsg --both

# Inspect struct layout (CodeQL + BTF), heap allocations, and field accesses:
python3 -m tools.inspect_struct --db kernel_dashboard_v6.18.55.db --struct msg_msg

# Fetch line-numbered C source with inline gate/callee/Kconfig annotations:
python3 -m tools.fetch_body --db kernel_dashboard_v6.18.55.db --target vfs_write --annotate
```

See [`tools/README.md`](tools/README.md) for all flags and JSON output schemas.

### 3. Run Tests

```bash
# Fast unit tests for all data ingestion pipelines and CLI tools (no DB required):
python3 -m pytest data/ tools/tests/

# Validate a raw Linux kernel CodeQL database (28 intrinsic + BTF checks):
python3 -m pytest codeql_db_test -v \
  --codeql-db /path/to/linux_codeql_db_v6.18.55 \
  --btf-db /path/to/kernel_dashboard_v6.18.55.db

# Validate a built unified SQLite database (90 data-quality checks):
python3 -m pytest data_test -v \
  --sqlite-db /path/to/kernel_dashboard_v6.18.55.db \
  --kernel 6.18.55 \
  --kernel-src-dir /path/to/linux_v6.18.55
```

## Unified SQLite Database Tables

A complete `kernel_dashboard_v<version>.db` contains **20 core tables** (plus
5 optional Syzkaller tables when `--syzkaller-coverage` is supplied):

- **BTF & Structs**: `types` (vmlinux BTF), `struct_locations`, `struct_fields`,
  `field_access`
- **Heap Allocations**: `allocs`, `kmalloc_calls`
- **Call Graph & Entry Reachability**: `function_locations`, `locations`,
  `edges`, `ops_targets`, `async_edges`, `syscall_node`, `entry_node`
- **Privilege, Preconditions & Macros**: `conditions`, `conditions_node`,
  `configs`, `kconfig_symbols`, `macro_locations`, `macroinvocation_locations`
- **Source & History**: `git_log`
- **Optional Syzkaller Coverage**: `file_path`, `syzk_cov`, `syzk_prog`,
  `syzk_sys`, `syscalls`
