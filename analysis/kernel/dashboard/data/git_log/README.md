# Git Commit Metadata & Function Source Dumper (`data/git_log/`)

[`git_log_dump.py`](git_log_dump.py) enriches the functions extracted by CodeQL (`function_locations` table) with their latest Git commit hash, author timestamp, and raw C source code from the Linux kernel Git repository (`git_log` table).

---

## 1. End-to-End Processing Pipeline

```text
SQLite `function_locations`              Linux Kernel Git Repo (--repo_dir)
(function_name, file_path, start, end)                  │
  │                                                     ├─► setup_repository()
  │                                                     │     ├── Unshallow if --is-shallow-repository
  │                                                     │     └── git commit-graph write --changed-paths
  ▼                                                     ▼
filter_tracked_locations() ◄─────── git -C <repo> ls-files + _is_non_runtime_path()
  │
  ▼
run_parallel_git_log()
  └── ThreadPoolExecutor (--no_cpu workers) ──► git log -n 1 --format="<spec>,%at,%H" --no-patch -L <spec>
  │
  ▼
parse_git_log_records() ◄────────── Per-file source slice file_lines[start_line - 1 : end_line]
  │
  ▼
SQLite `git_log` Table (start_line, end_line, file_path, author_date, commit, data, function_name)
```

---

## 2. Step-by-Step Processing Logic

### Step 1: Repository Preparation & Commit-Graph Acceleration (`setup_repository`)
Running `git log -L <start>,<end>:<file>` across 50,000+ kernel functions on a raw repository is prohibitively slow without commit-graph bloom filters, and fails outright on shallow (`--depth 1`) clones:
1. Checks `git rev-parse --is-shallow-repository`; if `"true"`, runs `git fetch --unshallow` to retrieve full commit history.
2. Enables `core.commitGraph = true` and `commitGraph.readChangedPaths = true`.
3. Runs `git commit-graph write --reachable --changed-paths` so Git can skip commits that did not touch `<file>` in $O(1)$ time via changed-path Bloom filters.

### Step 2: Runtime Scope & Tracked File Filtering (`filter_tracked_locations`)
CodeQL databases can include functions from build-time generated files (such as `arch/x86/lib/inat-tables.c` or `lib/oid_registry_data.c`) or non-runtime pre-boot/host paths (`arch/*/boot/*`, `drivers/firmware/efi/libstub/*`, `*/vdso/*`, `*/purgatory/*`, `scripts/*`, `tools/*`, `samples/*`, `usr/*`, `Documentation/*`):
1. Runs `git -C <repo_folder> ls-files` to build an in-memory `tracked_files` set.
2. Filters `function_locations` to runtime kernel functions (`not _is_non_runtime_path(file_path)`) whose `file_path` is tracked in Git.
3. Computes `match_percentage = matched_count / total_count * 100`:
   - If `matched_count < total_count` and `--force` is not set, prompts interactively on a TTY or aborts automatically if `match_percentage < 95.0%`.

### Step 3: Parallel `git log -L` Execution (`run_parallel_git_log`)
1. Deduplicates `(start_line, end_line, file_path)` spans across `function_locations` into unique `<start_line>,<end_line>:<file_path>` coordinates:
   ```text
   450,479:fs/read_write.c
   266,268:include/linux/compiler.h
   ```
2. Runs a bounded `concurrent.futures.ThreadPoolExecutor` (`--no_cpu` worker threads, `GIT_OPTIONAL_LOCKS=0`, with clean child `Popen` teardown on `SIGINT`/`SIGTERM`) invoking `git` directly per span without requiring GNU `parallel`:
   ```bash
   git --no-pager log -n 1 --format="<spec>,%at,%H" --no-patch -L "<spec>"
   ```
   Each worker emits a single CSV-like line containing the input coordinates followed by the latest commit's Unix author timestamp (`%at`) and 40-char SHA (`%H`):
   ```text
   450,479:fs/read_write.c,1680000000,11223344556677889900aabbccddeeff11223344
   ```

### Step 4: Output Parsing & Function Source Extraction (`parse_git_log_records`)
1. Replaces `:` with `,` in each output line and splits into 5 fields:
   - `start_line = int(chunks[0])`
   - `end_line = int(chunks[1])`
   - `file_path = chunks[2]`
   - `author_date = int(chunks[3])`
   - `commit = chunks[4]`
2. Groups entries by `file_path` so each source file is read from disk once and released immediately (keeping peak RAM bounded), slices `function_code = "".join(file_lines[start_line - 1 : end_line])`, and bulk-inserts `(start_line, end_line, file_path, author_date, commit, function_code, function_name)` into `git_log`.

---

## 3. SQLite Schema (`git_log`) & Usage

| Column | Type | Description |
| :--- | :--- | :--- |
| `start_line` | `UNSIGNED BIG INT` | 1-based starting line of the function (part of `PRIMARY KEY`). |
| `end_line` | `UNSIGNED BIG INT` | 1-based ending line of the function (part of `PRIMARY KEY`). |
| `file_path` | `TEXT` | Relative kernel source file path (part of `PRIMARY KEY`). |
| `author_date` | `UNSIGNED BIG INT` | Unix epoch timestamp (`%at`) of the last commit modifying this function. |
| `commit` | `VARCHAR(40)` | 40-character Git SHA (`%H`) of the last commit modifying this function. |
| `data` | `TEXT` | Raw C source code of the function (`lines[start_line-1 : end_line]`). |
| `function_name` | `TEXT` | Function name from `function_locations` (part of `PRIMARY KEY`, indexed by `(function_name, file_path)` and `(file_path, start_line, end_line)`). |

```bash
# Populate git_log in the unified database:
python3 -m data.git_log.git_log_dump \
  --repo_dir /path/to/linux \
  --codeql_db /path/to/kernel_dashboard.db \
  --db_file /path/to/kernel_dashboard.db \
  --no_cpu 32 --force

# Run unit tests:
pytest data/git_log/tests -v
```
