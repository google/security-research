#!/usr/bin/env python3
"""Dumps Git log commit metadata and source code into an SQLite database."""

import argparse
from collections import defaultdict
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import logging
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Optional

import git

from data.lib.db import open_sqlite_db
from data.lib.validation import (
    can_create_file,
    can_read_dir,
    can_read_file,
    resolve_cli_tool,
    verify_cli_tools,
)

GIT = resolve_cli_tool("GIT_BIN", ("git",), "/usr/bin/git")
_PROGRESS_LOG_INTERVAL = 10000


def _resolve_repo_git_bin(repo: git.repo.base.Repo) -> str:
    """Returns an explicit git binary configured on `repo`, or module `GIT`."""
    exe = getattr(
        getattr(repo, "git", None), "GIT_PYTHON_GIT_EXECUTABLE", None
    )
    if isinstance(exe, str) and exe and exe != "git":
        return exe
    return GIT


def setup_git_log_schema(con: sqlite3.Connection) -> None:
    """Sets up the git_log table schema in SQLite database."""
    con.execute("PRAGMA journal_mode = OFF;")
    con.execute("PRAGMA synchronous = OFF;")
    con.execute("DROP TABLE IF EXISTS git_log;")
    con.execute("""CREATE TABLE git_log (
                start_line UNSIGNED BIG INT NOT NULL,
                end_line UNSIGNED BIG INT NOT NULL,
                file_path TEXT NOT NULL,
                author_date UNSIGNED BIG INT NOT NULL,
                `commit` VARCHAR(40) NOT NULL,
                data TEXT NOT NULL,
                function_name TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (file_path, start_line, end_line)
            );""")
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_git_log_fn_file "
        "ON git_log(function_name, file_path);"
    )
    logging.info("Git Log table created in DB.")


def filter_tracked_locations(
    repo_folder: str,
    function_locations: list,
    force: bool,
    git_bin: Optional[str] = None,
) -> list:
    """Filters function locations to those tracked in git."""
    git_exe = git_bin or GIT
    res = subprocess.run(
        [git_exe, "-C", repo_folder, "ls-files"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    tracked_files = (
        set(res.stdout.splitlines())
        if (res.returncode == 0 and res.stdout)
        else set()
    )

    valid_locations = (
        [loc for loc in function_locations if loc[1] in tracked_files]
        if tracked_files
        else function_locations
    )

    total_count = len(function_locations)
    matched_count = len(valid_locations)
    match_percentage = (
        (matched_count / total_count * 100) if total_count > 0 else 0.0
    )

    logging.info(
        "Functions in CodeQL DB: %d, "
        "Functions matched in Git repository: %d (%.2f%%)",
        total_count,
        matched_count,
        match_percentage,
    )

    if matched_count < total_count and not force:
        unmatched_count = total_count - matched_count
        logging.warning(
            "CodeQL database may have been generated against a different "
            "commit! %d functions could not be found in the repository.",
            unmatched_count,
        )
        if sys.stdin.isatty():
            ans = (
                input("Do you want to continue anyway? [y/N]: ").strip().lower()
            )
            if ans not in ("y", "yes"):
                logging.error("Aborting due to repository commit mismatch.")
                sys.exit(1)
        elif match_percentage < 95.0:
            logging.error(
                "Match percentage (%.2f%%) is below 95%% and --force was "
                "not specified. Aborting.",
                match_percentage,
            )
            sys.exit(1)

    return valid_locations


class _ParallelGitLogRunner:
    """Runs bounded-thread `git log -L` workers with clean signal teardown."""

    def __init__(
        self, repo_folder: str, git_bin: str, specs: list[str]
    ) -> None:
        self._repo_folder = repo_folder
        self._git_bin = git_bin
        self._specs = specs
        self._lock = threading.Lock()
        self._active_procs: set[subprocess.Popen[bytes]] = set()
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """Signals workers to stop and terminates active git subprocesses."""
        self._stop_event.set()
        with self._lock:
            procs = list(self._active_procs)
        for proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass
        for proc in procs:
            try:
                proc.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass

    def _run_one(
        self, spec: str, child_env: dict[str, str]
    ) -> tuple[list[str], bool]:
        """Executes `git log -n 1 -L` for a single span."""
        if self._stop_event.is_set():
            return [], False

        safe_fmt_spec = spec.replace("%", "%%")
        cmd = [
            self._git_bin,
            "--no-pager",
            "log",
            "-n",
            "1",
            f"--format={safe_fmt_spec},%at,%H",
            "--no-patch",
            "-L",
            spec,
        ]
        with subprocess.Popen(
            cmd,
            cwd=self._repo_folder,
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            with self._lock:
                self._active_procs.add(proc)
                should_stop = self._stop_event.is_set()
            try:
                if should_stop:
                    proc.terminate()
                    proc.wait(timeout=5)
                    return [], False
                stdout_bytes, _ = proc.communicate()
            finally:
                with self._lock:
                    self._active_procs.discard(proc)

            if proc.returncode != 0:
                return [], True

        stdout_text = stdout_bytes.decode("utf-8", errors="ignore")
        lines = [
            line
            for line in stdout_text.splitlines(keepends=True)
            if line.strip()
        ]
        return lines, False

    def _worker_loop(
        self,
        spec_iter: Iterator[str],
        child_env: dict[str, str],
        progress: list[int],
        start_time: float,
    ) -> tuple[list[str], int]:
        """Pulls specs sequentially from `spec_iter` until exhausted."""
        lines: list[str] = []
        failed = 0
        total = len(self._specs)
        while not self._stop_event.is_set():
            with self._lock:
                spec = next(spec_iter, None)
            if spec is None:
                break
            entry_lines, did_fail = self._run_one(spec, child_env)
            if did_fail:
                failed += 1
            elif entry_lines:
                lines.extend(entry_lines)

            with self._lock:
                progress[0] += 1
                done = progress[0]
            if done % _PROGRESS_LOG_INTERVAL == 0:
                elapsed = time.monotonic() - start_time
                logging.info(
                    "Git log progress: %d / %d spans (%.1f%%, %.1fs)",
                    done,
                    total,
                    done / total * 100.0,
                    elapsed,
                )
        return lines, failed

    @contextmanager
    def _sigterm_guard(self) -> Iterator[None]:
        """Installs a temporary SIGTERM handler when on the main thread."""
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _handle_sigterm(_signum: int, _frame: object) -> None:
            self.stop()
            raise KeyboardInterrupt("Received SIGTERM")

        signal.signal(signal.SIGTERM, _handle_sigterm)
        try:
            yield
        finally:
            signal.signal(signal.SIGTERM, prev_sigterm)

    def run(self, no_cpu: int) -> tuple[list[str], int]:
        """Runs bounded worker threads and returns output lines and errors."""
        worker_count = max(1, min(no_cpu, len(self._specs)))
        child_env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
        spec_iter = iter(self._specs)
        progress = [0]
        start_time = time.monotonic()

        all_lines: list[str] = []
        total_failed = 0
        with self._sigterm_guard():
            try:
                with ThreadPoolExecutor(max_workers=worker_count) as pool:
                    futures = [
                        pool.submit(
                            self._worker_loop,
                            spec_iter,
                            child_env,
                            progress,
                            start_time,
                        )
                        for _ in range(worker_count)
                    ]
                    for future in futures:
                        worker_lines, worker_failed = future.result()
                        all_lines.extend(worker_lines)
                        total_failed += worker_failed
            except KeyboardInterrupt:
                self.stop()
                raise

        return all_lines, total_failed


def _is_safe_git_log_loc(repo_folder: str, loc: tuple) -> bool:
    """Returns True if a location tuple is safe to pass to `git log -L`."""
    rel_path = str(loc[1])
    if (
        not rel_path
        or rel_path.startswith("-")
        or any(ch in rel_path for ch in (",", "%", "\n", "\r"))
    ):
        return False
    try:
        start_line, end_line = int(loc[2]), int(loc[3])
    except (TypeError, ValueError):
        return False
    if start_line < 1 or end_line < start_line:
        return False
    return _resolve_repo_file(repo_folder, rel_path) is not None


def run_parallel_git_log(
    repo_folder: str,
    function_locations: list,
    no_cpu: int,
    git_bin: Optional[str] = None,
) -> list[str]:
    """Runs parallel git log for deduplicated function spans via threads."""
    git_exe = git_bin or GIT
    safe_locations = [
        loc
        for loc in function_locations
        if _is_safe_git_log_loc(repo_folder, loc)
    ]
    skipped = len(function_locations) - len(safe_locations)
    if skipped:
        logging.warning(
            "Skipped %d location(s) with invalid or out-of-repo paths.",
            skipped,
        )
    unique_specs = list(
        dict.fromkeys(
            f"{int(loc[2])},{int(loc[3])}:{loc[1]}" for loc in safe_locations
        )
    )
    if not unique_specs:
        logging.critical(
            "Log data is missing. Something wrong with command execution!"
        )
        raise ValueError("No function spans provided for git log.")

    worker_count = max(1, min(no_cpu, len(unique_specs)))
    logging.info(
        "Running %s log -L across %d unique spans (%d total locations) "
        "with %d worker threads.",
        git_exe,
        len(unique_specs),
        len(function_locations),
        worker_count,
    )

    runner = _ParallelGitLogRunner(repo_folder, git_exe, unique_specs)
    log_data, failed_jobs = runner.run(worker_count)
    if failed_jobs:
        logging.warning(
            "Parallel git log completed with %d failed sub-jobs.", failed_jobs
        )
    logging.info(
        "Parallel git log complete; collected %d lines.", len(log_data)
    )

    if not log_data:
        logging.critical(
            "Log data is missing. Something wrong with command execution!"
        )
        raise ValueError("No git log output collected.")

    return log_data


def _parse_raw_log_entries(
    log_data: list[str],
) -> dict[str, list[tuple[int, int, int, str]]]:
    """Parses raw git log CSV lines and groups entries by file path."""
    entries_by_file: dict[str, list[tuple[int, int, int, str]]] = defaultdict(
        list
    )
    for log_entry in log_data:
        chunks = log_entry.replace(":", ",").split(",")
        if len(chunks) < 5:
            logging.critical("Can't get log entry parsed: %s", log_entry)
            raise ValueError(f"Malformed git log entry: {log_entry!r}")

        start_line = int(chunks[0].strip())
        end_line = int(chunks[1].strip())
        file_path = chunks[2].strip()
        author_date = int(chunks[3].strip())
        commit = chunks[4].strip()
        entries_by_file[file_path].append(
            (start_line, end_line, author_date, commit)
        )
    return entries_by_file


def _resolve_repo_file(repo_folder: str, file_path: str) -> Optional[str]:
    """Resolves file_path inside repo_folder, rejecting path escapes."""
    if not repo_folder or not file_path or os.path.isabs(file_path):
        return None
    base_dir = os.path.realpath(repo_folder)
    candidate = os.path.realpath(os.path.join(base_dir, file_path))
    try:
        common = os.path.commonpath([base_dir, candidate])
    except ValueError:
        return None
    if common != base_dir or candidate == base_dir:
        return None
    return candidate if os.path.isfile(candidate) else None


def _build_file_records(
    repo_folder: str,
    file_path: str,
    entries: list[tuple[int, int, int, str]],
    fn_by_loc: dict[tuple[str, int, int], str],
) -> list[tuple[int, int, str, int, str, str, str]]:
    """Reads `file_path` once and returns SQLite row tuples for its entries."""
    full_path = _resolve_repo_file(repo_folder, file_path)
    if full_path:
        with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
            file_lines = fh.readlines()
    else:
        file_lines = []

    return [
        (
            start_line,
            end_line,
            file_path,
            author_date,
            commit,
            "".join(file_lines[start_line - 1 : end_line]),
            fn_by_loc.get((file_path, start_line, end_line), ""),
        )
        for start_line, end_line, author_date, commit in entries
    ]


def parse_git_log_records(
    repo_folder: str,
    log_data: list[str],
    function_locations: Optional[list] = None,
) -> list:
    """Parses raw git log output lines into database row tuples."""
    entries_by_file = _parse_raw_log_entries(log_data)
    fn_by_loc = (
        {
            (str(loc[1]), int(loc[2]), int(loc[3])): str(loc[0])
            for loc in function_locations
        }
        if function_locations
        else {}
    )

    data = []
    for file_path, entries in entries_by_file.items():
        data.extend(
            _build_file_records(repo_folder, file_path, entries, fn_by_loc)
        )

    logging.info("Git data processing for repository is complete")

    if not data:
        logging.critical(
            "Looks SUS no commit information has been dumped from GIT repo!"
        )
        raise ValueError("No commit information extracted from Git repo.")

    return data


def create_log_table(
    repo: git.repo.base.Repo,
    no_cpu: int,
    con: sqlite3.Connection,
    function_locations: list,
    force: bool = False,
) -> int:
    """Executes parallel git log and populates the git_log table."""
    setup_git_log_schema(con)
    repo_folder = repo.git.rev_parse("--show-toplevel")
    git_bin = _resolve_repo_git_bin(repo)

    valid_locations = filter_tracked_locations(
        repo_folder, function_locations, force, git_bin=git_bin
    )
    log_data = run_parallel_git_log(
        repo_folder, valid_locations, no_cpu, git_bin=git_bin
    )
    records = parse_git_log_records(repo_folder, log_data, valid_locations)

    con.executemany(
        """INSERT OR IGNORE INTO git_log VALUES(?, ?, ?, ?, ?, ?, ?)""",
        records,
    )
    return len(records)


def create_sql_db(
    db_file: str,
    codeql_db: str,
    no_cpu: int,
    repo: git.repo.base.Repo,
    force: bool = False,
) -> None:
    """Reads function locations from CodeQL DB and creates the git_log table."""
    with open_sqlite_db(codeql_db, fast_pragmas=False) as con:
        res = con.execute(
            "SELECT function_name, file_path, start_line, end_line "
            "from function_locations;"
        )
        function_locations = res.fetchall()

    if not function_locations:
        logging.critical(
            "Looks SUS no function location data obtained from CodeQL DB!"
        )
        raise ValueError("No function_locations rows found in CodeQL DB.")

    logging.info(
        "The number of functions obtained from CodeQL DB: %d",
        len(function_locations),
    )

    with open_sqlite_db(db_file, fast_pragmas=False) as con:
        res = create_log_table(
            repo, no_cpu, con, function_locations, force=force
        )
        print(f"GIT Log data saved into SQLite DB. Number of lines: {res}")


def check_tools(git_bin: Optional[str] = None) -> None:
    """Checks that the git binary is installed and runnable."""
    verify_cli_tools([[git_bin or GIT, "--version"]])


def setup_repository(
    repo_dir_val: str, git_bin: Optional[str] = None
) -> git.repo.base.Repo:
    """Opens local Git repository and unshallows history if needed."""
    logging.info("Using local Linux repository folder: %s", repo_dir_val)
    repo = git.Repo(repo_dir_val)
    if git_bin:
        repo.git.GIT_PYTHON_GIT_EXECUTABLE = git_bin
    try:
        is_shallow = repo.git.rev_parse("--is-shallow-repository").strip()
        if is_shallow == "true":
            logging.info(
                "Repository is shallow (--depth 1). "
                "Fetching full history (--unshallow)..."
            )
            repo.git.fetch("--unshallow")
        repo.git.config("core.commitGraph", "true")
        repo.git.config("commitGraph.readChangedPaths", "true")
        repo.git.commit_graph("write", "--reachable", "--changed-paths")
    except (git.GitError, OSError, ValueError) as exc:
        logging.warning("Could not check or unshallow repository: %s", exc)

    logging.info(
        "Using repository HEAD commit: %s",
        repo.git.rev_parse("HEAD").strip(),
    )
    return repo


def main(argv: Optional[list[str]] = None) -> None:
    """Parses command-line arguments and runs Git log dump into SQLite DB."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(message)s")

    parser = argparse.ArgumentParser(
        description="Dump Git log commit metadata and function code into DB."
    )
    parser.add_argument(
        "--repo_dir",
        help="Path to local Linux Kernel Repository directory.",
        type=can_read_dir,
        required=True,
    )
    parser.add_argument(
        "--codeql_db",
        help="SQLite DB file that contains function_locations table.",
        type=can_read_file,
        required=True,
    )
    parser.add_argument(
        "--db_file",
        nargs="?",
        help="Path where to store Sqlite3 DB with Git Log data.",
        type=can_create_file,
        default=None,
    )
    default_cpu_count = os.cpu_count() or 4
    parser.add_argument(
        "--no_cpu",
        nargs="?",
        help="No of CPU to use for Git Log data parsing.",
        type=int,
        default=default_cpu_count,
    )
    parser.add_argument(
        "--force",
        "-f",
        help="Force execution even if CodeQL DB function count mismatches.",
        action="store_true",
    )
    parser.add_argument(
        "--git_bin",
        help="Path to git executable (defaults to GIT_BIN env or PATH).",
        default=None,
    )
    args = parser.parse_args(argv)

    target_db = args.db_file if args.db_file else args.codeql_db

    check_tools(git_bin=args.git_bin)
    repo = setup_repository(args.repo_dir, git_bin=args.git_bin)
    create_sql_db(
        target_db, args.codeql_db, args.no_cpu, repo, force=args.force
    )


if __name__ == "__main__":
    main()
