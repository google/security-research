#!/usr/bin/env python3
"""Unit tests for git_log_dump.py Git log extraction and SQLite storage."""

import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from data.git_log import git_log_dump


def _make_fake_popen(stdout_by_spec=None, fail_specs=None, raw_stdout=None):
    """Builds a fake subprocess.Popen factory for git log -L tests."""
    stdout_by_spec = stdout_by_spec or {}
    fail_specs = set(fail_specs or ())

    def _popen(cmd, **_kwargs):
        spec = cmd[-1]
        proc = MagicMock()
        proc.__enter__.return_value = proc
        if spec in fail_specs:
            proc.returncode = 128
            proc.communicate.return_value = (b"", None)
        elif raw_stdout is not None:
            proc.returncode = 0
            proc.communicate.return_value = (raw_stdout.encode("utf-8"), None)
        else:
            out = stdout_by_spec.get(spec, "")
            proc.returncode = 0
            proc.communicate.return_value = (out.encode("utf-8"), None)
        return proc

    return _popen


class TestCheckTools(unittest.TestCase):
    """Test external binary availability check."""

    @patch("subprocess.run")
    def test_check_tools_success(self, mock_run):
        """Test check_tools succeeds when git returns 0."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0
        )
        try:
            git_log_dump.check_tools()
        except subprocess.CalledProcessError as exc:
            self.fail(f"check_tools raised exception on success: {exc}")
        mock_run.assert_called_once_with(
            [git_log_dump.GIT, "--version"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @patch("subprocess.run")
    def test_check_tools_custom_git_bin(self, mock_run):
        """Test check_tools honors an explicit git_bin override."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0
        )
        git_log_dump.check_tools(git_bin="/custom/git")
        mock_run.assert_called_once_with(
            ["/custom/git", "--version"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @patch("subprocess.run")
    def test_check_tools_failure(self, mock_run):
        """Test check_tools propagates CalledProcessError when tool fails."""
        mock_run.side_effect = subprocess.CalledProcessError(1, "git")
        with self.assertRaises(subprocess.CalledProcessError):
            git_log_dump.check_tools()


class TestSetupRepository(unittest.TestCase):
    """Test repository opening and unshallow/commit-graph configuration."""

    @patch("git.Repo")
    def test_setup_repository_unshallow_when_shallow(self, mock_repo_cls):
        """Test setup_repository fetches --unshallow when repo is shallow."""
        mock_repo = MagicMock()
        mock_repo.git.rev_parse.return_value = "true"
        mock_repo.head.commit.hexsha = "abcdef1234567890"
        mock_repo_cls.return_value = mock_repo

        repo = git_log_dump.setup_repository("/tmp/fake_kernel_dir")
        self.assertEqual(repo, mock_repo)
        mock_repo.git.fetch.assert_called_once_with("--unshallow")

    @patch("git.Repo")
    def test_setup_repository_not_shallow(self, mock_repo_cls):
        """Test setup_repository skips fetch when repo is already full."""
        mock_repo = MagicMock()
        mock_repo.git.rev_parse.return_value = "false"
        mock_repo.head.commit.hexsha = "abcdef1234567890"
        mock_repo_cls.return_value = mock_repo

        repo = git_log_dump.setup_repository(
            "/tmp/fake_kernel_dir", git_bin="/custom/git"
        )
        self.assertEqual(repo, mock_repo)
        self.assertEqual(repo.git.GIT_PYTHON_GIT_EXECUTABLE, "/custom/git")
        mock_repo.git.fetch.assert_not_called()


class TestCreateLogTable(unittest.TestCase):
    """Test git_log table population from parallel git log output."""

    def setUp(self):
        super().setUp()
        self.repo_dir = tempfile.mkdtemp()

        self.real_functions = [
            ("error", "arch/x86/boot/compressed/error.c", 18, 24),
            ("isxdigit", "arch/x86/boot/ctype.h", 11, 19),
            ("set_bit", "arch/x86/boot/bitops.h", 40, 42),
            ("offset_to_ptr", "include/linux/compiler.h", 266, 268),
        ]

        for _, rel_path, _, end_line in self.real_functions:
            full_path = os.path.join(self.repo_dir, rel_path)
            os.makedirs(os.path.dirname(full_path), exist_ok=True)
            lines = [
                f"/* Line {i} */\n" for i in range(1, max(end_line + 5, 300))
            ]
            with open(full_path, "w", encoding="utf-8") as f:
                f.writelines(lines)

        self.mock_repo = MagicMock()
        self.mock_repo.git.rev_parse.return_value = self.repo_dir
        self.conn = sqlite3.connect(":memory:")

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.repo_dir)
        super().tearDown()

    def _stdout_map(self, commit_sha):
        return {
            f"{start},{end}:{rel_path}": (
                f"{start},{end}:{rel_path},1680000000,{commit_sha}\n"
            )
            for _, rel_path, start, end in self.real_functions
        }

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_create_log_table_real_functions_success(
        self, mock_run, mock_popen
    ):
        """Test create_log_table inserts records for tracked functions."""
        tracked_files_list = (
            "\n".join([f[1] for f in self.real_functions]) + "\n"
        )
        commit_sha = "11223344556677889900aabbccddeeff11223344"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=tracked_files_list
        )
        mock_popen.side_effect = _make_fake_popen(self._stdout_map(commit_sha))

        count = git_log_dump.create_log_table(
            self.mock_repo, 4, self.conn, self.real_functions
        )

        self.assertEqual(count, len(self.real_functions))
        self.assertEqual(mock_popen.call_count, len(self.real_functions))

        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT start_line, end_line, file_path, author_date, "
            "`commit`, data, function_name FROM git_log"
        )
        rows = cursor.fetchall()
        self.assertEqual(len(rows), len(self.real_functions))
        self.assertEqual(
            {r[6] for r in rows}, {f[0] for f in self.real_functions}
        )

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_create_log_table_untracked_generated_files(
        self, mock_run, mock_popen
    ):
        """Test create_log_table filters out untracked generated files."""
        mixed_functions = self.real_functions + [
            ("inat_lookup", "arch/x86/lib/inat-tables.c", 10, 20),
            ("printf", "include/x86_64-linux-gnu/bits/stdio.h", 5, 15),
        ]
        tracked_files_list = (
            "\n".join([f[1] for f in self.real_functions]) + "\n"
        )
        commit_sha = "11223344556677889900aabbccddeeff11223344"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=tracked_files_list
        )
        mock_popen.side_effect = _make_fake_popen(self._stdout_map(commit_sha))

        count = git_log_dump.create_log_table(
            self.mock_repo, 4, self.conn, mixed_functions, force=True
        )
        self.assertEqual(count, len(self.real_functions))

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_deduplicates_identical_spans_and_keeps_last_name(
        self, mock_run, mock_popen
    ):
        """Test duplicate spans invoke git once and preserve last name."""
        dup_functions = [
            ("macro_fn_a", "arch/x86/boot/compressed/error.c", 18, 24),
            ("macro_fn_b", "arch/x86/boot/compressed/error.c", 18, 24),
        ]
        commit_sha = "11223344556677889900aabbccddeeff11223344"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="arch/x86/boot/compressed/error.c\n",
        )
        mock_popen.side_effect = _make_fake_popen(self._stdout_map(commit_sha))

        count = git_log_dump.create_log_table(
            self.mock_repo, 2, self.conn, dup_functions
        )
        self.assertEqual(count, 1)
        self.assertEqual(mock_popen.call_count, 1)
        row = self.conn.execute(
            "SELECT function_name FROM git_log"
        ).fetchone()
        self.assertEqual(row, ("macro_fn_b",))

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_failed_subjobs_skipped_without_aborting(
        self, mock_run, mock_popen
    ):
        """Test individual git log failures are skipped while others succeed."""
        tracked_files_list = (
            "\n".join([f[1] for f in self.real_functions]) + "\n"
        )
        commit_sha = "11223344556677889900aabbccddeeff11223344"
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=tracked_files_list
        )
        fail_spec = "18,24:arch/x86/boot/compressed/error.c"
        mock_popen.side_effect = _make_fake_popen(
            self._stdout_map(commit_sha), fail_specs={fail_spec}
        )

        count = git_log_dump.create_log_table(
            self.mock_repo, 2, self.conn, self.real_functions
        )
        self.assertEqual(count, len(self.real_functions) - 1)

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_create_log_table_missing_log_data(self, mock_run, mock_popen):
        """Test create_log_table raises ValueError when output is empty."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="arch/x86/boot/compressed/error.c\n",
        )
        mock_popen.side_effect = _make_fake_popen(raw_stdout="")

        with self.assertRaises(ValueError):
            git_log_dump.create_log_table(
                self.mock_repo, 4, self.conn, [self.real_functions[0]]
            )

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_create_log_table_invalid_chunk_format(self, mock_run, mock_popen):
        """Test create_log_table raises ValueError on malformed log line."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout="arch/x86/boot/compressed/error.c\n",
        )
        mock_popen.side_effect = _make_fake_popen(
            raw_stdout="invalid_format_line\n"
        )

        with self.assertRaises(ValueError):
            git_log_dump.create_log_table(
                self.mock_repo, 4, self.conn, [self.real_functions[0]]
            )

    @patch("subprocess.Popen")
    def test_interrupt_terminates_active_subprocesses(self, mock_popen):
        """Test KeyboardInterrupt terminates active git child processes."""
        fake_proc = MagicMock()
        fake_proc.__enter__.return_value = fake_proc
        fake_proc.communicate.side_effect = KeyboardInterrupt("interrupted")
        mock_popen.return_value = fake_proc

        with self.assertRaises(KeyboardInterrupt):
            git_log_dump.run_parallel_git_log(
                self.repo_dir, [self.real_functions[0]], 1
            )
        self.assertEqual(mock_popen.call_count, 1)


class TestCreateSqlDb(unittest.TestCase):
    """Test create_sql_db end-to-end reading from function_locations."""

    def setUp(self):
        super().setUp()
        self.tmp_dir = tempfile.mkdtemp()

        self.codeql_db_path = os.path.join(self.tmp_dir, "codeql.db")
        conn = sqlite3.connect(self.codeql_db_path)
        conn.execute("""CREATE TABLE function_locations (
                function_name TEXT, file_path TEXT,
                start_line INT, end_line INT
            );""")
        sample_rows = [
            ("error", "arch/x86/boot/compressed/error.c", 18, 24),
            ("isxdigit", "arch/x86/boot/ctype.h", 11, 19),
            ("set_bit", "arch/x86/boot/bitops.h", 40, 42),
            ("offset_to_ptr", "include/linux/compiler.h", 266, 268),
        ]
        conn.executemany(
            "INSERT INTO function_locations VALUES (?, ?, ?, ?);", sample_rows
        )
        conn.commit()
        conn.close()

        self.db_file_path = os.path.join(self.tmp_dir, "git_log.db")
        self.mock_repo = MagicMock()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir)
        super().tearDown()

    @patch("data.git_log.git_log_dump.create_log_table")
    def test_create_sql_db_success(self, mock_create_log_table):
        """Test create_sql_db queries function_locations and creates table."""
        mock_create_log_table.return_value = 4
        git_log_dump.create_sql_db(
            self.db_file_path,
            self.codeql_db_path,
            4,
            self.mock_repo,
            force=True,
        )
        mock_create_log_table.assert_called_once()
        self.assertEqual(len(mock_create_log_table.call_args[0][3]), 4)

    def test_create_sql_db_empty_codeql(self):
        """Test create_sql_db raises ValueError on empty function_locations."""
        empty_codeql_path = os.path.join(self.tmp_dir, "empty_codeql.db")
        conn = sqlite3.connect(empty_codeql_path)
        conn.execute("""CREATE TABLE function_locations (
                function_name TEXT, file_path TEXT,
                start_line INT, end_line INT
            );""")
        conn.commit()
        conn.close()

        with self.assertRaises(ValueError):
            git_log_dump.create_sql_db(
                self.db_file_path, empty_codeql_path, 4, self.mock_repo
            )


class TestMain(unittest.TestCase):
    """Test CLI argument parsing and main entry point."""

    @patch("data.git_log.git_log_dump.check_tools")
    @patch("data.git_log.git_log_dump.create_sql_db")
    @patch("data.git_log.git_log_dump.setup_repository")
    def test_main_defaults_db_file_to_codeql_db(
        self, mock_setup_repo, mock_create_sql_db, mock_check_tools
    ):
        """Test main defaults --db_file to --codeql_db when omitted."""
        mock_repo_obj = MagicMock()
        mock_setup_repo.return_value = mock_repo_obj

        with patch(
            "sys.argv",
            [
                "git_log_dump.py",
                "--repo_dir",
                "/tmp/fake_dir",
                "--codeql_db",
                __file__,
            ],
        ):
            with patch(
                "data.git_log.git_log_dump.can_read_dir",
                return_value="/tmp/fake_dir",
            ):
                git_log_dump.main()

        mock_check_tools.assert_called_once_with(git_bin=None)
        mock_setup_repo.assert_called_once_with(
            "/tmp/fake_dir", git_bin=None
        )
        mock_create_sql_db.assert_called_once()
        self.assertEqual(mock_create_sql_db.call_args[0][0], __file__)
        self.assertEqual(mock_create_sql_db.call_args[0][1], __file__)

    @patch("data.git_log.git_log_dump.check_tools")
    @patch("data.git_log.git_log_dump.create_sql_db")
    @patch("data.git_log.git_log_dump.setup_repository")
    def test_main_passes_git_bin_override(
        self, mock_setup_repo, mock_create_sql_db, mock_check_tools
    ):
        """Test main forwards --git_bin to check_tools and setup_repository."""
        mock_setup_repo.return_value = MagicMock()
        with patch(
            "data.git_log.git_log_dump.can_read_dir",
            return_value="/tmp/fake_dir",
        ):
            git_log_dump.main([
                "--repo_dir",
                "/tmp/fake_dir",
                "--codeql_db",
                __file__,
                "--git_bin",
                "/custom/git",
            ])

        mock_check_tools.assert_called_once_with(git_bin="/custom/git")
        mock_setup_repo.assert_called_once_with(
            "/tmp/fake_dir", git_bin="/custom/git"
        )
        mock_create_sql_db.assert_called_once()

    def test_main_missing_required_args(self):
        """Test main exits when required --codeql_db argument is missing."""
        with patch(
            "sys.argv", ["git_log_dump.py", "--repo_dir", "/tmp/fake_dir"]
        ):
            with self.assertRaises(SystemExit):
                git_log_dump.main()

    def test_parse_git_log_records_rejects_path_traversal(self):
        """Test _build_file_records refuses files outside repo_folder."""
        with tempfile.TemporaryDirectory() as parent_dir:
            repo_dir = os.path.join(parent_dir, "repo")
            os.makedirs(repo_dir)
            outside = os.path.join(parent_dir, "outside.c")
            with open(outside, "w", encoding="utf-8") as f:
                f.write("SECRET_DATA\n")
            os.symlink(outside, os.path.join(repo_dir, "escape.c"))

            rows = git_log_dump.parse_git_log_records(
                repo_dir,
                [
                    "1,1:../outside.c,1680000000,deadbeef",
                    f"1,1:{outside},1680000000,deadbeef",
                    "1,1:escape.c,1680000000,deadbeef",
                ],
            )
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row[5], "")

    @patch("subprocess.Popen")
    def test_run_parallel_git_log_filters_unsafe_locations(self, mock_popen):
        """Test run_parallel_git_log rejects unsafe or out-of-repo specs."""
        with tempfile.TemporaryDirectory() as parent_dir:
            repo_dir = os.path.join(parent_dir, "repo")
            os.makedirs(repo_dir)
            outside = os.path.join(parent_dir, "outside.c")
            with open(outside, "w", encoding="utf-8") as f:
                f.write("int x;\n")
            unsafe_locs = [
                ("f1", "../outside.c", 1, 1),
                ("f2", "-flag.c", 1, 1),
                ("f3", "bad%H.c", 1, 1),
                ("f4", "bad,comma.c", 1, 1),
            ]
            with self.assertRaises(ValueError):
                git_log_dump.run_parallel_git_log(repo_dir, unsafe_locs, 1)
            mock_popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
