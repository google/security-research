#!/usr/bin/python3
"""Unit tests for syzkaller_coverage.py coverage parsing and line remapping."""

import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock
from urllib import request as urllib_request

from data.syzkaller_coverage import syzkaller_coverage as sk


class TestSyzkallerCoverage(unittest.TestCase):
    """Test suite for syzkaller coverage parser and git diff line remapping."""

    def test_get_syscalls_deduplication(self):
        """Verify get_syscalls extracts syscalls and deduplicates per prog."""
        progs = [
            (
                0,
                (
                    "r0 = openat$foo(0xffffffffffffff9c, "
                    "&(0x7f0000000000), 0x0, 0x0)\n"
                    "read(r0, &(0x7f0000000040), 0x10)\n"
                    "read(r0, &(0x7f0000000080), 0x20)\n"
                ),
            ),
            (
                1,
                "write(0x1, &(0x7f0000000000), 0x5)\n",
            ),
        ]
        pairs = sk.get_syscalls(progs)
        self.assertEqual(
            set(pairs),
            {
                (0, "openat"),
                (0, "read"),
                (1, "write"),
            },
        )
        self.assertEqual(len(pairs), 3)

    def test_streaming_jsonl_and_gzip_jsonl(self):
        """Test streaming JSONL parser with plain and gzipped JSONL files."""
        sample_records = [{
            "program": "openat$bar(0x0, 0x0)\nioctl(0x1, 0x2)\n",
            "coverage": [{
                "file_path": "fs/open.c",
                "functions": [{
                    "func_name": "do_sys_openat2",
                    "blocks": [{
                        "hit_count": 3,
                        "from_line": 100,
                        "from_column": 1,
                        "to_line": 105,
                        "to_column": 2,
                    }],
                }],
            }],
        }]

        # 1. Test plain .jsonl streaming
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as f:
            for rec in sample_records:
                f.write(json.dumps(rec) + "\n")
            plain_path = f.name

        try:
            sources_dict = sk.get_sk_cov_data(None, [plain_path])
            marker = sources_dict[plain_path]
            self.assertEqual(marker, sk.StreamFileSource(plain_path))
            path_list, cov_list, prog_list = sk.get_json_data(marker)
            self.assertEqual(len(path_list), 1)
            self.assertEqual(path_list[0][1], "fs/open.c")
            self.assertEqual(len(prog_list), 1)
            self.assertGreater(len(cov_list), 0)
        finally:
            if os.path.exists(plain_path):
                os.remove(plain_path)

        # 2. Test gzipped .jsonl.gz streaming
        with tempfile.NamedTemporaryFile(suffix=".jsonl.gz", delete=False) as f:
            gz_path = f.name
        with gzip.open(gz_path, "wt", encoding="utf-8") as gz_file:
            for rec in sample_records:
                gz_file.write(json.dumps(rec) + "\n")

        try:
            self.assertTrue(sk.is_gzipped_file(gz_path))
            sources_dict = sk.get_sk_cov_data(None, [gz_path])
            marker = sources_dict[gz_path]
            self.assertEqual(marker, sk.StreamFileSource(gz_path))
            path_list, cov_list, prog_list = sk.get_json_data(marker)
            self.assertEqual(len(path_list), 1)
            self.assertEqual(path_list[0][1], "fs/open.c")
            self.assertEqual(len(prog_list), 1)
        finally:
            if os.path.exists(gz_path):
                os.remove(gz_path)

    def test_create_sql_db_creates_syzk_sys_and_syscalls(self):
        """Test create_sql_db creates all 5 tables including syzk_sys."""
        sample_records = [{
            "program": "openat$bar(0x0, 0x0)\nioctl(0x1, 0x2)\n",
            "coverage": [{
                "file_path": "fs/open.c",
                "functions": [{
                    "func_name": "do_sys_openat2",
                    "blocks": [{
                        "hit_count": 1,
                        "from_line": 100,
                        "from_column": 1,
                        "to_line": 100,
                        "to_column": 2,
                    }],
                }],
            }],
        }]

        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as f:
            for rec in sample_records:
                f.write(json.dumps(rec) + "\n")
            jsonl_path = f.name

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_db:
            db_path = tmp_db.name

        try:
            sources_dict = sk.get_sk_cov_data(None, [jsonl_path])
            sk.create_sql_db(db_path, sources_dict)

            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()

            cursor.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' ORDER BY name;"
            )
            tables = {row[0] for row in cursor.fetchall()}
            self.assertEqual(
                tables,
                {"file_path", "syzk_cov", "syzk_prog", "syzk_sys", "syscalls"},
            )

            cursor.execute(
                "SELECT prog_id, syscall FROM syzk_sys ORDER BY syscall;"
            )
            self.assertEqual(cursor.fetchall(), [(0, "ioctl"), (0, "openat")])

            cursor.execute(
                "SELECT prog_id, syscall FROM syscalls ORDER BY syscall;"
            )
            self.assertEqual(cursor.fetchall(), [(0, "ioctl"), (0, "openat")])

            conn.close()
        finally:
            if os.path.exists(jsonl_path):
                os.remove(jsonl_path)
            if os.path.exists(db_path):
                os.remove(db_path)

    def test_extract_cov_commit(self):
        """Tests auto-detection of coverage commit hashes."""
        # 1. From filename pattern
        commit = sk.extract_cov_commit(
            ["/path/to/ci-upstream-kasan-gce-7d0a66e4.html"], {}
        )
        self.assertEqual(commit, "7d0a66e4")

        # 2. From JSONL content header
        commit = sk.extract_cov_commit(
            ["report.jsonl"],
            {
                "report.jsonl": (
                    '{"kernel_commit": '
                    '"2f0c1cf72f4682178506f513bbf015e591b1aa4a", '
                    '"program": "foo"}'
                )
            },
        )
        self.assertEqual(commit, "2f0c1cf72f4682178506f513bbf015e591b1aa4a")

        # 3. From HTML content link
        commit = sk.extract_cov_commit(
            ["coverage.html"],
            {
                "coverage.html": (
                    '<html><a href="https://git.kernel.org/pub/scm/linux/'
                    'kernel/git/torvalds/linux.git/commit/?id=abcdef123456">'
                    "commit</a></html>"
                )
            },
        )
        self.assertEqual(commit, "abcdef123456")

    def test_parse_git_diff_u0_and_remap_line(self):
        """Test unified diff -U0 parser and line number translation."""
        diff_text = (
            "diff --git a/fs/open.c b/fs/open.c\n"
            "index 1111111..2222222 100644\n"
            "--- a/fs/open.c\n"
            "+++ b/fs/open.c\n"
            "@@ -10,0 +11,3 @@\n"
            "+inserted 1\n"
            "+inserted 2\n"
            "+inserted 3\n"
            "@@ -50,4 +53,2 @@\n"
            "-old 50\n"
            "-old 51\n"
            "-old 52\n"
            "-old 53\n"
            "+new 53\n"
            "+new 54\n"
            "@@ -100,2 +98,0 @@\n"
            "-del 100\n"
            "-del 101\n"
        )
        changes = sk.parse_git_diff_u0(diff_text)
        self.assertIn("fs/open.c", changes)
        hunks = changes["fs/open.c"]["hunks"]

        self.assertEqual(sk.remap_line(hunks, 10), 10)
        self.assertEqual(sk.remap_line(hunks, 11), 14)
        self.assertEqual(sk.remap_line(hunks, 49), 52)
        self.assertEqual(sk.remap_line(hunks, 50), 53)
        self.assertEqual(sk.remap_line(hunks, 51), 54)
        self.assertIsNone(sk.remap_line(hunks, 52))
        self.assertEqual(sk.remap_line(hunks, 54), 55)
        self.assertIsNone(sk.remap_line(hunks, 100))
        self.assertEqual(sk.remap_line(hunks, 102), 101)

    def test_ensure_commit_in_repo_mocked(self):
        """Tests ensure_commit_in_repo direct, shallow, and missing paths."""
        with mock.patch.object(
            subprocess, "check_output", return_value=b"aaaa1111\n"
        ) as mock_out:
            self.assertEqual(
                sk.ensure_commit_in_repo("/repo", "v6.18"), "aaaa1111"
            )
            self.assertEqual(mock_out.call_args[0][0][0], sk.GIT)

        # Shallow repository triggers fetch --unshallow and retries rev-parse.
        shallow_calls = [
            subprocess.CalledProcessError(128, [sk.GIT, "rev-parse"]),
            b"true\n",
            b"bbbb2222\n",
        ]
        with (
            mock.patch.object(
                subprocess, "check_output", side_effect=shallow_calls
            ),
            mock.patch.object(subprocess, "run") as mock_run,
        ):
            self.assertEqual(
                sk.ensure_commit_in_repo("/repo", "v6.12"), "bbbb2222"
            )
            mock_run.assert_called_once_with(
                [sk.GIT, "-C", "/repo", "fetch", "--unshallow"], check=True
            )

        # Non-shallow repository raises ValueError on missing commit.
        missing_calls = [
            subprocess.CalledProcessError(128, [sk.GIT, "rev-parse"]),
            b"false\n",
        ]
        with mock.patch.object(
            subprocess, "check_output", side_effect=missing_calls
        ):
            with self.assertRaises(ValueError):
                sk.ensure_commit_in_repo("/repo", "deadbeef")

    def test_remap_coverage_data_mocked(self):
        """Tests remap_coverage_data without requiring a host git binary."""
        with tempfile.TemporaryDirectory() as repo_dir:
            os.makedirs(os.path.join(repo_dir, ".git"))
            all_path = [
                (0, "fs/open.c"),
                (1, "net/socket.c"),
                (2, "fs/obsolete.c"),
            ]
            all_cov = [(0, 4, 0), (1, 2, 0), (2, 1, 0)]

            # Same-SHA fast path skips git diff completely.
            with mock.patch.object(
                subprocess,
                "check_output",
                side_effect=[b"1111aaaa\n", b"1111aaaa\n"],
            ) as mock_out:
                same_path, same_cov = sk.remap_coverage_data(
                    all_path, all_cov, repo_dir, "v6.18", "HEAD"
                )
                self.assertEqual(same_path, all_path)
                self.assertEqual(same_cov, all_cov)
                self.assertEqual(mock_out.call_count, 2)

            diff_output = (
                "diff --git a/fs/open.c b/fs/open.c\n"
                "--- a/fs/open.c\n"
                "+++ b/fs/open.c\n"
                "@@ -0,0 +1,2 @@\n"
                "+hdr1\n"
                "+hdr2\n"
                "diff --git a/fs/obsolete.c b/fs/obsolete.c\n"
                "--- a/fs/obsolete.c\n"
                "+++ /dev/null\n"
                "@@ -1,2 +0,0 @@\n"
                "-obs1\n"
                "-obs2\n"
            ).encode("utf-8")

            with mock.patch.object(
                subprocess,
                "check_output",
                side_effect=[b"1111aaaa\n", b"2222bbbb\n", diff_output],
            ) as mock_out:
                new_path, new_cov = sk.remap_coverage_data(
                    all_path, all_cov, repo_dir, "v6.18", "HEAD"
                )
                self.assertEqual(mock_out.call_args[0][0][0], sk.GIT)

            path_by_id = dict(new_path)
            self.assertEqual(
                set(path_by_id.values()), {"fs/open.c", "net/socket.c"}
            )
            mapped = {(path_by_id[fid], ln, pid) for fid, ln, pid in new_cov}
            self.assertEqual(
                mapped, {("fs/open.c", 6, 0), ("net/socket.c", 2, 0)}
            )

    @unittest.skipUnless(shutil.which("git"), "git binary not available")
    def test_remap_coverage_data_end_to_end(self):
        """End-to-end test of remap_coverage_data against a temp Git repo."""
        with tempfile.TemporaryDirectory() as repo_dir:
            subprocess.run(
                ["git", "init"],
                cwd=repo_dir,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["git", "config", "user.email", "test@example.com"],
                cwd=repo_dir,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test User"],
                cwd=repo_dir,
                check=True,
            )

            os.makedirs(os.path.join(repo_dir, "fs"), exist_ok=True)
            os.makedirs(os.path.join(repo_dir, "net"), exist_ok=True)

            with open(
                os.path.join(repo_dir, "fs/open.c"), "w", encoding="utf-8"
            ) as f:
                f.write("line1\nline2\nline3\nline4\nline5\n")
            with open(
                os.path.join(repo_dir, "net/socket.c"), "w", encoding="utf-8"
            ) as f:
                f.write("sock1\nsock2\nsock3\n")
            with open(
                os.path.join(repo_dir, "fs/obsolete.c"), "w", encoding="utf-8"
            ) as f:
                f.write("obs1\nobs2\n")

            subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
            subprocess.run(
                ["git", "commit", "-m", "v6.18 base"],
                cwd=repo_dir,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            cov_commit = (
                subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=repo_dir
                )
                .decode()
                .strip()
            )

            with open(
                os.path.join(repo_dir, "fs/open.c"), "w", encoding="utf-8"
            ) as f:
                f.write(
                    "new_header1\nnew_header2\n"
                    "line1\nline2\nline3\nline4\nline5\n"
                )
            os.remove(os.path.join(repo_dir, "fs/obsolete.c"))

            subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True)
            subprocess.run(
                ["git", "commit", "-m", "v6.18.45 target"],
                cwd=repo_dir,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            target_commit = (
                subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=repo_dir
                )
                .decode()
                .strip()
            )

            all_path = [
                (0, "fs/open.c"),
                (1, "net/socket.c"),
                (2, "fs/obsolete.c"),
            ]
            all_syzk_cov = [
                (0, 4, 0),
                (1, 2, 0),
                (2, 1, 0),
            ]

            new_all_path, new_all_cov = sk.remap_coverage_data(
                all_path, all_syzk_cov, repo_dir, cov_commit, target_commit
            )

            path_by_id = dict(new_all_path)
            self.assertEqual(
                set(path_by_id.values()), {"fs/open.c", "net/socket.c"}
            )

            mapped_entries = {
                (path_by_id[fid], line, pid) for fid, line, pid in new_all_cov
            }
            self.assertEqual(
                mapped_entries,
                {
                    ("fs/open.c", 6, 0),
                    ("net/socket.c", 2, 0),
                },
            )

    def test_sk_cov_url_or_file_allows_valid_sources(self):
        """Verify local files, file:/// paths, and allowlisted HTTPS URLs."""
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as f:
            f.write("{}\n")
            local_path = f.name

        try:
            self.assertEqual(sk.sk_cov_url_or_file(local_path), local_path)
            self.assertEqual(
                sk.sk_cov_url_or_file(f"file://{local_path}"), local_path
            )
        finally:
            if os.path.exists(local_path):
                os.remove(local_path)

        valid_urls = [
            "https://syzkaller.appspot.com/text?tag=Coverage&x=1",
            "https://syzkaller.appspot.com:443/cover/report.html",
            "https://storage.googleapis.com/syzkaller/cover/report.html",
            "https://storage.googleapis.com/syzbot-assets/abc/report.jsonl.gz",
        ]
        for url in valid_urls:
            with self.subTest(url=url):
                self.assertEqual(sk.sk_cov_url_or_file(url), url)

    def test_sk_cov_url_or_file_rejects_disallowed_urls(self):
        """Verify non-HTTPS schemes, untrusted hosts, and path traversals."""
        invalid_urls = [
            "http://syzkaller.appspot.com/cover",
            "ftp://syzkaller.appspot.com/cover",
            "data:text/plain,syzkaller",
            "file://localhost/etc/passwd",
            "file://evil/syzkaller",
            "https://169.254.169.254/syzkaller",
            "https://syzkaller.evil.com/cover",
            "https://syzkaller.appspot.com.evil.com/cover",
            "https://storage.googleapis.com/other-bucket/syzkaller.html",
            "https://storage.googleapis.com/syzkaller/../other-bucket/x",
            "https://storage.googleapis.com/syzkaller/%2e%2e/other-bucket/x",
            "https://storage.googleapis.com/syzkaller\\..\\other/x",
            "https://user:pass@syzkaller.appspot.com/cover",
            "https://syzkaller.appspot.com:8443/cover",
            "https://syzkaller.appspot.com/cover\r\nX-Test: 1",
        ]
        for url in invalid_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    sk.sk_cov_url_or_file(url)

    def test_fetch_syzkaller_url_hardening_and_redirects(self):
        """Verify HTTPS-only opener, timeout, and redirect allowlist checks."""
        opener = sk.build_https_opener()
        handler_types = {type(h) for h in opener.handlers}
        self.assertIn(urllib_request.HTTPSHandler, handler_types)
        self.assertIn(sk.ValidatedRedirectHandler, handler_types)
        self.assertNotIn(urllib_request.HTTPHandler, handler_types)
        self.assertNotIn(urllib_request.FTPHandler, handler_types)
        self.assertNotIn(urllib_request.FileHandler, handler_types)
        self.assertNotIn(urllib_request.DataHandler, handler_types)

        # Direct call to get_sk_cov_data rejects disallowed URLs.
        with self.assertRaises(ValueError):
            sk.get_sk_cov_data(None, ["https://169.254.169.254/syzkaller"])
        with self.assertRaises(ValueError):
            sk.get_sk_cov_data(None, ["file:///etc/passwd"])

        # Timeout is forwarded to opener.open.
        mock_response = mock.MagicMock()
        mock_response.__enter__.return_value.read.return_value = b"payload"
        mock_opener = mock.MagicMock()
        mock_opener.open.return_value = mock_response
        target_url = "https://storage.googleapis.com/syzkaller/cover.html"
        with mock.patch.object(
            sk, "build_https_opener", return_value=mock_opener
        ):
            self.assertEqual(sk.fetch_syzkaller_url(target_url), b"payload")
            mock_opener.open.assert_called_once_with(
                target_url, timeout=sk.URL_FETCH_TIMEOUT_SEC
            )

        # Redirect handler allows trusted targets and blocks untrusted ones.
        redirect_handler = sk.ValidatedRedirectHandler()
        orig_req = urllib_request.Request(
            "https://syzkaller.appspot.com/cover"
        )
        allowed_targets = [
            "/cover/latest.html",
            "https://storage.googleapis.com/syzbot-assets/abc/cov.html",
        ]
        for newurl in allowed_targets:
            with self.subTest(allowed_redirect=newurl):
                next_req = redirect_handler.redirect_request(
                    orig_req, None, 302, "Found", {}, newurl
                )
                self.assertIsNotNone(next_req)

        blocked_targets = [
            "http://syzkaller.appspot.com/cover",
            "https://169.254.169.254/latest/meta-data/",
            "https://evil.example/syzkaller",
            "https://storage.googleapis.com/private-bucket/cov.html",
            "file:///etc/passwd",
        ]
        for newurl in blocked_targets:
            with self.subTest(blocked_redirect=newurl):
                with self.assertRaises(ValueError):
                    redirect_handler.redirect_request(
                        orig_req, None, 302, "Found", {}, newurl
                    )

    def test_inband_stream_file_prefix_not_opened(self):
        """Verify string payloads cannot trigger local file streaming."""
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False, encoding="utf-8"
        ) as f:
            f.write(
                '{"kernel_commit": '
                '"2f0c1cf72f4682178506f513bbf015e591b1aa4a", '
                '"program": "openat(0x0)", "coverage": []}\n'
            )
            secret_path = f.name

        try:
            crafted = f"__STREAM_FILE__:{secret_path}"
            self.assertFalse(sk.is_json_source("report.html", crafted))
            self.assertIsNone(
                sk.extract_cov_commit(["report.html"], {"report.html": crafted})
            )
            with self.assertRaises(json.JSONDecodeError):
                sk.get_json_data(crafted)

            # Legitimate StreamFileSource still works for commit extraction.
            self.assertEqual(
                sk.extract_cov_commit(
                    [secret_path],
                    {secret_path: sk.StreamFileSource(secret_path)},
                ),
                "2f0c1cf72f4682178506f513bbf015e591b1aa4a",
            )
        finally:
            if os.path.exists(secret_path):
                os.remove(secret_path)

    def test_ensure_commit_rejects_option_injection(self):
        """Verify leading-dash/whitespace refs and non-hex SHAs are rejected."""
        for bad_ref in ("", "--output=/tmp/pwn", "-n", "HEAD\n--evil", "a b"):
            with self.subTest(bad_ref=bad_ref):
                with self.assertRaises(ValueError):
                    sk.ensure_commit_in_repo("/repo", bad_ref)

        with mock.patch.object(
            subprocess, "check_output", return_value=b"--not-a-sha\n"
        ):
            with self.assertRaises(ValueError):
                sk.ensure_commit_in_repo("/repo", "HEAD")


if __name__ == "__main__":
    unittest.main()
