# pylint: disable=too-many-lines
"""pytest wiring for the dashboard data-quality tests.

Supports three invocation modes:
1. Per-query validation mode:
   pytest data_test --query allocs --results-dir /path/to/results
       [--btf-db /path/to/btf.db]

   - Automatically resolves CSV/SARIF files from --results-dir.
   - Reads BTF struct sizes directly from SQLite --btf-db (types table) or
     --btf CSV.
   - Maps all 13 dashboard queries to their dedicated quality test modules.
   - If --query specifies an experimental query without a test module yet,
     prints a skip message and exits with status code 0.

2. SQLite database validation mode:
   pytest data_test -v --sqlite-db /path/to/codeql_data-6.1.db
       [--allocs-db /path/to/allocs.db] [--btf-db /path/to/btf.db]

   - Loads tables directly from an imported SQLite database (such as reference
     or newly imported DBs) and validates both per-table quality checks and
     cross-table SQLite/tool invariants.

3. Standalone explicit CSV mode:
   pytest data_test -v \\
       --kernel 6.18.45 \\
       --allocs allocs.csv \\
       --db btf.db \\
       --syscall-node syscall_node.csv \\
       --function-locations functions.csv \\
       --ops-targets ops_edges.csv \\
       --baseline data_test/6.1.111.json
"""
from __future__ import annotations

from collections import defaultdict
import csv
import os
from pathlib import Path
import re
import sqlite3
import sys

from common import (
    canonical_path,
    clean,
    load_rows,
    load_test_config,
    sniff_delimiter,
)
import pytest

# --------------------------------------------------------------------------- #
# CLI Options
# --------------------------------------------------------------------------- #

_OPTIONS = [
    ("--query", "Name or stem of the single CodeQL query under test"),
    ("--results-dir", "Directory containing decoded CSV/SARIF query outputs"),
    ("--sqlite-db", "Path to unified CodeQL SQLite database file"),
    ("--allocs-db", "Optional path to separate allocs SQLite database file"),
    ("--btf-db", "Path to BTF SQLite database file containing 'types' table"),
    ("--db", "Alias for --btf-db (path to SQLite database file)"),
    ("--kernel", "Kernel version under test, for reporting"),
    (
        "--kernel-src-dir",
        "Optional path to kernel C source checkout (overrides KERNEL_SRC_DIR)",
    ),
    (
        "--test-config",
        "Optional JSON config file for build-profile test overrides",
    ),
    ("--allocs", "allocs.ql output CSV"),
    ("--allocations", "allocations.ql / kmalloc_calls output CSV"),
    ("--field-access", "field-acces-type.ql / field_access output CSV"),
    ("--macro-locations", "macro-locations.ql / macro_locations output CSV"),
    ("--macro-invocations", "macro-invocations.ql output CSV"),
    ("--conditions", "condition-graph-direct.ql / conditions output CSV"),
    ("--conditions-node", "condition-graph-all.ql output CSV"),
    ("--all-calls", "all-calls.ql output SARIF"),
    ("--btf", "BTF SQLite database (btf.db) or CSV (struct_name,struct_size)"),
    ("--syscall-node", "4-column syscall_node CSV"),
    ("--syscall-node-pairs", "2- or 3-column syscall-node-pairs.csv"),
    ("--syscall-node-locs", "6-column syscall-node-locs.csv"),
    ("--entry-node", "5-column entry_node CSV"),
    ("--entry-node-pairs", "3- or 4-column entry-node-pairs.csv"),
    ("--function-locations", "functions.ql / function_locations CSV"),
    ("--structs", "structs.ql / struct_locations + struct_fields CSV"),
    ("--ops-targets", "ops_edges.ql / ops_targets CSV"),
    ("--async-edges", "async-edges.ql / async_edges CSV"),
    ("--configs", "kernel-configs-needed.ql / configs CSV"),
    ("--baseline", "baselines/<kernel>.json recorded from a validated run"),
]

# Maps all 16 CodeQL query stems (and table aliases) to their test module
QUERY_TO_TEST_MODULE = {
    "functions": "test_functions.py",
    "function_locations": "test_functions.py",
    "structs": "test_structs.py",
    "struct_locations": "test_structs.py",
    "struct_fields": "test_structs.py",
    "kernel-configs-needed": "test_kernel_configs_needed.py",
    "configs": "test_kernel_configs_needed.py",
    "ops_edges": "test_ops_edges.py",
    "ops_targets": "test_ops_edges.py",
    "async-edges": "test_async_edges.py",
    "async_edges": "test_async_edges.py",
    "allocs": "test_allocs.py",
    "allocations": "test_allocations.py",
    "kmalloc_calls": "test_allocations.py",
    "field-acces-type": "test_field_acces_type.py",
    "field_access": "test_field_acces_type.py",
    "macro-locations": "test_macro_locations.py",
    "macro_locations": "test_macro_locations.py",
    "macro-invocations": "test_macro_invocations.py",
    "macroinvocation_locations": "test_macro_invocations.py",
    "syscall-node-pairs": "test_syscall_node_pairs.py",
    "syscall-node-locs": "test_syscall_node_locs.py",
    "syscall_node": "test_syscall_node_pairs.py",
    "entry-node-pairs": "test_entry_node_pairs.py",
    "entry_node": "test_entry_node_pairs.py",
    "condition-graph-direct": "test_condition_graph_direct.py",
    "conditions": "test_condition_graph_direct.py",
    "condition-graph-all": "test_condition_graph_all.py",
    "conditions_node": "test_condition_graph_all.py",
    "all-calls": "test_all_calls.py",
    "all_calls": "test_all_calls.py",
}

_UNIMPLEMENTED_QUERIES: list[str] = []


def pytest_addoption(parser):
    """Register CLI options for data_test."""
    for name, help_text in _OPTIONS:
        parser.addoption(name, action="store", default=None, help=help_text)


def _normalize_query_stem(query_str: str) -> str:
    """Strip directory path and .ql/.bqrs/.csv extensions from query arg."""
    base = os.path.basename(query_str.strip())
    for ext in (".ql", ".bqrs", ".csv", ".sarif"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base


def pytest_collection_modifyitems(config, items):
    """Filter collected test items when --query is specified."""
    query_arg = config.getoption("--query")
    if not query_arg:
        return

    stem = _normalize_query_stem(query_arg)
    target_module = QUERY_TO_TEST_MODULE.get(stem)
    if not target_module:
        _UNIMPLEMENTED_QUERIES.append(stem)
        items.clear()
        return

    filtered = [
        item
        for item in items
        if os.path.basename(str(item.fspath)) == target_module
    ]
    if not filtered:
        _UNIMPLEMENTED_QUERIES.append(stem)
        items.clear()
    else:
        items[:] = filtered


def pytest_sessionfinish(session, exitstatus):
    """Gracefully exit with status 0 when an unimplemented query is skipped."""
    if _UNIMPLEMENTED_QUERIES:
        unimpl = _UNIMPLEMENTED_QUERIES[-1]
        print(
            f"\n[data_test] No quality test implemented for query '{unimpl}' "
            "— skipping validation (OK).",
            file=sys.stderr,
        )
        session.exitstatus = 0
    elif exitstatus == 5 and session.config.getoption("--query"):
        query_opt = session.config.getoption("--query")
        print(
            f"\n[data_test] No tests collected for query '{query_opt}' "
            "— skipping validation (OK).",
            file=sys.stderr,
        )
        session.exitstatus = 0


# --------------------------------------------------------------------------- #
# Column contracts (positional, matching queries & importers)
# --------------------------------------------------------------------------- #

ALLOCS_COLS_17 = [
    "call_value", "type_value", "objectSize", "sizeMin", "sizeMax", "sizeVal",
    "flagsMin", "flagsMax", "flagsVal", "file", "line", "col", "isFlexible",
    "depth", "typeUri", "typeLine", "typeCol",
]
ALLOCS_COLS_12 = ALLOCS_COLS_17[:12]
ALLOCATIONS_COLS_10 = [
    "call_site", "call_expr", "struct_type", "struct_def", "struct_size",
    "flags", "alloc_size", "sizeof_expr", "is_flexible", "target_name",
]
ALLOCATIONS_COLS_9 = ALLOCATIONS_COLS_10[:9]
FIELD_ACCESS_COLS_7 = [
    "type", "field", "parent", "location", "function_name", "file_path", "line",
]
FIELD_ACCESS_COLS = FIELD_ACCESS_COLS_7[:4]
STRUCTS_COLS_18 = [
    "struct_name", "file_path", "start_line", "end_line", "byte_size",
    "member_count", "is_anonymous", "is_typedef", "has_flex_member",
    "field_name", "field_path", "field_type", "byte_offset", "bit_offset",
    "bit_size", "is_funcptr", "is_flex", "array_len",
]
MACRO_LOCATION_COLS = ["macro_name", "file_path", "start_line", "end_line"]
MACRO_INVOCATION_COLS = [
    "macroinvocation_name", "file_path", "start_line", "end_line",
]
CONDITIONS_COLS = [
    "type", "definition", "condition", "argument", "call", "call_location",
]
CONDITIONS_NODE_COLS = [
    "conditions", "function", "conditions_location", "function_location",
]
SYSCALL_NODE_COLS = [
    "syscall", "function", "syscall_location", "function_location",
]
ENTRY_NODE_COLS = [
    "entry_kind", "entry", "function", "entry_location", "function_location",
]
FUNCTION_LOCATION_COLS = [
    "function_name", "file_path", "start_line", "end_line",
]
OPS_TARGETS_COLS = [
    "definition", "parent", "field", "target", "target_file", "target_start",
    "target_end", "exprcall_file", "exprcall_line", "exprcall_parent_start",
    "exprcall_parent_end",
]
CONFIGS_COLS = ["config", "path", "ifdef", "endif", "else_"]
ASYNC_EDGES_CSV_COLS_8 = [
    "caller", "callee", "mechanism", "form", "file", "line",
    "caller_file", "callee_file",
]
ASYNC_EDGES_CSV_COLS = ASYNC_EDGES_CSV_COLS_8[:6]
ASYNC_EDGES_DB_COLS_9 = [
    "caller", "callee", "mechanism", "context", "form", "file", "line",
    "caller_file", "callee_file",
]
ASYNC_EDGES_DB_COLS = ASYNC_EDGES_DB_COLS_9[:7]


def _resolve_file(
    config, explicit_opt: str, candidates: list[str], description: str
) -> Path | None:
    """Resolve an input file from an explicit CLI option or --results-dir."""
    explicit = config.getoption(explicit_opt)
    if explicit:
        path = Path(explicit)
        if path.exists():
            return path
        pytest.skip(
            f"{description} file not found at explicit path: {explicit}"
        )

    results_dir = config.getoption("--results-dir")
    if results_dir:
        rdir = Path(results_dir)
        for cand in candidates:
            path = rdir / cand
            if path.exists():
                return path
    return None


def _query_sqlite_table(
    db_path: str | Path, query: str, cols: list[str]
) -> list[dict]:
    """Execute a SELECT query on `db_path` and return dicts keyed by `cols`."""
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(query)
    rows = [
        {c: clean(str(v)) if v is not None else "" for c, v in zip(cols, raw)}
        for raw in cur.fetchall()
    ]
    conn.close()
    return rows


def _has_sqlite_table(db_path: str | Path | None, table_name: str) -> bool:
    """Return True if `db_path` is a SQLite database containing `table_name`."""
    if not db_path or not os.path.exists(db_path):
        return False
    try:
        conn = sqlite3.connect(str(db_path))
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        )
        found = cur.fetchone() is not None
        conn.close()
        return found
    except sqlite3.Error:
        return False


def _parse_all_calls_csv(path: Path) -> dict:
    """Parse an `all-calls.ql` 12-col (or 4-col) CSV into summary stats."""
    unique_locs: set[tuple[str, ...]] = set()
    sample_uris: list[str] = []
    sample_messages: list[str] = []
    edge_count = 0

    with open(path, "r", newline="", encoding="utf-8", errors="ignore") as fh:
        reader = csv.reader(fh)
        for idx, row in enumerate(reader):
            if len(row) < 4:
                continue
            if idx == 0 and row[0] in ("src_label", "a", "nodeFrom"):
                continue
            if len(row) >= 12:
                src_loc = tuple(row[0:6])
                dst_loc = tuple(row[6:12])
                pairs = ((row[0], row[1]), (row[6], row[7]))
            else:
                src_loc = (row[0], row[1])
                dst_loc = (row[2], row[3])
                pairs = (src_loc, dst_loc)
            edge_count += 1
            unique_locs.add(src_loc)
            unique_locs.add(dst_loc)
            for msg, url in pairs:
                if url and len(sample_uris) < 200:
                    sample_uris.append(url)
                if msg and len(sample_messages) < 200:
                    sample_messages.append(msg)

    return {
        "source": f"CSV ({path.name})",
        "locations": len(unique_locs),
        "edges": edge_count,
        "sample_uris": sample_uris,
        "sample_messages": sample_messages,
    }


def _index_syscall_node_locs(
    locs_path: str,
) -> tuple[
    dict[tuple[str, str], list[str]],
    dict[str, list[tuple[str, str]]],
    dict[str, str],
]:
    """Build lookup indices from 6-col or 3-col syscall-node-locs CSV."""
    loc_rows_6 = load_rows(
        locs_path, ["func", "file", "sl", "sc", "el", "ec"]
    )
    by_fn_file: dict[tuple[str, str], list[str]] = defaultdict(list)
    by_name: dict[str, list[tuple[str, str]]] = defaultdict(list)
    if loc_rows_6:
        for row in loc_rows_6:
            cfile = canonical_path(row["file"])
            loc_str = (
                f"{cfile}:{row['sl']}:{row['sc']}:{row['el']}:{row['ec']}"
            )
            by_fn_file[(row["func"], cfile)].append(loc_str)
            by_name[row["func"]].append((cfile, loc_str))
    else:
        for row in load_rows(locs_path, ["func", "file", "line"]):
            cfile = canonical_path(row["file"])
            loc_str = f"{cfile}:{row['line']}"
            by_fn_file[(row["func"], cfile)].append(loc_str)
            by_name[row["func"]].append((cfile, loc_str))

    sysloc = {}
    for name, file_loc_pairs in by_name.items():
        c_locs = [loc for f, loc in file_loc_pairs if f.endswith(".c")]
        sysloc[name] = c_locs[0] if c_locs else file_loc_pairs[0][1]
    return by_fn_file, by_name, sysloc


def _join_syscall_pairs_and_locs(pairs_path: str, locs_path: str) -> list[dict]:
    """Join syscall-node-pairs.csv with syscall-node-locs.csv on (fn, file)."""
    by_fn_file, by_name, sysloc = _index_syscall_node_locs(locs_path)
    pair_rows = load_rows(
        pairs_path, ["syscall", "function", "file"]
    ) or load_rows(pairs_path, ["syscall", "function"])
    assembled = []
    seen = set()
    for row in pair_rows:
        fn = row["function"]
        if row.get("file"):
            cfile = canonical_path(row["file"])
            flocs = by_fn_file.get((fn, cfile)) or [
                loc for _, loc in by_name.get(fn, [])
            ]
        else:
            flocs = [loc for _, loc in by_name.get(fn, [])]
        for floc in flocs or [""]:
            key = (row["syscall"], fn, sysloc.get(row["syscall"], ""), floc)
            if key not in seen:
                seen.add(key)
                assembled.append(dict(zip(SYSCALL_NODE_COLS, key)))
    return assembled


def _join_entry_pairs_and_locs(pairs_path: str, locs_path: str) -> list[dict]:
    """Join entry-node-pairs.csv with syscall-node-locs.csv on (fn, file)."""
    by_fn_file, by_name, entloc = _index_syscall_node_locs(locs_path)
    pair_rows = load_rows(
        pairs_path, ["entry_kind", "entry", "function", "file"]
    ) or load_rows(pairs_path, ["entry_kind", "entry", "function"])
    assembled = []
    seen = set()
    for row in pair_rows:
        fn = row["function"]
        if row.get("file"):
            cfile = canonical_path(row["file"])
            flocs = by_fn_file.get((fn, cfile)) or [
                loc for _, loc in by_name.get(fn, [])
            ]
        else:
            flocs = [loc for _, loc in by_name.get(fn, [])]
        eloc = entloc.get(row["entry"], "")
        for floc in flocs or [""]:
            key = (row["entry_kind"], row["entry"], fn, eloc, floc)
            if key not in seen:
                seen.add(key)
                assembled.append(dict(zip(ENTRY_NODE_COLS, key)))
    return assembled


# --------------------------------------------------------------------------- #
# Fixtures -- session scoped
# --------------------------------------------------------------------------- #
# pylint: disable=redefined-outer-name


@pytest.fixture(scope="session", autouse=True)
def _apply_kernel_src_dir(pytestconfig):
    """Apply --kernel-src-dir to KERNEL_SRC_DIR for the test session."""
    src_opt = pytestconfig.getoption("--kernel-src-dir")
    if not src_opt:
        yield
        return
    src_path = Path(src_opt).expanduser().resolve()
    if not src_path.is_dir():
        raise pytest.UsageError(
            f"--kernel-src-dir directory not found: {src_path}"
        )
    prev = os.environ.get("KERNEL_SRC_DIR")
    os.environ["KERNEL_SRC_DIR"] = str(src_path)
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("KERNEL_SRC_DIR", None)
        else:
            os.environ["KERNEL_SRC_DIR"] = prev


@pytest.fixture(scope="session")
def test_config(pytestconfig):
    """Return optional data_test JSON overrides from --test-config."""
    try:
        return load_test_config(
            pytestconfig.getoption("--test-config"), "data_test"
        )
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc


@pytest.fixture(scope="session")
def kernel(pytestconfig):
    """Return kernel version string under test."""
    explicit = pytestconfig.getoption("--kernel")
    if explicit:
        return explicit
    for opt in ("--sqlite-db", "--btf-db", "--db", "--results-dir"):
        val = pytestconfig.getoption(opt)
        if val:
            m = re.search(r"v?(\d+\.\d+\.\d+)", os.path.basename(str(val)))
            if m:
                return m.group(1)
    return "unknown"


@pytest.fixture(scope="session")
def baseline_path(pytestconfig):
    """Resolve JSON baseline path from --baseline, --kernel, or default."""
    explicit = pytestconfig.getoption("--baseline")
    if explicit:
        return explicit
    base_dir = Path(__file__).resolve().parent
    kernel_opt = pytestconfig.getoption("--kernel")
    if kernel_opt:
        kernel_bl = base_dir / f"{kernel_opt}.json"
        if kernel_bl.exists():
            return str(kernel_bl)
    default_bl = base_dir / "6.1.111.json"
    return str(default_bl) if default_bl.exists() else None


@pytest.fixture(scope="session")
def sqlite_db(pytestconfig):
    """Return path to unified SQLite database from --sqlite-db."""
    return pytestconfig.getoption("--sqlite-db")


@pytest.fixture(scope="session")
def allocs_db(pytestconfig):
    """Return path to allocs SQLite database from --allocs-db or --sqlite-db."""
    return pytestconfig.getoption("--allocs-db") or pytestconfig.getoption(
        "--sqlite-db"
    )


@pytest.fixture(scope="session")
def allocs(pytestconfig, allocs_db):
    """Load `allocs` rows from CSV or SQLite database."""
    path = _resolve_file(
        pytestconfig, "--allocs", ["allocs.csv"], "allocs output"
    )
    if path and _has_sqlite_table(path, "allocs"):
        allocs_db = path
        path = None
    if path:
        delim = sniff_delimiter(path)
        with open(path, encoding="utf-8", errors="ignore") as fh:
            first_line = fh.readline()
        ncols = len(first_line.split(delim))
        cols = ALLOCS_COLS_17 if ncols >= 17 else ALLOCS_COLS_12
        return load_rows(path, cols)

    if _has_sqlite_table(allocs_db, "allocs"):
        conn = sqlite3.connect(str(allocs_db))
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(allocs)")
        db_cols = {r[1] for r in cur.fetchall()}
        conn.close()
        has_flex = "is_flexible" in db_cols
        flex_expr = (
            "is_flexible"
            if has_flex
            else (
                "CASE WHEN allocSizeMin_value != allocSizeMax_value "
                "THEN 'true' ELSE 'false' END"
            )
        )
        return _query_sqlite_table(
            allocs_db,
            f"""
            SELECT call_value, type_value, objectSize_value, allocSizeMin_value,
                   allocSizeMax_value, allocSize_value, flagsMin_value,
                   flagsMax_value, flags_value, call_uri, call_startLine,
                   call_startColumn, {flex_expr}, depth_value, type_uri,
                   type_startLine, type_startColumn
            FROM allocs
            """,
            ALLOCS_COLS_17,
        )

    return pytest.skip(
        "allocs not supplied (pass --allocs, --results-dir with allocs.csv, "
        "or --allocs-db)"
    )


@pytest.fixture(scope="session")
def allocations(pytestconfig, sqlite_db):
    """Load `kmalloc_calls` (`allocations.ql`) rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--allocations",
        ["allocations.csv", "kmalloc_calls.csv"],
        "allocations output",
    )
    if path:
        delim = sniff_delimiter(path)
        with open(path, encoding="utf-8", errors="ignore") as fh:
            first_line = fh.readline()
        ncols = len(first_line.split(delim))
        cols = ALLOCATIONS_COLS_10 if ncols >= 10 else ALLOCATIONS_COLS_9
        return load_rows(path, cols)

    if _has_sqlite_table(sqlite_db, "kmalloc_calls"):
        return _query_sqlite_table(
            sqlite_db,
            """
            SELECT call_site, call_expr, struct_type, struct_def, struct_size,
                   flags, alloc_size, sizeof_expr, is_flexible
            FROM kmalloc_calls
            """,
            ALLOCATIONS_COLS_9,
        )

    return pytest.skip(
        "allocations not supplied (pass --allocations, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def field_access(pytestconfig, sqlite_db):
    """Load `field_access` rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--field-access",
        ["field-acces-type.csv", "field_access.csv"],
        "field_access output",
    )
    if path:
        rows_7 = load_rows(path, FIELD_ACCESS_COLS_7)
        return rows_7 if rows_7 else load_rows(path, FIELD_ACCESS_COLS)

    if _has_sqlite_table(sqlite_db, "field_access"):
        conn = sqlite3.connect(str(sqlite_db))
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(field_access)")
        db_cols = {r[1] for r in cur.fetchall()}
        conn.close()
        if {"function_name", "file_path", "line"}.issubset(db_cols):
            return _query_sqlite_table(
                sqlite_db,
                (
                    "SELECT type, field, parent, location, function_name, "
                    "file_path, line FROM field_access"
                ),
                FIELD_ACCESS_COLS_7,
            )
        return _query_sqlite_table(
            sqlite_db,
            "SELECT type, field, parent, location FROM field_access",
            FIELD_ACCESS_COLS,
        )

    return pytest.skip(
        "field_access not supplied (pass --field-access, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def macro_locations(pytestconfig, sqlite_db):
    """Load `macro_locations` rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--macro-locations",
        ["macro-locations.csv", "macro_locations.csv"],
        "macro_locations output",
    )
    if path:
        return load_rows(path, MACRO_LOCATION_COLS)

    if _has_sqlite_table(sqlite_db, "macro_locations"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT macro_name, file_path, start_line, end_line "
                "FROM macro_locations"
            ),
            MACRO_LOCATION_COLS,
        )

    return None


@pytest.fixture(scope="session")
def macro_invocations(pytestconfig, sqlite_db):
    """Load `macroinvocation_locations` rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--macro-invocations",
        ["macro-invocations.csv", "macroinvocation_locations.csv"],
        "macroinvocation_locations output",
    )
    if path:
        return load_rows(path, MACRO_INVOCATION_COLS)

    if _has_sqlite_table(sqlite_db, "macroinvocation_locations"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT macroinvocation_name, file_path, start_line, end_line "
                "FROM macroinvocation_locations"
            ),
            MACRO_INVOCATION_COLS,
        )

    return None


@pytest.fixture(scope="session")
def conditions(pytestconfig, sqlite_db):
    """Load `conditions` (`condition-graph-direct.ql`) rows from CSV or DB."""
    path = _resolve_file(
        pytestconfig,
        "--conditions",
        ["condition-graph-direct.csv", "conditions.csv"],
        "conditions output",
    )
    if path:
        return load_rows(path, CONDITIONS_COLS)

    if _has_sqlite_table(sqlite_db, "conditions"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT type, definition, condition, argument, call, "
                "call_location FROM conditions"
            ),
            CONDITIONS_COLS,
        )

    return pytest.skip(
        "conditions not supplied (pass --conditions, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def conditions_node(pytestconfig, sqlite_db):
    """Load `conditions_node` (`condition-graph-all.ql`) rows from CSV or DB."""
    path = _resolve_file(
        pytestconfig,
        "--conditions-node",
        ["condition-graph-all.csv", "conditions_node.csv"],
        "conditions_node output",
    )
    if path:
        return load_rows(path, CONDITIONS_NODE_COLS)

    if _has_sqlite_table(sqlite_db, "conditions_node"):
        # Note: conditions_node can have 27.7M+ rows; fetch sample from SQLite.
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT conditions, function, conditions_location, "
                "function_location FROM conditions_node LIMIT 250000"
            ),
            CONDITIONS_NODE_COLS,
        )

    return pytest.skip(
        "conditions_node not supplied (pass --conditions-node, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def conditions_node_total_rows(pytestconfig, sqlite_db, conditions_node):
    """Return full `conditions_node` row count (exact even in SQLite mode)."""
    path = _resolve_file(
        pytestconfig,
        "--conditions-node",
        ["condition-graph-all.csv", "conditions_node.csv"],
        "conditions_node output",
    )
    if not path and _has_sqlite_table(sqlite_db, "conditions_node"):
        conn = sqlite3.connect(str(sqlite_db))
        try:
            row = conn.execute(
                "SELECT COUNT(*) FROM conditions_node"
            ).fetchone()
            return int(row[0])
        finally:
            conn.close()
    return len(conditions_node)


@pytest.fixture(scope="session")
def all_calls_stats(pytestconfig, sqlite_db):
    """Return summary dict for all-calls CSV file or SQLite tables."""
    path = _resolve_file(
        pytestconfig,
        "--all-calls",
        ["all-calls.csv", "all_calls.csv"],
        "all-calls CSV output",
    )
    if path:
        return _parse_all_calls_csv(path)

    if _has_sqlite_table(sqlite_db, "edges") and _has_sqlite_table(
        sqlite_db, "locations"
    ):
        conn = sqlite3.connect(str(sqlite_db))
        cur = conn.cursor()
        loc_cnt = cur.execute("SELECT count(*) FROM locations").fetchone()[0]
        edge_cnt = cur.execute("SELECT count(*) FROM edges").fetchone()[0]
        sample_rows = cur.execute(
            "SELECT uri, message FROM locations LIMIT 200"
        ).fetchall()
        conn.close()
        return {
            "source": f"SQLite ({Path(sqlite_db).name})",
            "locations": loc_cnt,
            "edges": edge_cnt,
            "sample_uris": [r[0] for r in sample_rows if r[0]],
            "sample_messages": [r[1] for r in sample_rows if r[1]],
        }

    return pytest.skip(
        "all-calls data not supplied (pass --all-calls, --results-dir with "
        "all-calls.csv, or --sqlite-db)"
    )


def _find_btf_target_path(pytestconfig) -> str | None:
    """Return the first existing BTF SQLite DB or CSV path from CLI options."""
    results_dir = pytestconfig.getoption("--results-dir")
    candidates = [
        pytestconfig.getoption("--btf-db"),
        pytestconfig.getoption("--btf"),
        pytestconfig.getoption("--db"),
        pytestconfig.getoption("--sqlite-db"),
        os.path.join(results_dir, "btf.db") if results_dir else None,
        os.path.join(results_dir, "btf.csv") if results_dir else None,
    ]
    for cand in candidates:
        if cand and os.path.exists(cand):
            return cand
    return None


@pytest.fixture(scope="session")
def btf_sizes(pytestconfig):
    """Map struct_name -> struct_size (selecting max size per struct name)."""
    target_path = _find_btf_target_path(pytestconfig)
    if not target_path:
        return pytest.skip(
            "BTF ground truth not supplied (pass --btf-db <btf.db> or "
            "--btf <path>)"
        )

    sizes_int: dict[str, int] = {}
    is_sqlite = False
    try:
        with open(target_path, "rb") as fh:
            is_sqlite = fh.read(16).startswith(b"SQLite format 3")
    except OSError:
        pass

    if is_sqlite:
        try:
            conn = sqlite3.connect(target_path)
            cursor = conn.cursor()
            cursor.execute(
                "SELECT struct_name, struct_size FROM types "
                "WHERE struct_size > 0;"
            )
            for sname, ssize in cursor.fetchall():
                if sname and ssize is not None:
                    key = str(sname)
                    sizes_int[key] = max(sizes_int.get(key, 0), int(ssize))
            conn.close()
        except sqlite3.Error as exc:
            return pytest.skip(
                f"SQLite database at {target_path} does not contain a valid "
                f"BTF 'types' table: {exc}"
            )
    else:
        for row in load_rows(target_path, ["struct_name", "struct_size"]):
            if row["struct_name"] and row["struct_size"].isdigit():
                name = row["struct_name"]
                sizes_int[name] = max(
                    sizes_int.get(name, 0), int(row["struct_size"])
                )

    if not sizes_int:
        return pytest.skip(f"No BTF struct sizes found in {target_path}")
    return {k: str(v) for k, v in sizes_int.items()}


@pytest.fixture(scope="session")
def syscall_node(pytestconfig, sqlite_db):
    """Load 4-column syscall_node data from CSVs or SQLite DB."""
    explicit_combined = pytestconfig.getoption("--syscall-node")
    if explicit_combined and os.path.exists(explicit_combined):
        return load_rows(explicit_combined, SYSCALL_NODE_COLS)

    results_dir = pytestconfig.getoption("--results-dir")
    pairs_path = pytestconfig.getoption("--syscall-node-pairs") or (
        os.path.join(results_dir, "syscall-node-pairs.csv")
        if results_dir
        else None
    )
    locs_path = pytestconfig.getoption("--syscall-node-locs") or (
        os.path.join(results_dir, "syscall-node-locs.csv")
        if results_dir
        else None
    )

    if (
        pairs_path
        and locs_path
        and os.path.exists(pairs_path)
        and os.path.exists(locs_path)
    ):
        return _join_syscall_pairs_and_locs(pairs_path, locs_path)

    if pairs_path and os.path.exists(pairs_path):
        pair_rows_3 = load_rows(pairs_path, ["syscall", "function", "file"])
        pair_rows = (
            pair_rows_3
            if pair_rows_3
            else load_rows(pairs_path, ["syscall", "function"])
        )
        return [
            {
                "syscall": r["syscall"],
                "function": r["function"],
                "syscall_location": "",
                "function_location": (
                    f"{canonical_path(r['file'])}:1" if r.get("file") else ""
                ),
            }
            for r in pair_rows
        ]

    if results_dir:
        comb = os.path.join(results_dir, "syscall_node.csv")
        if os.path.exists(comb):
            return load_rows(comb, SYSCALL_NODE_COLS)

    if _has_sqlite_table(sqlite_db, "syscall_node"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT syscall, function, syscall_location, "
                "function_location FROM syscall_node"
            ),
            SYSCALL_NODE_COLS,
        )

    return pytest.skip(
        "syscall_node data not supplied (pass --syscall-node, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def syscall_node_pairs(pytestconfig, syscall_node):
    """Load syscall-node-pairs.ql rows (or fall back to syscall_node)."""
    results_dir = pytestconfig.getoption("--results-dir")
    pairs_path = pytestconfig.getoption("--syscall-node-pairs") or (
        os.path.join(results_dir, "syscall-node-pairs.csv")
        if results_dir
        else None
    )
    if pairs_path and os.path.exists(pairs_path):
        rows_3 = load_rows(pairs_path, ["syscall", "function", "file"])
        return (
            rows_3 if rows_3 else load_rows(pairs_path, ["syscall", "function"])
        )
    return syscall_node


@pytest.fixture(scope="session")
def syscall_node_locs(pytestconfig, sqlite_db):
    """Load syscall-node-locs.ql rows (or reconstruct from SQLite)."""
    results_dir = pytestconfig.getoption("--results-dir")
    locs_path = pytestconfig.getoption("--syscall-node-locs") or (
        os.path.join(results_dir, "syscall-node-locs.csv")
        if results_dir
        else None
    )
    if locs_path and os.path.exists(locs_path):
        rows_6 = load_rows(
            locs_path, ["func", "file", "sl", "sc", "el", "ec"]
        )
        return (
            rows_6
            if rows_6
            else load_rows(locs_path, ["func", "file", "sl"])
        )

    if _has_sqlite_table(sqlite_db, "function_locations"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT function_name, file_path, start_line, 1, end_line, 1 "
                "FROM function_locations"
            ),
            ["func", "file", "sl", "sc", "el", "ec"],
        )

    return pytest.skip(
        "syscall-node-locs not supplied (pass --syscall-node-locs, "
        "--results-dir, or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def function_locations(pytestconfig, sqlite_db):
    """Load `function_locations` rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--function-locations",
        ["functions.csv", "function_locations.csv"],
        "function_locations output",
    )
    if path:
        return load_rows(path, FUNCTION_LOCATION_COLS)

    if _has_sqlite_table(sqlite_db, "function_locations"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT function_name, file_path, start_line, end_line "
                "FROM function_locations"
            ),
            FUNCTION_LOCATION_COLS,
        )

    return pytest.skip(
        "function_locations not supplied (pass --function-locations, "
        "--results-dir, or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def ops_targets(pytestconfig, sqlite_db):
    """Load `ops_targets` (`ops_edges.ql`) rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--ops-targets",
        ["ops_edges.csv", "ops_targets.csv"],
        "ops_targets output",
    )
    if path:
        return load_rows(path, OPS_TARGETS_COLS)

    if _has_sqlite_table(sqlite_db, "ops_targets"):
        return _query_sqlite_table(
            sqlite_db,
            """
            SELECT definition, parent, field, target, target_file, target_start,
                   target_end, exprcall_file, exprcall_line,
                   exprcall_parent_start, exprcall_parent_end
            FROM ops_targets
            """,
            OPS_TARGETS_COLS,
        )

    return pytest.skip(
        "ops_targets not supplied (pass --ops-targets, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def configs(pytestconfig, sqlite_db):
    """Load `configs` (`kernel-configs-needed.ql`) rows from CSV or DB."""
    path = _resolve_file(
        pytestconfig,
        "--configs",
        ["kernel-configs-needed.csv", "configs.csv"],
        "configs output",
    )
    if path:
        return load_rows(path, CONFIGS_COLS)

    if _has_sqlite_table(sqlite_db, "configs"):
        return _query_sqlite_table(
            sqlite_db,
            "SELECT config, path, ifdef, endif, else_ FROM configs",
            CONFIGS_COLS,
        )

    return pytest.skip(
        "configs not supplied (pass --configs, --results-dir, or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def structs(pytestconfig, sqlite_db):
    """Load `structs` (`structs.ql` / `struct_locations` + `struct_fields`)."""
    path = _resolve_file(
        pytestconfig,
        "--structs",
        ["structs.csv"],
        "structs output",
    )
    if path:
        return load_rows(path, STRUCTS_COLS_18)

    if _has_sqlite_table(sqlite_db, "struct_locations") and _has_sqlite_table(
        sqlite_db, "struct_fields"
    ):
        return _query_sqlite_table(
            sqlite_db,
            """
            SELECT sl.struct_name, sl.file_path, sl.start_line, sl.end_line,
                   sl.byte_size, sl.member_count, sl.is_anonymous,
                   sl.is_typedef, sl.has_flex_member,
                   sf.field_name, sf.field_path, sf.field_type, sf.byte_offset,
                   COALESCE(sf.bit_offset, -1), COALESCE(sf.bit_size, -1),
                   sf.is_funcptr, sf.is_flex, COALESCE(sf.array_len, -1)
            FROM struct_fields sf
            JOIN struct_locations sl
              ON sl.struct_name = sf.struct_name
             AND sl.file_path = sf.file_path
             AND sl.start_line = sf.start_line
            """,
            STRUCTS_COLS_18,
        )

    return pytest.skip(
        "structs not supplied (pass --structs, --results-dir with structs.csv, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def async_edges(pytestconfig, sqlite_db):
    """Load `async_edges` (`async-edges.ql`) rows from CSV or SQLite DB."""
    path = _resolve_file(
        pytestconfig,
        "--async-edges",
        ["async-edges.csv", "async_edges.csv"],
        "async_edges output",
    )
    if path:
        rows_8 = load_rows(path, ASYNC_EDGES_CSV_COLS_8)
        return rows_8 if rows_8 else load_rows(path, ASYNC_EDGES_CSV_COLS)

    if _has_sqlite_table(sqlite_db, "async_edges"):
        conn = sqlite3.connect(str(sqlite_db))
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(async_edges)")
        db_cols = {r[1] for r in cur.fetchall()}
        conn.close()
        if {"caller_file", "callee_file"}.issubset(db_cols):
            return _query_sqlite_table(
                sqlite_db,
                """
                SELECT caller, callee, mechanism, context, form, file, line,
                       caller_file, callee_file
                FROM async_edges
                """,
                ASYNC_EDGES_DB_COLS_9,
            )
        return _query_sqlite_table(
            sqlite_db,
            """
            SELECT caller, callee, mechanism, context, form, file, line
            FROM async_edges
            """,
            ASYNC_EDGES_DB_COLS,
        )

    return pytest.skip(
        "async_edges not supplied (pass --async-edges, --results-dir, "
        "or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def entry_node(pytestconfig, sqlite_db):
    """Load 5-column entry_node data from CSVs or SQLite DB."""
    explicit_combined = pytestconfig.getoption("--entry-node")
    if explicit_combined and os.path.exists(explicit_combined):
        return load_rows(explicit_combined, ENTRY_NODE_COLS)

    results_dir = pytestconfig.getoption("--results-dir")
    pairs_path = pytestconfig.getoption("--entry-node-pairs") or (
        os.path.join(results_dir, "entry-node-pairs.csv")
        if results_dir
        else None
    )
    locs_path = pytestconfig.getoption("--syscall-node-locs") or (
        os.path.join(results_dir, "syscall-node-locs.csv")
        if results_dir
        else None
    )

    if (
        pairs_path
        and locs_path
        and os.path.exists(pairs_path)
        and os.path.exists(locs_path)
    ):
        return _join_entry_pairs_and_locs(pairs_path, locs_path)

    if pairs_path and os.path.exists(pairs_path):
        pair_rows_4 = load_rows(
            pairs_path, ["entry_kind", "entry", "function", "file"]
        )
        pair_rows = (
            pair_rows_4
            if pair_rows_4
            else load_rows(pairs_path, ["entry_kind", "entry", "function"])
        )
        return [
            {
                "entry_kind": r["entry_kind"],
                "entry": r["entry"],
                "function": r["function"],
                "entry_location": "",
                "function_location": (
                    f"{canonical_path(r['file'])}:1" if r.get("file") else ""
                ),
            }
            for r in pair_rows
        ]

    if results_dir:
        comb = os.path.join(results_dir, "entry_node.csv")
        if os.path.exists(comb):
            return load_rows(comb, ENTRY_NODE_COLS)

    if _has_sqlite_table(sqlite_db, "entry_node"):
        return _query_sqlite_table(
            sqlite_db,
            (
                "SELECT entry_kind, entry, function, entry_location, "
                "function_location FROM entry_node"
            ),
            ENTRY_NODE_COLS,
        )

    return pytest.skip(
        "entry_node data not supplied (pass --entry-node, --entry-node-pairs, "
        "--results-dir, or --sqlite-db)"
    )


@pytest.fixture(scope="session")
def entry_node_pairs(pytestconfig, entry_node):
    """Load entry-node-pairs.ql rows (or fall back to entry_node)."""
    results_dir = pytestconfig.getoption("--results-dir")
    pairs_path = pytestconfig.getoption("--entry-node-pairs") or (
        os.path.join(results_dir, "entry-node-pairs.csv")
        if results_dir
        else None
    )
    if pairs_path and os.path.exists(pairs_path):
        rows_4 = load_rows(
            pairs_path, ["entry_kind", "entry", "function", "file"]
        )
        return (
            rows_4
            if rows_4
            else load_rows(pairs_path, ["entry_kind", "entry", "function"])
        )
    return entry_node
