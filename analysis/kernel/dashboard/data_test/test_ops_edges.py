"""Data-quality checks for the `ops_targets` table (ops_edges.ql output).

This table resolves indirect calls through kernel operations structs
(file_operations, inode_operations, ...) to concrete target functions. It has
never been validated against anything, so these checks are intrinsic and
cross-table only -- there is no reference dump.
"""

from __future__ import annotations

import random

from common import (
    load_baseline,
    locate_kernel_source_file,
    pct,
    report,
    scan_compiled_c_targets,
    top_counts,
)
import pytest

FORBIDDEN_ASYNC_PARENTS_FIELDS = {
    ("callback_head", "func"),
    ("hrtimer", "function"),
    ("sock", "sk_data_ready"),
    ("sock", "sk_write_space"),
    ("sock", "sk_destruct"),
    ("kiocb", "ki_complete"),
}

MACRO_TOKENS = (
    "DEFINE_",
    "DECLARE_",
    "ATTR",
    "TRACE_EVENT",
    "LSM_HOOK",
    "FOPS",
    "PARAM",
    "INTERVAL_TREE",
    "IPSET_",
    "mtype_",
)


class _OpsSourceVerifier:
    """Cached kernel C source-code verifier for `ops_targets` rows."""

    def __init__(self, kernel: str) -> None:
        self.kernel = kernel
        self._cache: dict[str, list[str]] = {}

    def get_lines(self, rel_file: str) -> list[str]:
        """Return cached file lines for `rel_file`."""
        if rel_file not in self._cache:
            full = locate_kernel_source_file(rel_file, self.kernel)
            if not full:
                self._cache[rel_file] = []
            else:
                with open(
                    full, "r", encoding="utf-8", errors="ignore"
                ) as handle:
                    self._cache[rel_file] = handle.read().splitlines()
        return self._cache[rel_file]

    def get_window(
        self,
        rel_file: str,
        line_no: int,
        pad: int = 15,
        end_line: int | None = None,
    ) -> str:
        """Return text window `[line_no - pad, (end_line or line_no) + pad]`."""
        lines = self.get_lines(rel_file)
        if not lines or line_no <= 0:
            return ""
        stop_line = end_line if end_line and end_line >= line_no else line_no
        start = max(0, line_no - 1 - pad)
        end = min(len(lines), stop_line + pad)
        return "\n".join(lines[start:end])

    def verify_row(self, row: dict[str, str]) -> tuple[bool, bool]:
        """Verify registration site and call site against kernel C source."""
        def_parts = row["definition"].split(":")
        def_line = (
            int(def_parts[1])
            if len(def_parts) > 1 and def_parts[1].isdigit()
            else 1
        )
        def_end = (
            int(def_parts[3])
            if len(def_parts) > 3 and def_parts[3].isdigit()
            else def_line
        )
        call_line = (
            int(row["exprcall_line"]) if row["exprcall_line"].isdigit() else 1
        )
        tgt_start = (
            int(row["target_start"]) if row["target_start"].isdigit() else 1
        )

        def_win = self.get_window(
            def_parts[0], def_line, pad=15, end_line=def_end
        )
        tgt_win = self.get_window(row["target_file"], tgt_start, pad=10)
        call_win = self.get_window(row["exprcall_file"], call_line, pad=25)

        target = row["target"]
        field = row["field"]
        reg_ok = (
            target in def_win
            or target in tgt_win
            or any(tok in def_win for tok in MACRO_TOKENS)
        )
        call_ok = (
            field in call_win
            or (field == "input" and "netlink_rcv" in call_win)
            or any(
                m in call_win
                for m in ("outb", "virtio_cread", "ehdr_", "shdr_")
            )
        )
        return reg_ok, call_ok


def test_ops_targets_not_empty(ops_targets, kernel):
    """Verify ops_targets contains resolved indirect call edges."""
    report(f"ops_targets rows [{kernel}]", {"rows": len(ops_targets)})
    assert (
        ops_targets
    ), "no ops-table edges -- indirect call resolution produced nothing"


def test_ops_targets_fields_are_populated(ops_targets):
    """Every edge needs a parent struct, a field, and a target to be useful."""
    blank_parent = sum(1 for r in ops_targets if not r["parent"])
    blank_field = sum(1 for r in ops_targets if not r["field"])
    blank_target = sum(1 for r in ops_targets if not r["target"])
    unnamed_parent = sum(
        1
        for r in ops_targets
        if "unnamed" in r["parent"] or r["parent"] == "<anon>"
    )
    report(
        "field population",
        {
            "blank parent": blank_parent,
            "blank field": blank_field,
            "blank target": blank_target,
            "unnamed parent": unnamed_parent,
        },
    )
    assert blank_target == 0, "edges without a resolved target are useless"
    assert unnamed_parent == 0, "anonymous struct containers must be resolved"
    assert pct(blank_parent, len(ops_targets)) < 5.0
    assert pct(blank_field, len(ops_targets)) < 5.0


def test_ops_targets_cover_known_ops_structs(ops_targets):
    """Verify well-known dispatch tables appear in ops_targets."""
    parents = {r["parent"] for r in ops_targets}
    expected = {"file_operations", "inode_operations"}
    present = expected & parents
    report(
        "ops struct coverage",
        {
            "distinct parent structs": len(parents),
            "expected present": f"{sorted(present)}",
        },
    )
    report("top parent structs", top_counts(ops_targets, "parent"))
    assert (
        present
    ), f"none of {sorted(expected)} appear among {len(parents)} parent structs"


def _collect_ops_target_sets(
    ops_targets: list[dict],
) -> dict[str, set]:
    """Partition ops_targets into per-idiom target sets."""
    genl_parents = (
        "genl_ops",
        "genl_small_ops",
        "genl_split_ops",
        "genl_family",
    )
    return {
        "open_fs": {
            r["target"]
            for r in ops_targets
            if r["parent"] == "file_operations"
            and r["field"] == "open"
            and r["exprcall_file"].endswith("fs/open.c")
        },
        "proto_sendmsg": {
            r["target"]
            for r in ops_targets
            if r["parent"] == "proto" and r["field"] == "sendmsg"
        },
        "sock_sendmsg": {
            r["target"]
            for r in ops_targets
            if r["parent"] == "proto_ops"
            and r["field"] == "sendmsg"
            and r["exprcall_file"].endswith("net/socket.c")
        },
        "shrinker": {
            r["target"] for r in ops_targets if r["parent"] == "shrinker"
        },
        "genl_targets": {
            r["target"]
            for r in ops_targets
            if r["parent"] in genl_parents
            and r["field"] in ("doit", "dumpit")
        },
        "genl_fields": {
            r["field"] for r in ops_targets if r["parent"] in genl_parents
        },
        "nl_cfg": {
            r["target"]
            for r in ops_targets
            if r["parent"] == "netlink_kernel_cfg" and r["field"] == "input"
        },
        "async_leaks": {
            (r["parent"], r["field"])
            for r in ops_targets
            if (r["parent"], r["field"]) in FORBIDDEN_ASYNC_PARENTS_FIELDS
        },
    }


def _recall_summary(
    extracted: set[str], expected: set[str]
) -> tuple[float, str]:
    """Return `(recall_pct, formatted_summary)` for compiled-C recall."""
    if not expected:
        return 100.0, str(len(extracted))
    recalled = len(extracted & expected)
    rate = pct(recalled, len(expected))
    summary = (
        f"{recalled} / {len(expected)} ({rate:.1f}%, "
        f"total extracted: {len(extracted)})"
    )
    return rate, summary


def test_ops_targets_indirect_idioms(
    ops_targets, function_locations, kernel
):
    """Verify dynamic assign, local-var def-use, and genl split ops idioms."""
    known_funcs = {r["function_name"] for r in function_locations}
    sets = _collect_ops_target_sets(ops_targets)
    src_gt = scan_compiled_c_targets(
        function_locations,
        kernel,
        {
            "fops_open": (
                r"struct\s+file_operations\b[^;]+;",
                r"\.open\s*=\s*&?([A-Za-z_][A-Za-z0-9_]*)\b",
            ),
            "shrinker": (
                r"(?:->|\.)(?:count_objects|scan_objects)\s*=\s*"
                r"&?([A-Za-z_][A-Za-z0-9_]*)\b"
            ),
            "genl": (
                r"struct\s+genl_(?:small_|split_)?ops\b[^;]+;",
                r"\.(?:doit|dumpit)\s*=\s*&?([A-Za-z_][A-Za-z0-9_]*)\b",
            ),
        },
    )
    fops_open_src = src_gt.get("fops_open", set())
    shrinker_src = src_gt.get("shrinker", set())
    genl_src = src_gt.get("genl", set())
    recalls = {
        "fops_open": _recall_summary(sets["open_fs"], fops_open_src),
        "shrinker": _recall_summary(sets["shrinker"], shrinker_src),
        "genl": _recall_summary(sets["genl_targets"], genl_src),
    }

    report(
        "indirect ops idiom coverage (compiled-source normalized)",
        {
            "do_dentry_open recall (compiled C)": recalls["fops_open"][1],
            "proto.sendmsg targets": len(sets["proto_sendmsg"]),
            "sock_sendmsg_nosec targets": len(sets["sock_sendmsg"]),
            "shrinker recall (compiled C)": recalls["shrinker"][1],
            "genl doit/dumpit recall (compiled C)": recalls["genl"][1],
            "genl fields present": sorted(sets["genl_fields"]),
            "netlink_kernel_cfg.input targets": len(sets["nl_cfg"]),
            "async leaks": len(sets["async_leaks"]),
        },
    )

    assert (
        {"ext4_file_open", "generic_file_open"} & (fops_open_src or known_funcs)
    ) <= sets["open_fs"]
    assert (
        {"tcp_sendmsg", "udp_sendmsg", "raw_sendmsg", "ping_v4_sendmsg"}
        & known_funcs
    ) <= sets["proto_sendmsg"]
    assert (
        {"unix_stream_sendmsg", "netlink_sendmsg", "packet_sendmsg"}
        & known_funcs
    ) <= sets["sock_sendmsg"]
    assert (
        {
            "super_cache_scan",
            "deferred_split_scan",
            "count_shadow_nodes",
            "scan_shadow_nodes",
        }
        & known_funcs
    ) <= sets["shrinker"]
    if fops_open_src:
        assert recalls["fops_open"][0] >= 95.0, (
            f"file_operations.open recall against compiled C source is "
            f"{recalls['fops_open'][0]:.1f}% < 95.0% "
            f"(missed: {sorted(fops_open_src - sets['open_fs'])[:10]})"
        )
    if shrinker_src:
        assert recalls["shrinker"][0] >= 95.0, (
            f"shrinker callback recall against compiled C source is "
            f"{recalls['shrinker'][0]:.1f}% < 95.0% "
            f"(missed: {sorted(shrinker_src - sets['shrinker'])[:10]})"
        )
    if genl_src:
        assert recalls["genl"][0] >= 95.0, (
            f"genl doit/dumpit callback recall against compiled C source is "
            f"{recalls['genl'][0]:.1f}% < 95.0% "
            f"(missed: {sorted(genl_src - sets['genl_targets'])[:10]})"
        )
    assert (
        {"ctrl_getfamily", "ctrl_dumpfamily"} & known_funcs
    ) <= sets["genl_targets"]
    expected_genl_fields = {
        "doit",
        "dumpit",
        "start",
        "done",
        "pre_doit",
        "post_doit",
    }
    assert expected_genl_fields <= sets["genl_fields"], (
        "compatibleOpsField genl mapping missing fields: "
        f"{sorted(expected_genl_fields - sets['genl_fields'])}"
    )
    assert (
        {"genl_rcv", "rtnetlink_rcv", "nfnetlink_rcv"} & known_funcs
    ) <= sets["nl_cfg"]
    assert (
        not sets["async_leaks"]
    ), f"async_edges fields leaked into ops_targets: {sets['async_leaks']}"


def test_ops_target_line_ranges_are_ordered(ops_targets):
    """Verify target_start <= target_end for >=99.5% of ops target callbacks."""
    bad = [
        r
        for r in ops_targets
        if r["target_start"].isdigit()
        and r["target_end"].isdigit()
        and int(r["target_start"]) > int(r["target_end"])
    ]
    report(
        "target line ranges",
        {
            "start > end": len(bad),
            "pct": f"{pct(len(bad), len(ops_targets)):.2f}%",
        },
    )
    # Up to ~0.15% of kernel ops callbacks (e.g. SHOW_CPU_ATTR macros in
    # drivers/base/cpu.c) span header/macro boundaries.
    assert pct(len(bad), len(ops_targets)) < 0.5


def test_ops_targets_resolve_to_known_functions(
    ops_targets, function_locations
):
    """Verify resolved targets exist in extracted function_locations."""
    known = {r["function_name"] for r in function_locations}
    targets = {r["target"] for r in ops_targets if r["target"]}
    rate = pct(len(targets & known), len(targets))
    report(
        "targets vs function_locations",
        {
            "distinct targets": len(targets),
            "present %": f"{rate:.1f}",
            "missing": len(targets - known),
        },
    )
    assert rate >= 90.0, f"only {rate:.1f}% of ops targets are known functions"


def test_ops_targets_distribution(ops_targets, baseline_path):
    """Verify ops_targets row count does not drop below 75% of baseline."""
    base = load_baseline(baseline_path, "ops_targets")
    if not base:
        pytest.skip("no baseline recorded for ops_targets (--baseline)")
    report(
        "distribution",
        {"rows": len(ops_targets), "baseline rows": base.get("rows")},
    )
    if base.get("rows"):
        ratio = len(ops_targets) / base["rows"]
        assert ratio >= 0.75, (
            "ops_targets row count dropped below 75% of baseline "
            f"({len(ops_targets)} vs {base['rows']})"
        )


def test_ops_targets_source_code_verification(ops_targets, kernel):
    """Verify a stratified 300-row sample against on-disk kernel C source."""
    if not locate_kernel_source_file("fs/open.c", kernel):
        pytest.skip("kernel C source tree not available on disk")

    verifier = _OpsSourceVerifier(kernel)
    rng = random.Random(42)

    idiom_rows = [
        r
        for r in ops_targets
        if r["parent"]
        in (
            "shrinker",
            "proto",
            "genl_ops",
            "genl_small_ops",
            "genl_split_ops",
            "netlink_kernel_cfg",
        )
        or (
            r["parent"] == "file_operations"
            and r["field"] == "open"
            and r["exprcall_file"].endswith("fs/open.c")
        )
    ]
    other_rows = [r for r in ops_targets if r not in idiom_rows]
    n_idiom = min(150, len(idiom_rows))
    sample = rng.sample(idiom_rows, n_idiom) + rng.sample(
        other_rows, min(300 - n_idiom, len(other_rows))
    )

    outcomes = [verifier.verify_row(row) for row in sample]
    reg_ok = sum(1 for r_ok, _ in outcomes if r_ok)
    call_ok = sum(1 for _, c_ok in outcomes if c_ok)
    both_ok = sum(1 for r_ok, c_ok in outcomes if r_ok and c_ok)

    rate = pct(both_ok, len(sample))
    report(
        f"300-sample C source verification [{kernel}]",
        {
            "sampled": len(sample),
            "reg verified": f"{reg_ok}/{len(sample)}",
            "call verified": f"{call_ok}/{len(sample)}",
            "both verified": f"{both_ok}/{len(sample)} ({rate:.1f}%)",
        },
    )
    assert rate >= 95.0, (
        f"only {rate:.1f}% ({both_ok}/{len(sample)}) of sampled ops_targets "
        "rows verified against kernel C source"
    )


def test_ops_targets_shared_struct_instance_definitions(ops_targets):
    """Verify sibling fields in the same struct initializer share definition."""
    fops_by_def: dict[str, set[str]] = {}
    for row in ops_targets:
        if row["parent"] in ("file_operations", "proc_ops"):
            fops_by_def.setdefault(row["definition"], set()).add(row["field"])

    multi_field_defs = {
        defn: fields
        for defn, fields in fops_by_def.items()
        if len(fields) >= 2 and ("open" in fields or "proc_open" in fields)
    }
    report(
        "struct-instance definition grouping",
        {
            "fops/proc_ops instances": len(fops_by_def),
            "instances with open + sibling callbacks": len(multi_field_defs),
        },
    )
    assert len(multi_field_defs) >= 100, (
        "expected >=100 file_operations/proc_ops struct instances sharing a "
        "definition key across .open and sibling fields, got "
        f"{len(multi_field_defs)}"
    )
