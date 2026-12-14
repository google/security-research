#!/usr/bin/python3
"""Extracts Linux kernel BTF type information from vmlinux into SQLite."""

import argparse
from dataclasses import dataclass
import json
import logging
import os
import sqlite3
import subprocess
import tempfile
from typing import Any, Optional

from data.lib.db import open_sqlite_db
from data.lib.validation import (
    can_create_file,
    can_read_file,
    resolve_cli_tool,
    verify_cli_tools,
)

PAHOLE = resolve_cli_tool("PAHOLE_BIN", ("pahole",), "/usr/bin/pahole")
BPFTOOL = resolve_cli_tool("BPFTOOL_BIN", ("bpftool",), "/usr/sbin/bpftool")
READELF = resolve_cli_tool(
    "READELF_BIN", ("readelf", "llvm-readelf"), "/usr/bin/readelf"
)

_MODIFIER_KINDS = frozenset(
    ("TYPEDEF", "CONST", "VOLATILE", "RESTRICT", "TYPE_TAG")
)
_COMPOSITE_KINDS = frozenset(("ARRAY", "STRUCT", "UNION"))
_SQL_INSERT_BATCH_SIZE = 50000
_INSERT_TYPES_SQL = (
    "INSERT INTO types VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


@dataclass(frozen=True)
class BtfExpandContext:
    """Immutable context for recursive BTF struct/union member expansion."""

    types: dict[int, dict[str, Any]]
    struct_name: str
    struct_size: int
    parent_type: str
    prefix: str = ""
    bits_offset: int = 0

    def child(
        self,
        *,
        parent_type: Optional[str] = None,
        prefix: Optional[str] = None,
        bits_offset: Optional[int] = None,
    ) -> "BtfExpandContext":
        """Returns a child context with updated parent_type/prefix/offset."""
        return BtfExpandContext(
            types=self.types,
            struct_name=self.struct_name,
            struct_size=self.struct_size,
            parent_type=(
                self.parent_type if parent_type is None else parent_type
            ),
            prefix=self.prefix if prefix is None else prefix,
            bits_offset=(
                self.bits_offset if bits_offset is None else bits_offset
            ),
        )


def _align_bits_to_byte(bits: int) -> int:
    """Rounds a bit offset up to the nearest 8-bit byte boundary."""
    return ((bits + 7) // 8) * 8


def _read_elf_sections(
    filename: str, readelf_bin: Optional[str] = None
) -> str:
    """Returns decoded `readelf -S` section header output for `filename`."""
    readelf_path = readelf_bin or READELF
    abs_path = os.path.abspath(filename)
    return subprocess.check_output([readelf_path, "-S", abs_path]).decode(
        "utf-8"
    )


def has_btf_section(
    filename: str, readelf_bin: Optional[str] = None
) -> bool:
    """Checks if the ELF binary contains an embedded .BTF section."""
    return ".BTF" in _read_elf_sections(filename, readelf_bin=readelf_bin)


def inspect_vmlinux(
    filename: str, readelf_bin: Optional[str] = None
) -> tuple[str, bool]:
    """Validates an ELF64 vmlinux binary and reports embedded .BTF presence.

    Args:
        filename: Path to the kernel ELF binary.
        readelf_bin: Optional path to `readelf` or `llvm-readelf`.

    Returns:
        Tuple of `(normalized_vmlinux_path, has_embedded_btf)`.

    Raises:
        ValueError: If the file is unreadable, not ELF64, or lacks BTF/DWARF.
    """
    can_read_file(filename)
    abs_filename = os.path.abspath(filename)

    readelf_path = readelf_bin or READELF
    header_out = subprocess.check_output([readelf_path, "-h", abs_filename])
    if "ELF64" not in header_out.decode("utf-8"):
        logging.critical("Ooops! Not an ELF64 file: %s", abs_filename)
        raise ValueError(f"Not an ELF64 file: {abs_filename}")

    sections_out = _read_elf_sections(abs_filename, readelf_bin=readelf_path)
    has_btf = ".BTF" in sections_out
    if not has_btf and "debug" not in sections_out:
        logging.critical(
            "The binary provided isn't compiled with BTF or debug data: %s",
            abs_filename,
        )
        raise ValueError(f"Missing BTF/debug sections in: {abs_filename}")

    return abs_filename, has_btf


def vmlinux(filename: str, readelf_bin: Optional[str] = None) -> str:
    """Validates that the file is an ELF64 binary with BTF or debug data."""
    validated_path, _ = inspect_vmlinux(filename, readelf_bin=readelf_bin)
    return validated_path


def dump_btf_json(
    vmlinux_path: str,
    *,
    bpftool_bin: Optional[str] = None,
    pahole_bin: Optional[str] = None,
    readelf_bin: Optional[str] = None,
    has_btf: Optional[bool] = None,
) -> dict[str, Any]:
    """Dumps BTF data from vmlinux as JSON via bpftool or Pahole."""
    bpftool_path = bpftool_bin or BPFTOOL
    pahole_path = pahole_bin or PAHOLE
    vmlinux_path = os.path.abspath(vmlinux_path)
    embedded_btf = (
        has_btf_section(vmlinux_path, readelf_bin=readelf_bin)
        if has_btf is None
        else has_btf
    )
    if embedded_btf:
        logging.info(
            "Embedded .BTF section found in %s; extracting via bpftool.",
            vmlinux_path,
        )
        raw_json_data = subprocess.check_output(
            [bpftool_path, "btf", "dump", "--json", "file", vmlinux_path]
        )
    else:
        logging.info(
            "No embedded .BTF section in %s; encoding detached BTF via pahole.",
            vmlinux_path,
        )
        with tempfile.NamedTemporaryFile() as tmp:
            logging.info("TMP file created: %s", tmp.name)

            subprocess.run(
                [
                    pahole_path,
                    f"--btf_encode_detached={tmp.name}",
                    vmlinux_path,
                ],
                check=True,
            )

            if not os.path.getsize(tmp.name):
                logging.critical(
                    "The tmp file doesn't contain valid BTF encoded data: %s",
                    tmp.name,
                )
                raise ValueError(f"Empty detached BTF output: {tmp.name}")

            logging.info("Data size in TMP file: %d", os.path.getsize(tmp.name))
            raw_json_data = subprocess.check_output(
                [bpftool_path, "btf", "dump", "--json", "file", tmp.name]
            )

    if not raw_json_data:
        logging.critical(
            "The JSON formatted BTF data could not be extracted from: %s",
            vmlinux_path,
        )
        raise ValueError(f"Empty BTF JSON dump from: {vmlinux_path}")

    json_data: dict[str, Any] = {}
    try:
        json_data = json.loads(raw_json_data)
        logging.info("Length of parsed BTF JSON: %d", len(json_data))
    except ValueError:
        logging.critical("Can't parse BTF data in JSON format")

    return json_data


def unwrap_modifiers(
    btf_type: dict[str, Any], types: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    """Unwraps modifier wrappers (TYPEDEF, CONST, VOLATILE, RESTRICT, TYPE_TAG).

    Assigns typedef names to inline anonymous structs/enums.
    """
    while btf_type.get("kind") in _MODIFIER_KINDS:
        type_id = btf_type.get("type_id", 0)
        if (btf_type["kind"] == "TYPEDEF") and (
            types.get(type_id, {}).get("name") == "(anon)"
        ):
            name = btf_type["name"]
            btf_type = types[type_id]
            btf_type["name"] = name
        elif type_id != 0 and "type_id" in btf_type:
            btf_type = types[type_id]
        else:
            break
    return btf_type


def _format_named_decl(type_str: str, decl_name: str) -> str:
    """Formats a C parameter or member declaration string."""
    if decl_name != "(anon)":
        return (
            f"{type_str}{decl_name}"
            if type_str.endswith("*")
            else f"{type_str} {decl_name}"
        )
    return f"{type_str}?" if type_str.endswith("*") else f"{type_str} ?"


def format_func_proto(
    pointer_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> str:
    """Formats function prototype signature for FUNC_PROTO pointer targets."""
    proto_ctx = ctx.child(parent_type=pointer_type.get("name", "(anon)"))
    ret_type_name = "void"
    if pointer_type.get("ret_type_id", 0) != 0:
        expanded_object = obj.copy()
        expanded_object["type_id"] = pointer_type["ret_type_id"]
        deeper_types = _expand_member(proto_ctx, expanded_object)
        if deeper_types:
            ret_type_name = deeper_types[0]["type"]

    fun_params = []
    for param in pointer_type.get("params", []):
        if param.get("type_id", 0) != 0:
            expanded_object = obj.copy()
            expanded_object["type_id"] = param["type_id"]
            expanded_object["bits_offset"] = 0
            deeper_types = _expand_member(proto_ctx, expanded_object)
            if deeper_types:
                fun_params.append(
                    _format_named_decl(deeper_types[0]["type"], param["name"])
                )
        else:
            pname = param.get("name", "")
            param_str = ("void *" + pname) if pname != "(anon)" else "void *?"
            fun_params.append(param_str)

    return f"{ret_type_name} (*<name>) ({', '.join(fun_params)})"


def format_anonymous_struct_or_union(
    pointer_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> str:
    """Formats inline member strings for anonymous struct/union pointers."""
    anon_ctx = ctx.child(parent_type=pointer_type.get("name", "(anon)"))
    struct_members = []
    for member in pointer_type.get("members", []):
        if member.get("type_id", 0) != 0:
            expanded_object = obj.copy()
            expanded_object["type_id"] = member["type_id"]
            deeper_types = _expand_member(anon_ctx, expanded_object)
            if deeper_types:
                struct_members.append(
                    _format_named_decl(deeper_types[0]["type"], member["name"])
                )
        else:
            mname = member.get("name", "")
            mem_str = ("void *" + mname) if mname != "(anon)" else "void *?"
            struct_members.append(mem_str)

    kind_str = pointer_type["kind"].lower()
    return f"{kind_str} {{{', '.join(struct_members)}}} *"


def resolve_pointer_target(
    btf_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> str:
    """Resolves pointer target type and formats output type string."""
    if "type_id" not in btf_type:
        return "(anon) *"

    if btf_type["type_id"] == 0:
        return "void *"

    pointer_type = ctx.types[btf_type["type_id"]]
    depth = 0

    while "(anon)" in pointer_type.get("name", ""):
        depth += 1
        if depth > 100:
            break

        if pointer_type["kind"] in ("STRUCT", "UNION"):
            pointer_type["name"] = format_anonymous_struct_or_union(
                pointer_type, obj, ctx
            )
            break
        if pointer_type["kind"] == "FUNC_PROTO":
            pointer_type["name"] = format_func_proto(pointer_type, obj, ctx)
            break
        if "type_id" in pointer_type and pointer_type["type_id"] != 0:
            pointer_type = ctx.types[pointer_type["type_id"]]
        elif "type_id" in pointer_type and pointer_type["type_id"] == 0:
            pointer_type["name"] = "void"
            break
        else:
            break

    pname = pointer_type.get("name", "void")
    pkind = pointer_type.get("kind", "")

    if pkind == "STRUCT":
        return (
            ("struct " + pname + " *")
            if not pname.endswith(")")
            else ("struct " + pname)
        )
    if pkind == "CONST":
        return (
            ("const " + pname + " *")
            if not pname.endswith(")")
            else ("const " + pname)
        )
    return (pname + " *") if not pname.endswith(")") else pname


def _expand_leaf_array(
    elem_type: dict[str, Any],
    nr_elems: int,
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> list[dict[str, Any]]:
    """Fast-path expansion for fixed-size arrays of leaf BTF types."""
    object_bits_offset = obj["bits_offset"] + ctx.bits_offset
    template = process_pointer_or_scalar_type(
        elem_type, obj, ctx.child(bits_offset=object_bits_offset)
    )[0]
    kind = template["kind"]
    out_type = template["type"]
    nr_bits = template["nr_bits"]
    is_flex = template["is_flex"]
    base_name = f"{ctx.prefix}{obj['name']}"

    records: list[dict[str, Any]] = []
    cur_offset = object_bits_offset
    for index in range(nr_elems):
        cur_end = cur_offset + nr_bits
        records.append({
            "struct_name": ctx.struct_name,
            "struct_size": ctx.struct_size,
            "parent_type": ctx.parent_type,
            "kind": kind,
            "type": out_type,
            "name": f"{base_name}[{index}]",
            "bits_offset": cur_offset,
            "nr_bits": nr_bits,
            "bits_end": cur_end,
            "is_flex": is_flex,
        })
        cur_offset = _align_bits_to_byte(cur_end)
    return records


def _adjust_array_element_offsets(
    deeper_types: list[dict[str, Any]],
    object_bits_offset: int,
    obj_bits_offset: int,
) -> int:
    """Adjusts bit offsets for one composite array element; returns next bit."""
    if not deeper_types:
        return 0
    if len(deeper_types) == 1:
        elem = deeper_types[0]
        elem["bits_offset"] = object_bits_offset
        elem["bits_end"] -= obj_bits_offset
        return _align_bits_to_byte(elem["bits_end"])

    sorted_deepest = sorted(
        deeper_types, key=lambda x: x["bits_end"], reverse=True
    )
    cur_offset = object_bits_offset
    for element in reversed(sorted_deepest):
        element["bits_offset"] = cur_offset
        element["bits_end"] -= obj_bits_offset
        cur_offset = element["bits_end"]
    return _align_bits_to_byte(sorted_deepest[0]["bits_end"])


def process_array_type(
    btf_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> list[dict[str, Any]]:
    """Processes fixed-size array members by recursively unrolling indices."""
    nr_elems = btf_type["nr_elems"]
    if nr_elems <= 0:
        return []

    elem_type_id = btf_type["type_id"]
    elem_type = unwrap_modifiers(ctx.types[elem_type_id], ctx.types)
    if elem_type["kind"] not in _COMPOSITE_KINDS:
        return _expand_leaf_array(elem_type, nr_elems, obj, ctx)

    shallow_types: list[dict[str, Any]] = []
    obj_bits_offset = obj["bits_offset"]
    base_obj_name = obj["name"]
    object_bits_offset = obj_bits_offset + ctx.bits_offset

    for index in range(nr_elems):
        expanded_object = obj.copy()
        expanded_object["type_id"] = elem_type_id
        expanded_object["name"] = f"{base_obj_name}[{index}]"

        deeper_types = _expand_member(
            ctx.child(bits_offset=object_bits_offset), expanded_object
        )
        object_bits_offset = _adjust_array_element_offsets(
            deeper_types, object_bits_offset, obj_bits_offset
        )
        shallow_types.extend(deeper_types)

    return shallow_types


def process_struct_or_union_type(
    btf_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> list[dict[str, Any]]:
    """Processes struct or union members, including bitfield offsets."""
    shallow_types: list[dict[str, Any]] = []
    raw_members = btf_type.get("members", [])
    is_union = btf_type["kind"] == "UNION"
    parent_name = btf_type.get("name", "(anon)")
    base_bits_offset = ctx.bits_offset + obj["bits_offset"]
    struct_prefix = f"{ctx.prefix}{obj['name']}."
    bitfield_offset = 0

    for idx, member in enumerate(raw_members):
        new_prefix = (
            f"{ctx.prefix}/*{idx}:{obj['name']}*/"
            if is_union
            else struct_prefix
        )

        if "bitfield_size" in member:
            if idx == 0 or "bitfield_size" not in raw_members[idx - 1]:
                bitfield_offset = member["bits_offset"]
            member["bits_offset"] = bitfield_offset

            suffix = f":{member['bitfield_size']}"
            if suffix not in member["name"]:
                member["name"] = member["name"] + suffix

        member_ctx = ctx.child(
            parent_type=parent_name,
            prefix=new_prefix,
            bits_offset=base_bits_offset,
        )
        shallow_types.extend(_expand_member(member_ctx, member))

    return shallow_types


def process_pointer_or_scalar_type(
    btf_type: dict[str, Any],
    obj: dict[str, Any],
    ctx: BtfExpandContext,
) -> list[dict[str, Any]]:
    """Processes leaf node types (PTR, ENUM, ARRAY flex, INT, FLOAT, FWD)."""
    kind = btf_type["kind"]
    out_type = btf_type.get("name", "(anon)")
    is_flex = False

    if kind == "PTR":
        out_type = resolve_pointer_target(btf_type, obj, ctx)
        nr_bits = 64
        bits_end = ctx.bits_offset + obj["bits_offset"] + nr_bits
    elif kind in ("ENUM", "ENUM64"):
        nr_bits = btf_type.get("size", 4) * 8
        bits_end = ctx.bits_offset + obj["bits_offset"] + nr_bits
    elif kind == "ARRAY":
        expanded_object = obj.copy()
        expanded_object["type_id"] = btf_type["type_id"]
        expanded_object["bits_offset"] = 0
        flex_ctx = ctx.child(
            parent_type=btf_type.get("name", "(anon)"),
            bits_offset=0,
        )
        deeper = _expand_member(flex_ctx, expanded_object)
        nr_bits = max((x["bits_end"] for x in deeper), default=0)
        elem_kind = unwrap_modifiers(ctx.types[btf_type["type_id"]], ctx.types)[
            "kind"
        ]
        kind = f"ARRAY<{elem_kind}>"
        is_flex = True
        bits_end = ctx.bits_offset + obj["bits_offset"]
    else:
        if "nr_bits" in btf_type:
            nr_bits = btf_type["nr_bits"]
        elif "size" in btf_type:
            nr_bits = btf_type["size"] * 8
        else:
            nr_bits = 0
        bits_end = ctx.bits_offset + obj["bits_offset"] + nr_bits

    return [{
        "struct_name": ctx.struct_name,
        "struct_size": ctx.struct_size,
        "parent_type": ctx.parent_type,
        "kind": kind,
        "type": out_type,
        "name": ctx.prefix + obj["name"],
        "bits_offset": ctx.bits_offset + obj["bits_offset"],
        "nr_bits": nr_bits,
        "bits_end": bits_end,
        "is_flex": is_flex,
    }]


def _expand_member(
    ctx: BtfExpandContext,
    obj: dict[str, Any],
) -> list[dict[str, Any]]:
    """Recursively flattens a BTF member into shallow field records."""
    btf_type = unwrap_modifiers(ctx.types[obj["type_id"]], ctx.types)

    if btf_type["kind"] == "ARRAY" and btf_type.get("nr_elems", 0) > 0:
        return process_array_type(btf_type, obj, ctx)
    if btf_type["kind"] in ("STRUCT", "UNION"):
        return process_struct_or_union_type(btf_type, obj, ctx)
    return process_pointer_or_scalar_type(btf_type, obj, ctx)


def get_shallow(
    types: dict[int, dict[str, Any]],
    struct_name: str,
    struct_size: int,
    obj: dict[str, Any],
    parent_type: str,
) -> list[dict[str, Any]]:
    """Recursively flattens BTF member types into shallow field records."""
    ctx = BtfExpandContext(
        types=types,
        struct_name=struct_name,
        struct_size=struct_size,
        parent_type=parent_type,
    )
    return _expand_member(ctx, obj)


def create_types_table(
    json_data: dict[str, Any], con: sqlite3.Connection
) -> int:
    """Creates SQLite 'types' table schema and streams extracted fields."""
    con.execute("DROP TABLE IF EXISTS types;")

    con.execute("""CREATE TABLE types (
                struct_name TEXT NOT NULL,
                struct_size UNSIGNED BIG INT NOT NULL,
                parent_type TEXT NOT NULL,
                kind VARCHAR(15) NOT NULL,
                type TEXT NOT NULL,
                name TEXT NOT NULL,
                bits_offset UNSIGNED BIG INT,
                nr_bits UNSIGNED BIG INT,
                bits_end UNSIGNED BIG INT,
                is_flex BOOLEAN NOT NULL
                );""")
    logging.info("Types table created in DB.")

    types = {btf_type["id"]: btf_type for btf_type in json_data["types"]}
    batch: list[tuple[Any, ...]] = []
    total_rows = 0

    for btf_type in json_data["types"]:
        if btf_type["kind"] != "STRUCT":
            continue
        sname = btf_type.get("name", "(anon)")
        ssize = btf_type.get("size", 0)
        for member in btf_type.get("members", []):
            rows = get_shallow(types, sname, ssize, member, sname)
            batch.extend(
                (
                    r["struct_name"],
                    r["struct_size"],
                    r["parent_type"],
                    r["kind"],
                    r["type"],
                    r["name"],
                    r["bits_offset"],
                    r["nr_bits"],
                    r["bits_end"],
                    r["is_flex"],
                )
                for r in rows
            )
            if len(batch) >= _SQL_INSERT_BATCH_SIZE:
                con.executemany(_INSERT_TYPES_SQL, batch)
                total_rows += len(batch)
                batch.clear()

    if batch:
        con.executemany(_INSERT_TYPES_SQL, batch)
        total_rows += len(batch)
        batch.clear()

    if total_rows == 0:
        logging.critical(
            "Looks SUS no vars structures found in the whole JSON BTF dump!"
        )
        raise ValueError("No struct members found in BTF JSON data.")

    return total_rows


def create_sql_db(db_file: str, json_data: dict[str, Any]) -> None:
    """Connects to SQLite database file and writes BTF type records."""
    sqlite3.register_adapter(bool, int)
    sqlite3.register_converter("BOOLEAN", lambda v: bool(int(v)))

    with open_sqlite_db(db_file, fast_pragmas=True) as con:
        res = create_types_table(json_data, con)
        print(f"BTF data saved into Sqlite DB. Number of lines: {res}")


def check_tools(
    require_pahole: bool = True,
    *,
    bpftool_bin: Optional[str] = None,
    readelf_bin: Optional[str] = None,
    pahole_bin: Optional[str] = None,
) -> None:
    """Verifies that bpftool, readelf, and (optionally) pahole are runnable."""
    commands = [
        [bpftool_bin or BPFTOOL, "--version"],
        [readelf_bin or READELF, "--version"],
    ]
    if require_pahole:
        commands.insert(0, [pahole_bin or PAHOLE, "--version"])
    verify_cli_tools(commands)


def main(argv: Optional[list[str]] = None) -> None:
    """CLI entry point for extracting BTF field data from vmlinux to SQLite."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:%(message)s")

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "vmlinux",
        help="Kernel binary (vmlinux) with BTF or debug data (DWARF).",
        nargs=1,
    )
    parser.add_argument(
        "--db_file",
        nargs="?",
        help="Path where to store Sqlite3 DB with BTF data.",
        type=can_create_file,
        default="btf.db",
    )
    parser.add_argument(
        "--json_file",
        nargs="?",
        help="Path where to store JSON file with BTF data from vmlinux.",
        type=can_create_file,
        default=None,
    )
    parser.add_argument(
        "--readelf",
        help="Path to readelf or llvm-readelf binary.",
        default=None,
    )
    parser.add_argument(
        "--bpftool",
        help="Path to bpftool binary.",
        default=None,
    )
    parser.add_argument(
        "--pahole",
        help="Path to pahole binary.",
        default=None,
    )
    args = parser.parse_args(argv)

    vmlinux_path, has_btf = inspect_vmlinux(
        args.vmlinux[0], readelf_bin=args.readelf
    )

    check_tools(
        require_pahole=not has_btf,
        bpftool_bin=args.bpftool,
        readelf_bin=args.readelf,
        pahole_bin=args.pahole,
    )

    json_data = dump_btf_json(
        vmlinux_path,
        bpftool_bin=args.bpftool,
        pahole_bin=args.pahole,
        readelf_bin=args.readelf,
        has_btf=has_btf,
    )

    if args.json_file:
        with open(args.json_file, "w", encoding="utf-8") as json_out:
            json.dump(json_data, json_out)
        logging.info("Saved BTF JSON output to: %s", args.json_file)

    create_sql_db(args.db_file, json_data)


if __name__ == "__main__":
    main()
