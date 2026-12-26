#!/usr/bin/env python3
"""Validate blood/coverage.md against the captured reference Click inventory.

No third-party dependencies are needed for the stored-inventory check. Pass
--live to also compare the stored inventory with the live reference Click tree
(requires the reference Python dependencies, e.g. PYTHONPATH=/tmp/lh-ref-deps).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAP = ROOT / "blood" / "coverage.md"
INVENTORY = Path(__file__).resolve().parent / "coverage-inventory.json"
ID_RE = re.compile(r"^[A-Z]+-\d{2}$")
STATUSES = {"not started", "in progress", "done", "blocked"}
NON_LEAF_PREFIX = "("


def split_row(line: str) -> list[str]:
    cells: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == "|":
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    cells.append("".join(buf).strip())
    if cells and cells[0] == "":
        cells = cells[1:]
    if cells and cells[-1] == "":
        cells = cells[:-1]
    return cells


def parse_map() -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for lineno, line in enumerate(MAP.read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("| "):
            continue
        cells = split_row(line)
        if not cells or cells[0] in {"ID", "---"} or set(cells[0]) <= {"-"}:
            continue
        if not ID_RE.match(cells[0]):
            continue
        if len(cells) != 8:
            raise SystemExit(f"coverage.md:{lineno}: expected 8 columns, got {len(cells)}: {cells[0]}")
        rows.append(
            {
                "line": str(lineno),
                "id": cells[0],
                "old_leaf": cells[1],
                "workflow": cells[2],
                "source": cells[3],
                "tests": cells[4],
                "new_command": cells[5],
                "status": cells[6],
                "evidence": cells[7],
            }
        )
    return rows


def option_present(text: str, opt: str) -> bool:
    # Avoid matching -s inside --semester or --file inside --file-x.
    pattern = r"(?<![A-Za-z0-9-])" + re.escape(opt) + r"(?![A-Za-z0-9-])"
    return re.search(pattern, text) is not None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="compare stored inventory with live Click tree")
    args = parser.parse_args()

    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    if args.live:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import reference_inventory

        live = reference_inventory.collect()
        keys = ("leaf_count", "group_count", "groups", "leaves")
        if {k: live[k] for k in keys} != {k: inventory.get(k) for k in keys}:
            print("Stored inventory does not match the live reference Click tree.", file=sys.stderr)
            return 1

    rows = parse_map()
    errors: list[str] = []
    ids: set[str] = set()
    leaves_map = {
        leaf.replace(".", " "): spec for leaf, spec in inventory["leaves"].items()
    }
    rows_by_leaf: dict[str, list[dict[str, str]]] = {leaf: [] for leaf in leaves_map}

    for row in rows:
        rid = row["id"]
        if rid in ids:
            errors.append(f"duplicate id {rid}")
        ids.add(rid)
        if row["status"] not in STATUSES:
            errors.append(f"{rid}: invalid status {row['status']!r}")
        if row["status"] in {"done", "blocked"} and not row["evidence"]:
            errors.append(f"{rid}: {row['status']} row needs comparison/blocker evidence")
        if row["status"] == "not started" and row["evidence"]:
            errors.append(f"{rid}: not started row should have empty evidence")
        if not row["new_command"]:
            errors.append(f"{rid}: missing new command")
        leaf_cell = row["old_leaf"]
        if leaf_cell.startswith(NON_LEAF_PREFIX):
            continue
        for leaf in [part.strip() for part in leaf_cell.split(";")]:
            if leaf not in leaves_map:
                errors.append(f"{rid}: unknown old leaf {leaf!r}")
            else:
                rows_by_leaf[leaf].append(row)

    for leaf, spec in leaves_map.items():
        matching = rows_by_leaf[leaf]
        if not matching:
            errors.append(f"leaf not mapped: {leaf}")
            continue
        combined = "\n".join(row["workflow"] for row in matching)
        for opts in spec["options"]:
            for opt in opts:
                if not option_present(combined, opt):
                    errors.append(f"leaf {leaf}: option {opt} not mapped")

    by_prefix: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for row in rows:
        prefix = row["id"].split("-")[0]
        by_prefix[prefix] = by_prefix.get(prefix, 0) + 1
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1

    print(f"Coverage rows: {len(rows)}")
    print(f"Reference leaves: {inventory['leaf_count']}; mapped: {sum(1 for v in rows_by_leaf.values() if v)}")
    print("Rows by area: " + ", ".join(f"{k}={v}" for k, v in sorted(by_prefix.items())))
    print("Rows by status: " + ", ".join(f"{k}={v}" for k, v in sorted(by_status.items())))
    if errors:
        print("Coverage map errors:", file=sys.stderr)
        for err in errors:
            print(" - " + err, file=sys.stderr)
        return 1
    print("OK: every registered leaf and option is represented in coverage.md.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
