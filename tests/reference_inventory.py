#!/usr/bin/env python3
"""Inventory the reference Lighthouse Click command tree.

This is reference-test tooling only; it is not part of the Blood CLI runtime.
Run from the repository root with the reference dependencies available, e.g.:

    PYTHONPATH=/tmp/lh-ref-deps python3 tests/reference_inventory.py \
        --output tests/coverage-inventory.json

or pass --live to check an existing inventory against the live Click tree.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def collect() -> dict[str, Any]:
    repo = Path(__file__).resolve().parents[1] / ".reference"
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    import click

    from lighthouse_cli.cli import cli
    from lighthouse_cli import __version__

    leaves: dict[str, Any] = {}
    groups: list[str] = []

    def walk(command: click.Command, path: list[str]) -> None:
        if isinstance(command, click.Group):
            if path:
                groups.append(".".join(path))
            ctx = click.Context(command)
            for name in command.list_commands(ctx):
                child = command.get_command(ctx, name)
                if child is None:
                    continue
                walk(child, [*path, name])
            return
        options: list[list[str]] = []
        arguments: list[dict[str, str]] = []
        for param in command.params:
            if param.name == "help":
                continue
            if isinstance(param, click.Argument):
                arguments.append(
                    {
                        "name": param.name or "",
                        "type": getattr(param.type, "name", type(param.type).__name__),
                        "required": bool(param.required),
                        "nargs": str(param.nargs),
                    }
                )
            else:
                options.append(list(param.opts))
        leaves[".".join(path)] = {
            "options": options,
            "arguments": arguments,
        }

    walk(cli, [])
    return {
        "reference_commit": "b0eccdf2ea84061781d15314956d44770803164d",  # pragma: allowlist secret
        "reference_package_version": __version__,
        "click_version": click.__version__,
        "leaf_count": len(leaves),
        "group_count": len(groups),
        "groups": sorted(groups),
        "leaves": dict(sorted(leaves.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--live", type=Path, help="compare a saved inventory with the live tree")
    args = parser.parse_args()
    inventory = collect()
    if args.live:
        saved = json.loads(args.live.read_text(encoding="utf-8"))
        live_view = {k: inventory[k] for k in ("leaf_count", "group_count", "groups", "leaves")}
        saved_view = {k: saved.get(k) for k in ("leaf_count", "group_count", "groups", "leaves")}
        if live_view != saved_view:
            print("Inventory differs from the live reference Click tree.", file=sys.stderr)
            return 1
        print(f"Inventory matches live Click tree: {inventory['leaf_count']} leaves.")
        return 0
    text = json.dumps(inventory, indent=2, sort_keys=False) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
        print(f"Wrote {args.output} ({inventory['leaf_count']} leaves, {inventory['group_count']} groups).")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
