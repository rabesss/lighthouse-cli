#!/usr/bin/env python3
"""Reference-only offline comparison runner for read commands.

This runner executes the real Python reference CLI against synthetic local
HTTPS fixtures in a private user/network/mount namespace.  It is deliberately
reference-only: no native fixture binary is accepted, no case is skipped and
no failure is converted into success.  Native comparison for wired commands is
added separately once the reference expectations and fixture routes exist.

Usage:
    python3 blood/tests/read_parity/run_reference.py --list
    python3 blood/tests/read_parity/run_reference.py
    python3 blood/tests/read_parity/run_reference.py --filter CFG-09
    python3 blood/tests/read_parity/run_reference.py --row RD-10 \
        --json-out /tmp/lh-read-reference-summary.json
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# Allow direct execution as a script.
_HERE = Path(__file__).resolve()
_TESTS_DIR = _HERE.parent.parent
_REPO_ROOT = _HERE.parents[3]
for _entry in (str(_TESTS_DIR), str(_REPO_ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from auth_parity.harness import (  # noqa: E402
    Fixture,
    ReferenceImpl,
    Reply,
    configure_namespace,
    ensure_user_namespace,
    generate_tls_material,
)
from read_parity import cases_cfg, cases_content, cases_reads  # noqa: E402,F401
from read_parity.support import Case  # noqa: E402


def _all_cases() -> list[Case]:
    modules = (cases_cfg, cases_content, cases_reads)
    selected: list[Case] = []
    seen: set[str] = set()
    for module in modules:
        for item in module.CASES:
            if item.id in seen:
                raise RuntimeError(f"duplicate read-parity case id: {item.id}")
            seen.add(item.id)
            selected.append(item)
    return selected


def _default_scenario(_request: Any) -> Reply:
    return Reply.json(404, {"Message": "unset fixture behavior"})


def _run_one(case: Case, target: ReferenceImpl, workspace: Path, fixture: Fixture) -> tuple[bool, str | None, dict[str, Any]]:
    root = workspace / "cases" / case.id / target.kind
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    fixture.reset(_default_scenario)
    tc = target.make_case(root)
    started = time.monotonic()
    try:
        observation = case.fn(tc)
        if not isinstance(observation, dict):
            observation = {"result": observation}
        elapsed = time.monotonic() - started
        return True, None, {"elapsed": round(elapsed, 3), "observation": observation}
    except AssertionError as exc:
        elapsed = time.monotonic() - started
        return False, str(exc) or "assertion failed", {"elapsed": round(elapsed, 3)}
    except Exception as exc:  # noqa: BLE001 - report sanitized failure type/message
        elapsed = time.monotonic() - started
        return False, f"unexpected {exc.__class__.__name__}: {exc}", {"elapsed": round(elapsed, 3)}


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    ensure_user_namespace(argv)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--filter", default="", help="Only run cases whose id contains this text.")
    parser.add_argument("--row", default="", help="Only run cases mapped to this coverage row.")
    parser.add_argument("--list", action="store_true", help="List cases and exit.")
    parser.add_argument("--json-out", default="", help="Write a secret-free JSON summary to this path.")
    parser.add_argument("--keep-workspace", action="store_true", help="Keep the temporary test workspace.")
    args = parser.parse_args(argv)

    all_cases = _all_cases()
    selected = [
        item
        for item in all_cases
        if (not args.filter or args.filter in item.id)
        and (not args.row or args.row in item.rows)
    ]
    if args.list:
        for item in selected:
            print(f"{item.id}\t{','.join(item.rows)}\t{item.title}")
        print(f"{len(selected)} case(s)")
        return 0
    if not selected:
        print("error: no case matches the selection", file=sys.stderr)
        return 2
    if not selected:
        print("error: no read-parity cases matched the selection", file=sys.stderr)
        return 2

    workspace = Path(tempfile.mkdtemp(prefix="lh-read-differential-"))
    workspace.chmod(0o700)
    fixture: Fixture | None = None
    summary: dict[str, Any] = {
        "mode": "reference-only",
        "reference": {"pass": 0, "fail": 0},
        "cases": [],
    }
    exit_code = 0
    try:
        configure_namespace(workspace)
        tls = generate_tls_material(workspace)
        fixture = Fixture(workspace, tls)
        reference = ReferenceImpl(fixture)
        print("mode: reference-only (native side not run)")
        for item in selected:
            ok, error, meta = _run_one(item, reference, workspace, fixture)
            if ok:
                summary["reference"]["pass"] += 1
            else:
                summary["reference"]["fail"] += 1
                exit_code = 1
            print(
                f"{'PASS' if ok else 'FAIL'} {item.id:<26} "
                f"[{','.join(item.rows)}] {meta['elapsed']:.2f}s"
            )
            if error:
                print(f"     reference: {error}")
            summary["cases"].append(
                {
                    "id": item.id,
                    "title": item.title,
                    "rows": list(item.rows),
                    "reference": {
                        "status": "pass" if ok else "fail",
                        "error": error,
                        **meta,
                    },
                }
            )
    finally:
        if fixture is not None:
            fixture.close()
        keep = args.keep_workspace or os.environ.get("LH_READ_PARITY_KEEP") == "1"
        if keep:
            print(f"workspace kept: {workspace}")
        else:
            shutil.rmtree(workspace, ignore_errors=True)

    print(
        "summary: "
        f"mode=reference-only reference pass={summary['reference']['pass']} "
        f"fail={summary['reference']['fail']}"
    )
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        out.chmod(0o600)
        print(f"summary written: {out}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
