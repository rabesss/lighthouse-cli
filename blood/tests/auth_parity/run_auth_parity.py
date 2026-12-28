#!/usr/bin/env python3
"""Run offline auth parity cases against reference and native fixture CLIs.

Usage:
    python3 blood/tests/auth_parity/run_auth_parity.py
    python3 blood/tests/auth_parity/run_auth_parity.py --native-bin /path/to/lh-fixture
    python3 blood/tests/auth_parity/run_auth_parity.py --filter AUTH17 --list
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any

# Allow direct execution as a script.
if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from auth_parity.harness import (  # noqa: E402
    Fixture,
    NativeImpl,
    ReferenceImpl,
    Reply,
    configure_namespace,
    ensure_user_namespace,
    generate_tls_material,
)
from auth_parity.cases_core import CASES  # noqa: E402


def _default_scenario(_request: Any) -> Reply:
    return Reply.json(404, {"Message": "unset fixture behavior"})


def _run_one(
    case: Any,
    target: Any,
    workspace: Path,
    fixture: Fixture,
) -> tuple[bool, str | None, dict[str, Any]]:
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
        message = str(exc) or "assertion failed"
        return False, message, {"elapsed": round(elapsed, 3)}
    except Exception as exc:  # noqa: BLE001 - report sanitized failure type/message
        elapsed = time.monotonic() - started
        message = f"unexpected {exc.__class__.__name__}: {exc}"
        return False, message, {"elapsed": round(elapsed, 3)}


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    ensure_user_namespace(argv)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--native-bin",
        default=os.environ.get("LH_FIXTURE_BIN", ""),
        help="Path to the lead's test-only lh-fixture binary (or LH_FIXTURE_BIN).",
    )
    parser.add_argument("--filter", default="", help="Only run cases whose id contains this text.")
    parser.add_argument("--auth-row", default="", help="Only run cases mapped to this AUTH row.")
    parser.add_argument("--list", action="store_true", help="List cases and exit.")
    parser.add_argument("--json-out", default="", help="Write a secret-free JSON summary to this path.")
    parser.add_argument("--keep-workspace", action="store_true", help="Keep the temporary test workspace.")
    args = parser.parse_args(argv)

    selected = [
        case
        for case in CASES
        if (not args.filter or args.filter in case.id)
        and (not args.auth_row or args.auth_row in case.auth_rows)
    ]

    if args.list:
        for case in selected:
            print(f"{case.id}\t{','.join(case.auth_rows)}\t{case.title}")
        print(f"{len(selected)} case(s)")
        return 0
    if not selected:
        print("error: no case matches the selection", file=sys.stderr)
        return 2

    native_bin = Path(args.native_bin).expanduser().resolve() if args.native_bin else None
    if native_bin is not None and not native_bin.is_file():
        print(f"error: native fixture binary not found: {native_bin}", file=sys.stderr)
        return 2

    workspace = Path(tempfile.mkdtemp(prefix="lh-auth-parity-"))
    workspace.chmod(0o700)
    fixture: Fixture | None = None
    summary: dict[str, Any] = {
        "reference": {"pass": 0, "fail": 0},
        "native": {
            "pass": 0,
            "fail": 0,
            "skip_pending_binary": 0,
            "skip_not_applicable": 0,
        },
        "cases": [],
    }
    exit_code = 0
    try:
        configure_namespace(workspace)
        tls = generate_tls_material(workspace)
        fixture = Fixture(workspace, tls)
        reference = ReferenceImpl(fixture)
        native = NativeImpl(fixture, native_bin) if native_bin is not None else None

        if native is None:
            print("native fixture binary: not supplied; reference cases run, native comparisons pending")
        else:
            print(f"native fixture binary: {native_bin}")

        for case in selected:
            ref_ok, ref_err, ref_meta = _run_one(case, reference, workspace, fixture)
            if ref_ok:
                summary["reference"]["pass"] += 1
            else:
                summary["reference"]["fail"] += 1
                exit_code = 1

            native_state = "pending"
            native_err: str | None = None
            native_meta: dict[str, Any] = {}
            if native is None:
                summary["native"]["skip_pending_binary"] += 1
                native_state = "pending"
            elif not case.native_supported:
                summary["native"]["skip_not_applicable"] += 1
                native_state = "skip"
                native_err = case.native_note or "not applicable to native"
            else:
                nat_ok, nat_err, nat_meta = _run_one(case, native, workspace, fixture)
                native_meta = nat_meta
                if nat_ok:
                    summary["native"]["pass"] += 1
                    native_state = "pass"
                else:
                    summary["native"]["fail"] += 1
                    native_state = "fail"
                    native_err = nat_err
                    exit_code = 1

            elapsed = ref_meta.get("elapsed", 0.0)
            native_label = {
                "pending": "pending-binary",
                "skip": "skip",
                "pass": "pass",
                "fail": "fail",
            }[native_state]
            print(
                f"{'PASS' if ref_ok and native_state != 'fail' else 'FAIL'} {case.id:<42} "
                f"[{','.join(case.auth_rows)}] ref={'pass' if ref_ok else 'fail'} "
                f"native={native_label} {elapsed:.2f}s"
            )
            if not ref_ok:
                print(f"     reference: {ref_err}")
            if native_state == "fail":
                print(f"     native:    {native_err}")
            elif native_state == "skip":
                print(f"     native:    skipped ({native_err})")

            summary["cases"].append(
                {
                    "id": case.id,
                    "title": case.title,
                    "auth_rows": list(case.auth_rows),
                    "reference": {
                        "status": "pass" if ref_ok else "fail",
                        "error": ref_err,
                        **ref_meta,
                    },
                    "native": {
                        "status": native_state,
                        "error": native_err,
                        "note": case.native_note if not case.native_supported else None,
                        **native_meta,
                    },
                }
            )
    finally:
        if fixture is not None:
            fixture.close()
        keep = args.keep_workspace or os.environ.get("LH_AUTH_PARITY_KEEP") == "1"
        if keep:
            print(f"workspace kept: {workspace}")
        else:
            shutil.rmtree(workspace, ignore_errors=True)

    print(
        "summary: "
        f"reference pass={summary['reference']['pass']} fail={summary['reference']['fail']} | "
        f"native pass={summary['native']['pass']} fail={summary['native']['fail']} "
        f"pending-binary={summary['native']['skip_pending_binary']} "
        f"skip={summary['native']['skip_not_applicable']}"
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
