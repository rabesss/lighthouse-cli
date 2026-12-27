#!/usr/bin/env python3
"""Strict offline write differential runner for guarded assignment submit.

Runs every selected case against the real Python reference CLI and the real
native Blood fixture CLI.  Default mode is fail-closed:

* a missing or unusable ``--native-bin``/``LH_FIXTURE_BIN`` exits 2;
* any reference failure or native failure exits 1;
* every selected case runs against both CLIs; there are no skip, xfail or
  "native command not wired" success paths;
* cases pinned to a preserved native fixture (the historical enforced-timer
  guard) run against that exact binary, resolved from ``--guard-native-bin``
  or ``lh-fixture-guard-9eac242`` beside ``--native-bin`` and verified by
  SHA-256; a missing or mismatched preserved binary exits 2. The preserved
  fixture can be rebuilt reproducibly from commit
  ``9eac2422238fdcf463fff54af24edff01fdd53f3`` with
  ``blood/tests/write_parity/build_guard_fixture.sh <toolchain-root>``.

``--reference-only`` is a development aid that runs only the reference side
and is never an acceptance result.  The runner imports only shared sandbox
helpers and the write-parity support module; it does not edit or import any
shared case module.

Usage:
    python3 blood/tests/write_parity/run_write_differential.py \
        --native-bin /tmp/lh-submit-2c612fb3/toolchain/lh-fixture
    python3 blood/tests/write_parity/run_write_differential.py --reference-only
    python3 blood/tests/write_parity/run_write_differential.py --filter SUB-07 --list
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve()
_TESTS_DIR = _HERE.parent.parent
_REPO_ROOT = _HERE.parents[3]
for _entry in (str(_TESTS_DIR), str(_REPO_ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from auth_parity.harness import (  # noqa: E402
    Fixture,
    NativeImpl,
    ReferenceImpl,
    Reply,
    configure_namespace,
    ensure_user_namespace,
    generate_tls_material,
)
from write_parity import (  # noqa: E402
    cases_assessment_create,
    cases_attempt,
    cases_attempt_account_isolation,
    cases_attempt_answer,
    cases_attempt_boundaries,
    cases_attempt_confirmations,
    cases_attempt_forget,
    cases_attempt_headers,
    cases_attempt_images,
    cases_attempt_isolation,
    cases_attempt_navigation,
    cases_attempt_page,
    cases_attempt_parser,
    cases_attempt_protocol,
    cases_attempt_guard,
    cases_attempt_preflight,
    cases_attempt_safety,
    cases_attempt_status,
    cases_attempt_submit,
    cases_attempt_timer_actions,
    cases_attempt_timed,
    cases_attempt_unlimited_paging,
    cases_attempt_verify,
    cases_attempt_workflow_recovery,
    cases_attempt_workflow_answer,
    cases_attempt_workflow_next,
    cases_attempt_workflow_previous,
    cases_attempt_workflow_single_session,
    cases_attempt_workflow_submit,
    cases_attempt_workflow_verify,
    cases_preview,
    cases_submit,
)
from write_parity.support import Case  # noqa: E402


def _all_cases() -> list[Case]:
    selected: list[Case] = []
    seen: set[str] = set()
    for module in (
        cases_submit,
        cases_assessment_create,
        cases_attempt,
        cases_attempt_account_isolation,
        cases_attempt_answer,
        cases_attempt_boundaries,
        cases_attempt_confirmations,
        cases_attempt_headers,
        cases_attempt_guard,
        cases_attempt_preflight,
        cases_attempt_safety,
        cases_attempt_status,
        cases_attempt_submit,
        cases_attempt_timer_actions,
        cases_attempt_timed,
        cases_attempt_unlimited_paging,
        cases_attempt_forget,
        cases_attempt_images,
        cases_attempt_isolation,
        cases_attempt_navigation,
        cases_attempt_page,
        cases_attempt_parser,
        cases_attempt_protocol,
        cases_attempt_verify,
        cases_attempt_workflow_recovery,
        cases_attempt_workflow_answer,
        cases_attempt_workflow_next,
        cases_attempt_workflow_previous,
        cases_attempt_workflow_single_session,
        cases_attempt_workflow_submit,
        cases_attempt_workflow_verify,
        cases_preview,
    ):
        for item in module.CASES:
            if item.id in seen:
                raise RuntimeError(f"duplicate write-parity case id: {item.id}")
            seen.add(item.id)
            selected.append(item)
    return selected


def _default_scenario(_request: Any) -> Reply:
    return Reply.json(404, {"Message": "unset fixture behavior"})


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_GUARD_FIXTURE_NAME = "lh-fixture-guard-9eac242"


def _resolve_case_fixture(
    required_sha256: str,
    native_bin: Path,
    native_sha256: str,
    explicit: str,
) -> tuple[Path | None, str | None]:
    if native_sha256 == required_sha256:
        return native_bin, None
    if explicit:
        candidate = Path(explicit).expanduser()
        source = "--guard-native-bin"
    else:
        candidate = native_bin.parent / _GUARD_FIXTURE_NAME
        source = f"{_GUARD_FIXTURE_NAME} beside --native-bin"
    if not candidate.is_file():
        return None, (
            f"case-required native fixture not found ({source}): {candidate} "
            f"(required sha256 {required_sha256}); rebuild it with "
            "blood/tests/write_parity/build_guard_fixture.sh <toolchain-root> "
            "or pass --guard-native-bin"
        )
    if not os.access(candidate, os.X_OK):
        return None, f"case-required native fixture is not executable: {candidate}"
    actual = _sha256(candidate)
    if actual != required_sha256:
        return None, (
            f"case-required native fixture sha256 mismatch for {candidate}: "
            f"expected {required_sha256}, got {actual}; rebuild it with "
            "blood/tests/write_parity/build_guard_fixture.sh <toolchain-root>"
        )
    return candidate, None


def _run_one(
    case: Case,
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
        return False, str(exc) or "assertion failed", {"elapsed": round(elapsed, 3)}
    except Exception as exc:  # noqa: BLE001 - report sanitized failure type/message
        elapsed = time.monotonic() - started
        return False, f"unexpected {exc.__class__.__name__}: {exc}", {"elapsed": round(elapsed, 3)}


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    ensure_user_namespace(argv)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--native-bin",
        default=os.environ.get("LH_FIXTURE_BIN", ""),
        help="Path to the native fixture binary (or set LH_FIXTURE_BIN).",
    )
    parser.add_argument(
        "--guard-native-bin",
        default=os.environ.get("LH_GUARD_FIXTURE_BIN", ""),
        help=(
            "Preserved fixture binary for the historical enforced-timer guard "
            "(defaults to lh-fixture-guard-9eac242 beside --native-bin)."
        ),
    )
    parser.add_argument(
        "--reference-only",
        action="store_true",
        help="Development aid: run only the reference side (never an acceptance result).",
    )
    parser.add_argument("--filter", default="", help="Only run cases whose id contains this text.")
    parser.add_argument("--row", default="", help="Only run cases mapped to this coverage row.")
    parser.add_argument("--list", action="store_true", help="List cases and exit.")
    parser.add_argument("--json-out", default="", help="Write a secret-free JSON summary to this path.")
    parser.add_argument("--keep-workspace", action="store_true", help="Keep the temporary test workspace.")
    args = parser.parse_args(argv)

    selected = [
        item
        for item in _all_cases()
        if (not args.filter or args.filter in item.id)
        and (not args.row or args.row in item.rows)
    ]
    if args.list:
        for item in selected:
            fixture_note = (
                f" [native fixture sha256 {item.native_fixture_sha256}]"
                if item.native_fixture_sha256
                else ""
            )
            print(f"{item.id}\t{','.join(item.rows)}\t{item.title}{fixture_note}")
        print(f"{len(selected)} case(s)")
        return 0
    if not selected:
        print("error: no write-parity cases matched the selection", file=sys.stderr)
        return 2

    native_bin: Path | None = None
    native_sha256 = ""
    if not args.reference_only:
        if not args.native_bin:
            print(
                "error: native fixture binary is required in default mode "
                "(pass --native-bin or set LH_FIXTURE_BIN, or use --reference-only)",
                file=sys.stderr,
            )
            return 2
        native_bin = Path(args.native_bin).expanduser()
        if not native_bin.is_file():
            print(f"error: native fixture binary not found: {native_bin}", file=sys.stderr)
            return 2
        if not os.access(native_bin, os.X_OK):
            print(f"error: native fixture binary is not executable: {native_bin}", file=sys.stderr)
            return 2
        native_sha256 = _sha256(native_bin)

    routed_fixtures: dict[str, Path] = {}
    if native_bin is not None:
        required_shas = sorted(
            {
                item.native_fixture_sha256
                for item in selected
                if item.native_fixture_sha256 is not None
            }
        )
        for required_sha in required_shas:
            resolved, error = _resolve_case_fixture(
                required_sha,
                native_bin,
                native_sha256,
                args.guard_native_bin,
            )
            if resolved is None:
                print(f"error: {error}", file=sys.stderr)
                return 2
            routed_fixtures[required_sha] = resolved

    workspace = Path(tempfile.mkdtemp(prefix="lh-write-differential-"))
    workspace.chmod(0o700)
    fixture: Fixture | None = None
    summary: dict[str, Any] = {
        "mode": "reference-only" if args.reference_only else "differential",
        "native_bin": str(native_bin) if native_bin is not None else None,
        "native_sha256": native_sha256 or None,
        "native_fixture_routes": [
            {
                "sha256": required_sha,
                "path": str(path),
                "cases": [
                    item.id
                    for item in selected
                    if item.native_fixture_sha256 == required_sha
                ],
            }
            for required_sha, path in sorted(routed_fixtures.items())
        ],
        "reference": {"pass": 0, "fail": 0},
        "native": {"pass": 0, "fail": 0, "not_run": 0},
        "cases": [],
    }
    exit_code = 0
    try:
        configure_namespace(workspace)
        tls = generate_tls_material(workspace)
        fixture = Fixture(workspace, tls)
        reference = ReferenceImpl(fixture)
        native_targets: dict[str, NativeImpl] = {}
        if native_bin is not None:
            native_targets[native_sha256] = NativeImpl(fixture, native_bin)
            for required_sha, path in routed_fixtures.items():
                native_targets[required_sha] = NativeImpl(fixture, path)
        native = native_targets.get(native_sha256) if native_bin is not None else None
        if args.reference_only:
            print("mode: reference-only (native side not run; development aid only)")
        else:
            print(f"native fixture binary: {native_bin}")
            print(f"native fixture sha256: {native_sha256}")
            for route in summary["native_fixture_routes"]:
                print(
                    f"routed native fixture: {route['path']} sha256 {route['sha256']} "
                    f"for {', '.join(route['cases'])}"
                )

        for item in selected:
            ref_ok, ref_err, ref_meta = _run_one(item, reference, workspace, fixture)
            if ref_ok:
                summary["reference"]["pass"] += 1
            else:
                summary["reference"]["fail"] += 1
                exit_code = 1

            native_state = "not-run"
            native_err: str | None = None
            native_meta: dict[str, Any] = {}
            case_target = native
            case_bin = native_bin
            case_sha = native_sha256
            if item.native_fixture_sha256 is not None:
                case_sha = item.native_fixture_sha256
                case_bin = routed_fixtures[case_sha]
                case_target = native_targets[case_sha]
            if case_target is None:
                summary["native"]["not_run"] += 1
            else:
                nat_ok, nat_err, nat_meta = _run_one(item, case_target, workspace, fixture)
                native_meta = nat_meta
                if nat_ok:
                    summary["native"]["pass"] += 1
                    native_state = "pass"
                else:
                    summary["native"]["fail"] += 1
                    native_state = "fail"
                    native_err = nat_err
                    exit_code = 1
            if case_bin is not None:
                native_meta["native_bin"] = str(case_bin)
                native_meta["native_sha256"] = case_sha

            case_ok = ref_ok and (native is None or native_state == "pass")
            print(
                f"{'PASS' if case_ok else 'FAIL'} {item.id:<40} "
                f"[{','.join(item.rows)}] ref={'pass' if ref_ok else 'fail'} "
                f"native={native_state} ref={ref_meta.get('elapsed', 0.0):.2f}s "
                f"native={native_meta.get('elapsed', 0.0):.2f}s"
            )
            if not ref_ok:
                print(f"     reference: {ref_err}")
            if native_state == "fail":
                print(f"     native:    {native_err}")
            summary["cases"].append(
                {
                    "id": item.id,
                    "title": item.title,
                    "rows": list(item.rows),
                    "reference": {
                        "status": "pass" if ref_ok else "fail",
                        "error": ref_err,
                        **ref_meta,
                    },
                    "native": {
                        "status": native_state,
                        "error": native_err,
                        **native_meta,
                    },
                }
            )
    finally:
        if fixture is not None:
            fixture.close()
        keep = args.keep_workspace or os.environ.get("LH_WRITE_PARITY_KEEP") == "1"
        if keep:
            print(f"workspace kept: {workspace}")
        else:
            shutil.rmtree(workspace, ignore_errors=True)

    if args.reference_only:
        exit_code = 1 if summary["reference"]["fail"] else 0
    elif summary["native"]["fail"] or summary["native"]["not_run"]:
        exit_code = 1

    print(
        "summary: "
        f"mode={summary['mode']} | "
        f"reference pass={summary['reference']['pass']} fail={summary['reference']['fail']} | "
        f"native pass={summary['native']['pass']} fail={summary['native']['fail']} "
        f"not-run={summary['native']['not_run']}"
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
