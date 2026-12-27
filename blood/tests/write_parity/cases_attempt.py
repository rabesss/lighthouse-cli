"""Differential cases for learner quiz attempts (ATT-01 summary/dry-run)."""
from __future__ import annotations

import json
from typing import Any

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit
from write_parity.support import (
    USAGE_MESSAGE,
    case_registry,
    parse_success,
    stderr_error_line,
    tree_state,
)

CASES, case = case_registry()

DRY_RUN_START = {
    "mode": "learner",
    "operation": "start",
    "course_id": 10,
    "quiz_id": 20,
    "dry_run": True,
    "options": {},
}


def start_argv(
    tc: Any,
    course: str = "10",
    quiz: str = "20",
    *,
    yes: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    allow_real_native: bool = False,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", "start", course, quiz]
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and allow_real_native:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


@case(
    "ATT-01-attempt-start-dry-run",
    "learner attempt start offline dry-run/plan contract",
    "ATT-01",
)
def att_01_attempt_start_dry_run(tc: Any) -> dict[str, Any]:
    failures: list[str] = []
    config_before = tree_state(tc.config)

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_clean(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(f"{label}: unexpected network requests: {len(result.requests)}")
        after = tree_state(tc.config)
        if after != config_before:
            raise AssertionError(
                f"{label}: config tree changed: {sorted(after)!r} != {sorted(config_before)!r}"
            )

    def _dry_run(label: str, *, json_output: bool, **kwargs: Any) -> None:
        result = tc.run(start_argv(tc, dry_run=True, json_output=json_output, **kwargs))
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:500]!r}")
        if json_output:
            data = parse_success(tc, result, label)
        else:
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise AssertionError(
                    f"{label}: human dry-run is not JSON: {exc}: {result.stdout[:500]!r}"
                ) from None
        if data != DRY_RUN_START:
            raise AssertionError(f"{label}: dry-run data mismatch: {data!r} != {DRY_RUN_START!r}")
        _assert_clean(result, label)

    def _usage_failure(
        label: str,
        *,
        json_mode: bool,
        argv: list[str],
        forbidden: str | None = None,
    ) -> None:
        result = tc.run(argv)
        expect_exit(result, 1 if json_mode else 2, label)
        if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
            raise AssertionError(
                f"{label}: missing sanitized usage diagnostics: {result.stderr[:500]!r}"
            )
        if json_mode:
            doc = parse_json_document(result.stdout)
            if tc.is_native:
                expected = {
                    "ok": False,
                    "error": {"code": "usage", "message": USAGE_MESSAGE},
                }
            else:
                expected = {"error": USAGE_MESSAGE}
            if doc != expected:
                raise AssertionError(f"{label}: usage document mismatch: {doc!r} != {expected!r}")
            if canonical_error_line(result) != f"Error: {USAGE_MESSAGE}":
                raise AssertionError(
                    f"{label}: usage stderr error line mismatch: {result.stderr!r}"
                )
        elif result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:500]!r}"
            )
        if forbidden is not None and (
            forbidden in result.stdout or forbidden in result.stderr
        ):
            raise AssertionError(f"{label}: rejected value leaked into output")
        _assert_clean(result, label)

    def canonical_error_line(result: Any) -> str:
        return stderr_error_line(result)

    def _help(label: str) -> None:
        result = tc.run(start_argv(tc, extra=("--help",)))
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:500]!r}")
        if "Usage:" not in result.stdout:
            raise AssertionError(f"{label}: help lacks Usage line")
        required = ("--yes", "--dry-run", "--json", "--help")
        if tc.is_native:
            required = (*required, "--allow-real-graded-attempt")
        for token in required:
            if token not in result.stdout:
                raise AssertionError(f"{label}: help lacks {token}")
        _assert_clean(result, label)

    _check(
        "dry-run-json",
        lambda: _dry_run("dry-run-json", json_output=True),
    )
    _check(
        "dry-run-human",
        lambda: _dry_run("dry-run-human", json_output=False),
    )
    _check(
        "dry-run-yes-json",
        lambda: _dry_run("dry-run-yes-json", json_output=True, yes=True),
    )
    _check(
        "dry-run-plus-id-json",
        lambda: _dry_run("dry-run-plus-id-json", json_output=True, course="+10", quiz="+20"),
    )
    _check("help", lambda: _help("help"))

    _check(
        "missing-argument-json",
        lambda: _usage_failure(
            "missing-argument-json",
            json_mode=True,
            argv=["student", "attempt", "start", "10", "--dry-run", "--json"],
        ),
    )
    _check(
        "missing-argument-human",
        lambda: _usage_failure(
            "missing-argument-human",
            json_mode=False,
            argv=["student", "attempt", "start", "10"],
        ),
    )
    for bad in ("0", "-1", "abc", "1000000000000000000"):
        _check(
            f"invalid-id-{bad}-json",
            lambda value=bad: _usage_failure(
                f"invalid-id-{bad}-json",
                json_mode=True,
                argv=["student", "attempt", "start", value, "20", "--dry-run", "--json"],
                forbidden=value,
            ),
        )
    _check(
        "extra-positional-json",
        lambda: _usage_failure(
            "extra-positional-json",
            json_mode=True,
            argv=start_argv(tc, dry_run=True, json_output=True, extra=("30",)),
            forbidden="30",
        ),
    )
    _check(
        "unknown-option-json",
        lambda: _usage_failure(
            "unknown-option-json",
            json_mode=True,
            argv=start_argv(tc, dry_run=True, json_output=True, extra=("--bogus",)),
            forbidden="bogus",
        ),
    )
    _check(
        "equals-json-flag-json",
        lambda: _usage_failure(
            "equals-json-flag-json",
            json_mode=True,
            argv=start_argv(tc, dry_run=True, json_output=True, extra=("--json=1",)),
        ),
    )

    if tc.is_native:
        def _native_gate_no_optin() -> None:
            label = "native-gate-refused"
            result = tc.run(start_argv(tc, yes=True, json_output=True))
            expect_exit(result, 1, label)
            doc = parse_json_document(result.stdout)
            if (
                not isinstance(doc, dict)
                or doc.get("ok") is not False
                or not isinstance(doc.get("error"), dict)
                or doc["error"].get("code") != "refused"
            ):
                raise AssertionError(f"{label}: expected refused envelope, got {doc!r}")
            if canonical_error_line(result) != doc["error"]["message"]:
                raise AssertionError(f"{label}: stderr message mismatch: {result.stderr!r}")
            _assert_clean(result, label)

        _check("native-gate-no-optin", _native_gate_no_optin)

    if failures:
        raise AssertionError("; ".join(failures))
    return {
        "checks": 13 + (1 if tc.is_native else 0),
        "expected_dry_run": DRY_RUN_START,
    }
