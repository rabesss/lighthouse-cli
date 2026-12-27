"""Differential case for CREATE-01: instructor quiz create validation/dry-run."""
from __future__ import annotations

import json
from typing import Any

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit, stderr_error_line
from write_parity.support import (
    USAGE_MESSAGE,
    canonical_message,
    case_registry,
    parse_success,
    tree_state,
)

CASES, case = case_registry()

INVALID_SETTINGS = (
    "Invalid assessment settings. Check the name, layout and input lengths."
)


def _quiz_create_argv(
    tc: Any,
    course: str,
    *,
    name: str | None = None,
    layout: str | None = None,
    attempts: str | None = None,
    dry_run: bool = False,
    json_output: bool = False,
    yes: bool = False,
    allow_real_native: bool = False,
    equals: bool = False,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = (
        ["instructor", "quiz", "create"]
        if tc.is_native
        else ["instructor", "quiz-create"]
    )
    argv.append(course)
    if name is not None:
        argv.extend([f"--name={name}"] if equals else ["--name", name])
    if layout is not None:
        argv.extend([f"--layout={layout}"] if equals else ["--layout", layout])
    if attempts is not None:
        argv.extend(
            [f"--attempts={attempts}"] if equals else ["--attempts", attempts]
        )
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and allow_real_native:
        argv.append("--allow-real-assessment-create")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def _expected_dry_run(
    *,
    course_id: int = 22985,
    name: str = "Practice",
    layout: str = "all",
    attempts: int = 1,
) -> dict[str, Any]:
    one_way = layout == "one-way"
    rich = {
        "Text": {"Content": "", "Type": "Text"},
        "IsDisplayed": False,
    }
    return {
        "course_id": course_id,
        "dry_run": True,
        "operation": "create-quiz",
        "data": {
            "Name": name,
            "IsActive": False,
            "SortOrder": 0,
            "AutoExportToGrades": False,
            "GradeItemId": None,
            "Instructions": rich,
            "Description": rich,
            "StartDate": None,
            "EndDate": None,
            "DueDate": None,
            "NumberOfAttemptsAllowed": attempts,
            "SubmissionTimeLimit": {
                "IsEnforced": False,
                "TimeLimitValue": 120,
            },
            "CategoryId": None,
            "PreventMovingBackwards": one_way,
            "Shuffle": False,
            "AllowOnlyUsersWithSpecialAccess": False,
            "IsRetakeIncorrectOnly": False,
            "PagingTypeId": 1 if one_way else 0,
            "IsSingleSession": False,
        },
    }


@case(
    "CREATE-01-quiz-create-dry-run",
    "quiz create validation, dry-run projected hidden shell and no side effects",
    "CREATE-01",
)
def create_01_quiz_create_dry_run(tc: Any) -> dict[str, Any]:
    failures: list[str] = []
    config_before = tree_state(tc.config)

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_clean(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(
                f"{label}: unexpected network requests: {len(result.requests)}"
            )
        after = tree_state(tc.config)
        if after != config_before:
            raise AssertionError(
                f"{label}: config tree changed: {sorted(after)!r}"
            )

    def _assert_no_stderr(result: Any, label: str) -> None:
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:500]!r}"
            )

    def _dry_run_json(
        label: str,
        expected: dict[str, Any],
        **kwargs: Any,
    ) -> None:
        result = tc.run(_quiz_create_argv(tc, "22985", **kwargs))
        expect_exit(result, 0, label)
        _assert_no_stderr(result, label)
        data = parse_success(tc, result, label)
        if data != expected:
            raise AssertionError(
                f"{label}: JSON document mismatch: {data!r} != {expected!r}"
            )
        _assert_clean(result, label)

    def _dry_run_human(
        label: str,
        expected: dict[str, Any],
        course: str = "22985",
        **kwargs: Any,
    ) -> None:
        result = tc.run(_quiz_create_argv(tc, course, **kwargs))
        expect_exit(result, 0, label)
        _assert_no_stderr(result, label)
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"{label}: human dry-run is not JSON: {exc}: {result.stdout[:500]!r}"
            ) from None
        if data != expected:
            raise AssertionError(
                f"{label}: human JSON mismatch: {data!r} != {expected!r}"
            )
        _assert_clean(result, label)

    def _validation_json(
        label: str,
        *,
        forbidden: str | None = None,
        **kwargs: Any,
    ) -> None:
        result = tc.run(_quiz_create_argv(tc, "22985", **kwargs))
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            if set(doc) != {"ok", "error", "details"}:
                raise AssertionError(
                    f"{label}: native validation envelope keys mismatch: {sorted(doc)!r}"
                )
            if doc.get("ok") is not False:
                raise AssertionError(f"{label}: native ok must be false: {doc!r}")
            err = doc.get("error")
            if not isinstance(err, dict) or set(err) != {"code", "message"}:
                raise AssertionError(f"{label}: native error object mismatch: {err!r}")
            if err.get("code") != "validation":
                raise AssertionError(f"{label}: native code mismatch: {err!r}")
            if err.get("message") != INVALID_SETTINGS:
                raise AssertionError(f"{label}: native message mismatch: {err!r}")
            if doc.get("details") != {"data": None}:
                raise AssertionError(
                    f"{label}: native details mismatch: {doc.get('details')!r}"
                )
        elif doc != {"data": None, "error": INVALID_SETTINGS}:
            raise AssertionError(f"{label}: reference document mismatch: {doc!r}")
        actual_err = canonical_message(stderr_error_line(result))
        if actual_err != INVALID_SETTINGS:
            raise AssertionError(
                f"{label}: stderr message mismatch: {actual_err!r}"
            )
        if forbidden is not None and (
            forbidden in result.stdout or forbidden in result.stderr
        ):
            raise AssertionError(f"{label}: rejected value leaked into output")
        _assert_clean(result, label)

    def _validation_human(label: str, **kwargs: Any) -> None:
        result = tc.run(_quiz_create_argv(tc, "22985", **kwargs))
        expect_exit(result, 1, label)
        if result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:500]!r}"
            )
        actual_err = canonical_message(stderr_error_line(result))
        if actual_err != INVALID_SETTINGS:
            raise AssertionError(
                f"{label}: human stderr mismatch: {actual_err!r}"
            )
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
                raise AssertionError(
                    f"{label}: usage document mismatch: {doc!r} != {expected!r}"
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

    def _help(label: str) -> None:
        result = tc.run(_quiz_create_argv(tc, "22985", extra=("--help",)))
        expect_exit(result, 0, label)
        _assert_no_stderr(result, label)
        if "Usage:" not in result.stdout:
            raise AssertionError(f"{label}: help lacks Usage line")
        required = (
            "--name",
            "--layout",
            "--attempts",
            "--yes",
            "--dry-run",
            "--json",
            "--help",
        )
        if tc.is_native:
            required = (*required, "--allow-real-assessment-create")
        for token in required:
            if token not in result.stdout:
                raise AssertionError(f"{label}: help lacks {token}")
        _assert_clean(result, label)

    _check(
        "defaults-json",
        lambda: _dry_run_json(
            "defaults-json",
            _expected_dry_run(),
            name="Practice",
            dry_run=True,
            json_output=True,
        ),
    )
    _check(
        "one-way-attempts-equals-json",
        lambda: _dry_run_json(
            "one-way-attempts-equals-json",
            _expected_dry_run(layout="one-way", attempts=2),
            name="Practice",
            layout="one-way",
            attempts="2",
            dry_run=True,
            json_output=True,
            equals=True,
        ),
    )
    _check(
        "human-spacing-and-boundaries",
        lambda: _dry_run_human(
            "human-spacing-and-boundaries",
            _expected_dry_run(name="Practice Quiz", layout="all", attempts=10),
            name="  Practice   Quiz  ",
            layout="all",
            attempts="10",
            yes=True,
            dry_run=True,
        ),
    )
    _check(
        "name-max-256-json",
        lambda: _dry_run_json(
            "name-max-256-json",
            _expected_dry_run(name="a" * 256),
            name="a" * 256,
            dry_run=True,
            json_output=True,
        ),
    )
    if tc.is_native:
        _check(
            "native-opt-in-dry-run",
            lambda: _dry_run_json(
                "native-opt-in-dry-run",
                _expected_dry_run(),
                name="Practice",
                dry_run=True,
                json_output=True,
                allow_real_native=True,
            ),
        )

    _check(
        "empty-name-json",
        lambda: _validation_json(
            "empty-name-json",
            name="",
            dry_run=True,
            json_output=True,
        ),
    )
    _check(
        "whitespace-name-human",
        lambda: _validation_human(
            "whitespace-name-human",
            name="   ",
            dry_run=True,
        ),
    )
    long_name = "x" * 257
    _check(
        "name-over-256-json",
        lambda: _validation_json(
            "name-over-256-json",
            forbidden=long_name,
            name=long_name,
            dry_run=True,
            json_output=True,
        ),
    )
    _check(
        "invalid-settings-before-real-gates",
        lambda: _validation_json(
            "invalid-settings-before-real-gates",
            name="",
            yes=True,
            json_output=True,
            allow_real_native=True,
        ),
    )

    _check(
        "layout-choice-js",
        lambda: _usage_failure(
            "layout-choice-json",
            json_mode=True,
            argv=_quiz_create_argv(
                tc,
                "22985",
                name="Practice",
                layout="bogus",
                dry_run=True,
                json_output=True,
            ),
            forbidden="bogus",
        ),
    )
    for bad_attempt in ("0", "11", "abc"):
        _check(
            f"attempts-{bad_attempt}-json",
            lambda bad=bad_attempt: _usage_failure(
                f"attempts-{bad}-json",
                json_mode=True,
                argv=_quiz_create_argv(
                    tc,
                    "22985",
                    name="Practice",
                    attempts=bad,
                    dry_run=True,
                    json_output=True,
                ),
                forbidden=bad,
            ),
        )
    _check(
        "missing-name-human",
        lambda: _usage_failure(
            "missing-name-human",
            json_mode=False,
            argv=_quiz_create_argv(tc, "22985", dry_run=True),
        ),
    )
    _check(
        "bad-course-json",
        lambda: _usage_failure(
            "bad-course-json",
            json_mode=True,
            argv=_quiz_create_argv(
                tc,
                "0",
                name="Practice",
                dry_run=True,
                json_output=True,
            ),
        ),
    )
    _check(
        "extra-positional-json",
        lambda: _usage_failure(
            "extra-positional-json",
            json_mode=True,
            argv=_quiz_create_argv(
                tc,
                "22985",
                name="Practice",
                dry_run=True,
                json_output=True,
                extra=("extra",),
            ),
        ),
    )
    _check(
        "json-option-with-value",
        lambda: _usage_failure(
            "json-option-with-value",
            json_mode=True,
            argv=(
                [
                    "instructor",
                    "quiz",
                    "create",
                    "22985",
                    "--name",
                    "Practice",
                    "--dry-run",
                    "--json=yes",
                ]
                if tc.is_native
                else [
                    "instructor",
                    "quiz-create",
                    "22985",
                    "--name",
                    "Practice",
                    "--dry-run",
                    "--json=yes",
                ]
            ),
            forbidden="yes",
        ),
    )
    _check("help", lambda: _help("help"))

    if failures:
        raise AssertionError("CREATE-01 failed: " + " | ".join(failures))
    return {"scenarios": 16}
