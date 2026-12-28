"""Differential case for CREATE-01: instructor quiz create validation/dry-run."""
from __future__ import annotations

import html.entities
import json
import os
import time
from typing import Any

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit, stderr_error_line
from write_parity.support import (
    USAGE_MESSAGE,
    DropConnection,
    TtyAction,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    assert_requests,
    canonical_message,
    case_registry,
    install_routes,
    json_reply,
    mute_fixture_errors,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    stderr_error_line,
    text_reply,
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


# ---------------------------------------------------------------------------
# CREATE-02 — real quiz creation, CSRF bootstrap, no-replay, unknown outcome
# ---------------------------------------------------------------------------

CREATE02_COURSE = 22985
CSRF_HOME = "/d2l/home"
QUIZ_ENDPOINT = f"/d2l/api/le/1.93/{CREATE02_COURSE}/quizzes/"
CSRF_TOKEN = "synthetic-csrf-Token_AbC123._~+/=-"
CREATE_NEEDS_YES = (
    "Creation cancelled. Use --yes for non-interactive creation."
)
CREATE_NEEDS_OPT_IN = (
    "Refusing to create a quiz without --allow-real-assessment-create. "
    "Pass --allow-real-assessment-create to confirm this remote write."
)
WRITE_UNKNOWN = "Write outcome unknown. Inspect the assessment before retrying."
SESSION_EXPIRED = "Session expired. Run: lh auth login"
NETWORK_ERROR = "Network error. Check your connection and try again."
HIDDEN_RESPONSE_MARKER = "CREATE02_HIDDEN_VALUE"
QUIZ_RESPONSE = {
    "QuizId": 501,
    "Name": "Practice Quiz",
    "IsActive": False,
    "PagingTypeId": 0,
    "PreventMovingBackwards": False,
    "Shuffle": False,
    "SubmissionTimeLimit": {"IsEnforced": False, "TimeLimitValue": 120},
    "UnknownSecret": HIDDEN_RESPONSE_MARKER,
}
PROJECTED_QUIZ = {
    "QuizId": 501,
    "Name": "Practice Quiz",
    "IsActive": False,
    "PagingTypeId": 0,
    "PreventMovingBackwards": False,
    "Shuffle": False,
    "SubmissionTimeLimit": {"IsEnforced": False, "TimeLimitValue": 120},
}


def _csrf_homepage(token: str = CSRF_TOKEN) -> Any:
    html = (
        "<!doctype html><html><head>"
        "<!-- <script>localStorage.setItem('XSRF.Token', 'comment-token');</script> -->"
        f"<script>localStorage.setItem('XSRF.Token', '{token}');</script>"
        "</head><body>"
        "<div>localStorage.setItem('XSRF.Token', 'div-token');</div>"
        "</body></html>"
    )
    return text_reply(html, content_type="text/html; charset=utf-8")


def _expected_quiz_payload(
    *, name: str = "Practice Quiz", attempts: int = 1, one_way: bool = False
) -> dict[str, Any]:
    rich = {"Text": {"Content": "", "Type": "Text"}, "IsDisplayed": False}
    return {
        "Name": name,
        "IsActive": False,
        "SortOrder": 0,
        "AutoExportToGrades": False,
        "GradeItemId": None,
        "IsAutoSetGraded": False,
        "Instructions": rich,
        "Description": rich,
        "StartDate": None,
        "EndDate": None,
        "DueDate": None,
        "DisplayInCalendar": False,
        "NumberOfAttemptsAllowed": attempts,
        "LateSubmissionInfo": {
            "LateSubmissionOption": 0,
            "LateLimitMinutes": None,
        },
        "SubmissionTimeLimit": {
            "IsEnforced": False,
            "ShowClock": False,
            "TimeLimitValue": 120,
        },
        "SubmissionGracePeriod": 0,
        "Password": None,
        "Header": rich,
        "Footer": rich,
        "AllowHints": False,
        "DisableRightClick": False,
        "DisablePagerAndAlerts": False,
        "NotificationEmail": None,
        "CalcTypeId": 1,
        "RestrictIPAddressRange": None,
        "CategoryId": None,
        "PreventMovingBackwards": one_way,
        "Shuffle": False,
        "AllowOnlyUsersWithSpecialAccess": False,
        "IsRetakeIncorrectOnly": False,
        "PagingTypeId": 1 if one_way else 0,
        "IsSynchronous": False,
        "DeductionPercentage": None,
        "HideQuestionPoints": False,
        "IsSingleSession": False,
    }


def _quiz_routes(
    *,
    home: Any = None,
    post: Any = None,
) -> dict[tuple[str, str], Any]:
    return {
        ("GET", CSRF_HOME): home if home is not None else _csrf_homepage(),
        ("POST", QUIZ_ENDPOINT): post
        if post is not None
        else json_reply(QUIZ_RESPONSE),
    }


def _assert_created_post(
    tc: Any,
    result: Any,
    cookies: dict[str, str],
    label: str,
    *,
    expected_payload: dict[str, Any],
) -> None:
    assert_requests(
        result,
        [("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
        label,
        cookies=cookies,
    )
    post = result.requests[1]
    request_headers = getattr(post, "headers", {})
    content_type = request_headers.get("content-type", "")
    if content_type != "application/json":
        raise AssertionError(
            f"{label}: unexpected POST Content-Type {content_type!r}"
        )
    csrf_header = request_headers.get("x-csrf-token", "")
    if csrf_header != CSRF_TOKEN:
        raise AssertionError(
            f"{label}: POST carried wrong/missing X-Csrf-Token header: {csrf_header!r}"
        )
    content_length = request_headers.get("content-length", "")
    if content_length != str(len(post.body)):
        raise AssertionError(
            f"{label}: POST Content-Length {content_length!r} != body length {len(post.body)}"
        )
    try:
        body = json.loads(post.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(f"{label}: POST body is not JSON: {exc}") from None
    if body != expected_payload:
        raise AssertionError(
            f"{label}: quiz payload mismatch: {body!r} != {expected_payload!r}"
        )
    if list(body) != list(expected_payload):
        raise AssertionError(
            f"{label}: quiz payload key order mismatch: {list(body)!r}"
        )


def _assert_plain_failure(
    tc: Any,
    result: Any,
    label: str,
    expected_message: str,
    *,
    native_code: str,
    native_details: Any,
    reference_doc: Any,
    exit_code: int = 1,
) -> None:
    expect_exit(result, exit_code, label)
    actual_err = canonical_message(stderr_error_line(result))
    wanted_err = canonical_message(expected_message)
    if actual_err != wanted_err:
        raise AssertionError(
            f"{label}: stderr message mismatch: {actual_err!r} != {wanted_err!r}"
        )
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if native_details is None:
            expected_keys = {"ok", "error"}
        else:
            expected_keys = {"ok", "error", "details"}
        if not isinstance(doc, dict) or set(doc) != expected_keys:
            raise AssertionError(
                f"{label}: native failure keys mismatch: {sorted(doc) if isinstance(doc, dict) else doc!r}"
            )
        if doc.get("ok") is not False:
            raise AssertionError(f"{label}: native ok must be false: {doc!r}")
        error = doc.get("error")
        if not isinstance(error, dict) or set(error) != {"code", "message"}:
            raise AssertionError(f"{label}: native error object mismatch: {error!r}")
        if error.get("code") != native_code:
            raise AssertionError(
                f"{label}: native code mismatch: {error!r} != {native_code!r}"
            )
        if error.get("message") != expected_message:
            raise AssertionError(
                f"{label}: native message mismatch: {error!r} != {expected_message!r}"
            )
        if native_details is not None and doc.get("details") != native_details:
            raise AssertionError(
                f"{label}: native details mismatch: {doc.get('details')!r} != {native_details!r}"
            )
    else:
        if not isinstance(doc, dict) or set(doc) != set(reference_doc):
            raise AssertionError(
                f"{label}: reference document mismatch: {doc!r} != {reference_doc!r}"
            )
        for key, expected_value in reference_doc.items():
            actual_value = doc.get(key)
            if key == "error" and isinstance(actual_value, str):
                actual_value = canonical_message(actual_value)
                expected_value = canonical_message(expected_value)
            if actual_value != expected_value:
                raise AssertionError(
                    f"{label}: reference document mismatch: {doc!r} != {reference_doc!r}"
                )


def _assert_interactive_json_stdout(tc: Any, result: Any, label: str) -> None:
    """Assert exact interactive JSON framing without stripping prompt bytes."""
    if tc.is_native:
        if not result.stdout.startswith("{") or not result.stdout.endswith("}\n"):
            raise AssertionError(
                f"{label}: native interactive stdout must be JSON with no leading prompt bytes "
                f"and a single trailing newline: {result.stdout[:200]!r}"
            )
    else:
        if not result.stdout.startswith(" {\n") or not result.stdout.endswith("}\n"):
            raise AssertionError(
                f"{label}: reference interactive stdout must be one Click prompt space then "
                f"pretty JSON ending with a newline: {result.stdout[:200]!r}"
            )


def _parse_interactive_json(tc: Any, result: Any, label: str) -> Any:
    _assert_interactive_json_stdout(tc, result, label)
    text = result.stdout if tc.is_native else result.stdout[1:]
    return parse_json_document(text)


def _assert_no_leaks(
    result: Any,
    secrets: dict[str, str],
    label: str,
    *,
    forbidden: tuple[str, ...] = (),
) -> None:
    assert_no_secrets_in_result(result, secrets, label)
    for marker in (CSRF_TOKEN, HIDDEN_RESPONSE_MARKER, *forbidden):
        if marker in result.stdout or marker in result.stderr:
            raise AssertionError(f"{label}: output leaked {marker!r}")


@case(
    "CREATE-02-quiz-create-real-write",
    "quiz create confirmation, opt-in, CSRF bootstrap, single POST, projection, unknown outcomes and 4xx refusals",
    "CREATE-02",
)
def create_02_quiz_create_real_write(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_config_unchanged(label: str) -> None:
        after = tree_state(tc.config)
        if after != config_before:
            raise AssertionError(f"{label}: config/session tree changed")

    def _cancel_non_tty() -> None:
        for json_mode in (True, False):
            label = f"non-TTY cancel {'json' if json_mode else 'human'}"
            install_routes(tc, _quiz_routes())
            result = tc.run(
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=json_mode,
                    allow_real_native=True,
                )
            )
            if json_mode:
                _assert_plain_failure(
                    tc,
                    result,
                    label,
                    CREATE_NEEDS_YES,
                    native_code="cancelled",
                    native_details={"cancelled": True},
                    reference_doc={"cancelled": True},
                )
                _assert_no_leaks(result, secrets, label)
            else:
                expect_exit(result, 1, label)
                if result.stdout != "":
                    raise AssertionError(f"{label}: expected empty stdout")
                if canonical_message(stderr_error_line(result)) != CREATE_NEEDS_YES:
                    raise AssertionError(
                        f"{label}: stderr mismatch: {result.stderr[:300]!r}"
                    )
            if result.requests:
                raise AssertionError(
                    f"{label}: cancel contacted fixture: {len(result.requests)} requests"
                )
            _assert_config_unchanged(label)

    def _opt_in_gate() -> None:
        if tc.is_native:
            for label, extra_env in (
                ("missing opt-in", None),
                (
                    "env opt-in bypass",
                    {
                        "LH_ALLOW_REAL_ASSESSMENT_CREATE": "1",
                        "LIGHTHOUSE_ALLOW_REAL_ASSESSMENT_CREATE": "1",
                        "LH_ALLOW_REAL_ASSESSMENT_CREATION": "1",
                    },
                ),
            ):
                install_routes(tc, _quiz_routes())
                result = tc.run(
                    _quiz_create_argv(
                        tc,
                        str(CREATE02_COURSE),
                        name="Practice Quiz",
                        json_output=True,
                        yes=True,
                    ),
                    extra_env=extra_env,
                )
                _assert_plain_failure(
                    tc,
                    result,
                    label,
                    CREATE_NEEDS_OPT_IN,
                    native_code="refused",
                    native_details=None,
                    reference_doc={},
                )
                if result.requests:
                    raise AssertionError(f"{label}: gate contacted fixture")
                _assert_no_leaks(result, secrets, label)
                _assert_config_unchanged(label)

            # TTY without --yes and without opt-in refuses before prompting.
            install_routes(tc, _quiz_routes())
            result = run_scripted_tty(
                tc,
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=True,
                ),
                timeout=10.0,
            )
            _assert_plain_failure(
                tc,
                result,
                "tty missing opt-in",
                CREATE_NEEDS_OPT_IN,
                native_code="refused",
                native_details=None,
                reference_doc={},
            )
            if "Create a hidden quiz" in result.stderr:
                raise AssertionError("tty missing opt-in unexpectedly prompted")
            if result.requests:
                raise AssertionError("tty missing opt-in contacted fixture")
        else:
            label = "reference rejects unknown opt-in flag"
            install_routes(tc, _quiz_routes())
            result = tc.run(
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=True,
                    yes=True,
                    extra=("--allow-real-assessment-create",),
                )
            )
            expect_exit(result, 1, label)
            doc = parse_json_document(result.stdout)
            if doc != {"error": USAGE_MESSAGE}:
                raise AssertionError(f"{label}: unexpected usage document: {doc!r}")
            if USAGE_MESSAGE not in result.stderr:
                raise AssertionError(f"{label}: missing sanitized usage error")
            if "Usage:" not in result.stderr:
                raise AssertionError(f"{label}: missing usage line")
            if result.requests:
                raise AssertionError(f"{label}: usage failure contacted fixture")
            _assert_no_leaks(result, secrets, label)
            _assert_config_unchanged(label)

    def _real_create_json() -> None:
        label = "real create json"
        install_routes(tc, _quiz_routes())
        result = tc.run(
            _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                yes=True,
                allow_real_native=True,
            )
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:400]!r}"
            )
        data = parse_success(tc, result, label)
        expected_doc = {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}
        if data != expected_doc:
            raise AssertionError(
                f"{label}: success document mismatch: {data!r} != {expected_doc!r}"
            )
        _assert_created_post(
            tc,
            result,
            cookies,
            label,
            expected_payload=_expected_quiz_payload(),
        )
        _assert_no_leaks(result, secrets, label)
        _assert_config_unchanged(label)

    def _real_create_human() -> None:
        label = "real create human one-way"
        install_routes(tc, _quiz_routes())
        result = tc.run(
            _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                layout="one-way",
                attempts="2",
                yes=True,
                allow_real_native=True,
            )
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:400]!r}"
            )
        expected_doc = {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}
        try:
            actual = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"{label}: human output is not JSON: {exc}") from None
        if actual != expected_doc:
            raise AssertionError(
                f"{label}: human document mismatch: {actual!r} != {expected_doc!r}"
            )
        pretty = json.dumps(expected_doc, indent=2, ensure_ascii=False) + "\n"
        if result.stdout != pretty:
            raise AssertionError(
                f"{label}: human pretty bytes mismatch: {result.stdout!r} != {pretty!r}"
            )
        _assert_created_post(
            tc,
            result,
            cookies,
            label,
            expected_payload=_expected_quiz_payload(attempts=2, one_way=True),
        )
        _assert_no_leaks(result, secrets, label)
        _assert_config_unchanged(label)

    def _duplicate_identical_csrf() -> None:
        label = "duplicate identical csrf tokens"
        html = (
            "<html><head>"
            f"<script>localStorage.setItem('XSRF.Token', '{CSRF_TOKEN}');</script>"
            f"<script>localStorage.setItem('XSRF.Token', '{CSRF_TOKEN}');</script>"
            "</head></html>"
        )
        install_routes(
            tc,
            _quiz_routes(
                home=text_reply(html, content_type="text/html; charset=utf-8")
            ),
        )
        result = tc.run(
            _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                yes=True,
                allow_real_native=True,
            )
        )
        expect_exit(result, 0, label)
        data = parse_success(tc, result, label)
        if data != {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}:
            raise AssertionError(f"{label}: success document mismatch: {data!r}")
        _assert_created_post(
            tc,
            result,
            cookies,
            label,
            expected_payload=_expected_quiz_payload(),
        )
        _assert_no_leaks(result, secrets, label)

    def _post_outcome_cases() -> None:
        cases: list[tuple[str, Any, str, str, Any]] = [
            (
                "204 unknown",
                text_reply("", status=204),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "missing quiz id",
                json_reply({"Name": "Practice Quiz"}),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "zero quiz id",
                json_reply({"QuizId": 0}),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "non-object response",
                json_reply([{"QuizId": 501}]),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "401 after dispatch",
                json_reply({"Message": "signed out"}, status=401),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "429 no replay",
                json_reply({"Message": "slow down"}, status=429),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "502 no replay",
                json_reply({"Message": "bad gateway"}, status=502),
                WRITE_UNKNOWN,
                "unknown_outcome",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "403 permission",
                json_reply({"Message": "FORBIDDEN_BODY_MARKER"}, status=403),
                "Permission denied (HTTP 403).",
                "permission",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
            (
                "422 refusal",
                json_reply({"Message": "UNPROCESSABLE_BODY_MARKER"}, status=422),
                "Unprocessable Entity (HTTP 422).",
                "refused",
                {"course_id": CREATE02_COURSE, "data": None},
            ),
        ]
        for label, reply, message, code, details in cases:
            install_routes(tc, _quiz_routes(post=reply))
            result = tc.run(
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                )
            )
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code=code,
                native_details=details,
                reference_doc={
                    "course_id": CREATE02_COURSE,
                    "data": None,
                    "error": message,
                },
            )
            assert_requests(
                result,
                [("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
                label,
                cookies=cookies,
            )
            _assert_no_leaks(
                result,
                secrets,
                label,
                forbidden=("FORBIDDEN_BODY_MARKER", "UNPROCESSABLE_BODY_MARKER"),
            )

    def _dropped_post() -> None:
        label = "dropped POST"

        def _drop(_request: Any) -> Any:
            raise DropConnection("synthetic dropped POST connection")

        install_routes(tc, _quiz_routes(post=_drop))
        with mute_fixture_errors(tc.fixture):
            result = tc.run(
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                ),
                timeout=60.0,
            )
        _assert_plain_failure(
            tc,
            result,
            label,
            WRITE_UNKNOWN,
            native_code="unknown_outcome",
            native_details={"course_id": CREATE02_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE02_COURSE,
                "data": None,
                "error": WRITE_UNKNOWN,
            },
        )
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            label,
            cookies=cookies,
        )
        _assert_no_leaks(
            result, secrets, label, forbidden=("synthetic dropped",)
        )

    def _csrf_bootstrap_failures() -> None:
        scenarios: list[tuple[str, Any, str, Any]] = [
            (
                "csrf no script token",
                text_reply(
                    "<html><body><div>localStorage.setItem('XSRF.Token', 'div-only')</div></body></html>",
                    content_type="text/html; charset=utf-8",
                ),
                NETWORK_ERROR,
                "network",
            ),
            (
                "csrf two distinct tokens",
                text_reply(
                    "<html><script>localStorage.setItem('XSRF.Token', 'one')</script>"
                    "<script>localStorage.setItem('XSRF.Token', 'two')</script></html>",
                    content_type="text/html; charset=utf-8",
                ),
                NETWORK_ERROR,
                "network",
            ),
            (
                "csrf homepage 404",
                json_reply({"Message": "homepage missing"}, status=404),
                "Not found (HTTP 404).",
                "not_found",
            ),
        ]
        for label, home_reply, message, code in scenarios:
            install_routes(tc, _quiz_routes(home=home_reply))
            result = tc.run(
                _quiz_create_argv(
                    tc,
                    str(CREATE02_COURSE),
                    name="Practice Quiz",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                )
            )
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code=code,
                native_details={"course_id": CREATE02_COURSE, "data": None},
                reference_doc={
                    "course_id": CREATE02_COURSE,
                    "data": None,
                    "error": message,
                },
            )
            assert_requests(
                result,
                [("GET", CSRF_HOME)],
                label,
                cookies=cookies,
            )
            _assert_no_leaks(
                result, secrets, label, forbidden=("homepage missing",)
            )

    def _missing_session() -> None:
        label = "missing session"
        empty_config = tc.root / "missing-session-config"
        empty_config.mkdir(mode=0o700, exist_ok=True)
        empty_config.chmod(0o700)
        install_routes(tc, _quiz_routes())
        env_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
        result = tc.run(
            _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                yes=True,
                allow_real_native=True,
            ),
            extra_env={env_key: str(empty_config)},
        )
        _assert_plain_failure(
            tc,
            result,
            label,
            SESSION_EXPIRED,
            native_code="session_expired",
            native_details={"course_id": CREATE02_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE02_COURSE,
                "data": None,
                "error": SESSION_EXPIRED,
            },
        )
        if result.requests:
            raise AssertionError(f"{label}: missing session contacted fixture")
        if list(empty_config.iterdir()):
            raise AssertionError(f"{label}: missing session wrote config files")
        _assert_no_leaks(result, secrets, label)

    def _interactive() -> None:
        prompt = f"Create a hidden quiz in course {CREATE02_COURSE}? [y/N]:"

        def _accept() -> None:
            label = "interactive accept"
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, "y\n", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 0, label)
            if prompt not in result.stderr:
                raise AssertionError(
                    f"{label}: missing stderr prompt: {result.stderr[:400]!r}"
                )
            if "Create a hidden quiz" in result.stdout:
                raise AssertionError(f"{label}: prompt unexpectedly leaked to stdout")
            data = parse_success(tc, result, label)
            if data != {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}:
                raise AssertionError(f"{label}: success document mismatch: {data!r}")
            _assert_created_post(
                tc,
                result,
                cookies,
                label,
                expected_payload=_expected_quiz_payload(),
            )
            _assert_no_leaks(result, secrets, label)

        def _invalid_then_yes() -> None:
            label = "interactive invalid then yes"
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[
                    TtyAction(prompt, "maybe\n", stream="stderr", occurrence=0),
                    TtyAction(prompt, " YES \n", stream="stderr", occurrence=1),
                ],
                timeout=15.0,
            )
            expect_exit(result, 0, label)
            if result.stderr.count(prompt) < 2:
                raise AssertionError(
                    f"{label}: prompt was not repeated: {result.stderr[:500]!r}"
                )
            if "Error: invalid input" not in result.stderr:
                raise AssertionError(
                    f"{label}: missing invalid-input message: {result.stderr[:500]!r}"
                )
            data = parse_success(tc, result, label)
            if data != {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}:
                raise AssertionError(f"{label}: success document mismatch: {data!r}")
            _assert_created_post(
                tc,
                result,
                cookies,
                label,
                expected_payload=_expected_quiz_payload(),
            )
            _assert_no_leaks(result, secrets, label)

        def _decline() -> None:
            label = "interactive decline"
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, "\n", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 1, label)
            if prompt not in result.stderr or CREATE_NEEDS_YES not in result.stderr:
                raise AssertionError(
                    f"{label}: missing prompt/cancel stderr: {result.stderr[:500]!r}"
                )
            doc = parse_json_document(result.stdout)
            if tc.is_native:
                if set(doc) != {"ok", "error", "details"}:
                    raise AssertionError(
                        f"{label}: native cancel keys mismatch: {doc!r}"
                    )
                if doc.get("ok") is not False:
                    raise AssertionError(f"{label}: native ok must be false")
                error = doc.get("error")
                if (
                    not isinstance(error, dict)
                    or error.get("code") != "cancelled"
                    or error.get("message") != CREATE_NEEDS_YES
                ):
                    raise AssertionError(f"{label}: native cancel error mismatch: {error!r}")
                if doc.get("details") != {"cancelled": True}:
                    raise AssertionError(
                        f"{label}: native cancel details mismatch: {doc.get('details')!r}"
                    )
            elif doc != {"cancelled": True}:
                raise AssertionError(f"{label}: reference cancel doc mismatch: {doc!r}")
            if result.requests:
                raise AssertionError(f"{label}: declined confirmation sent requests")
            _assert_no_leaks(result, secrets, label)

        def _eof_aborts() -> None:
            label = "interactive EOF"
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE02_COURSE),
                name="Practice Quiz",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, b"\x04", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 1, label)
            if "Aborted!" not in result.stderr:
                raise AssertionError(
                    f"{label}: missing Aborted! stderr: {result.stderr[:400]!r}"
                )
            if result.stdout.strip() != "":
                raise AssertionError(
                    f"{label}: unexpected stdout on abort: {result.stdout[:400]!r}"
                )
            if result.requests:
                raise AssertionError(f"{label}: EOF sent requests")
            _assert_no_leaks(result, secrets, label)

        for label, fn in (
            ("accept", _accept),
            ("invalid-then-yes", _invalid_then_yes),
            ("decline", _decline),
            ("eof", _eof_aborts),
        ):
            _check(f"interactive-{label}", fn)

    _check("non-tty-cancel", _cancel_non_tty)
    _check("opt-in-gate", _opt_in_gate)
    _check("real-create-json", _real_create_json)
    _check("real-create-human", _real_create_human)
    _check("csrf-duplicate-identical", _duplicate_identical_csrf)
    _check("post-outcomes", _post_outcome_cases)
    _check("dropped-post", _dropped_post)
    _check("csrf-failures", _csrf_bootstrap_failures)
    _check("missing-session", _missing_session)
    _check("interactive", _interactive)

    assert_no_secrets_in_config(tc, secrets)
    _assert_config_unchanged("final")
    if failures:
        raise AssertionError("CREATE-02 failed: " + " | ".join(failures))
    return {
        "scenarios": 20,
        "checks": 4,
    }


# ---------------------------------------------------------------------------
# CREATE-03 — assignment create validation and dry-run projection
# ---------------------------------------------------------------------------

CREATE03_COURSE = 22985
ASSIGNMENT_PROJECTED_KEYS = [
    "Name",
    "CategoryId",
    "CustomInstructions",
    "Availability",
    "DueDate",
    "IsHidden",
    "Assessment",
    "IsAnonymous",
    "DropboxType",
    "SubmissionType",
    "CompletionType",
    "GradeItemId",
    "AllowOnlyUsersWithSpecialAccess",
]


def _assignment_create_argv(
    tc: Any,
    course: str,
    *,
    name: str | None = None,
    instructions: str | None = None,
    submission_type: str | None = None,
    dry_run: bool = False,
    json_output: bool = False,
    yes: bool = False,
    allow_real_native: bool = False,
    equals: bool = False,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = (
        ["instructor", "assignment", "create"]
        if tc.is_native
        else ["instructor", "assignment-create"]
    )
    argv.append(course)
    if name is not None:
        argv.extend([f"--name={name}"] if equals else ["--name", name])
    if instructions is not None:
        argv.extend(
            [f"--instructions={instructions}"]
            if equals
            else ["--instructions", instructions]
        )
    if submission_type is not None:
        argv.extend(
            [f"--submission-type={submission_type}"]
            if equals
            else ["--submission-type", submission_type]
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


def _compact_display(value: str) -> str:
    candidate = value.strip()
    if (
        not candidate
        or len(candidate) > 65536
        or not candidate.isprintable()
        or candidate.startswith(("{", "["))
    ):
        return ""
    return " ".join(candidate.split())


def _expected_assignment_dry_run(
    *,
    course_id: int = CREATE03_COURSE,
    name: str = "Practice",
    instructions: str = "",
    submission_type: str = "file",
) -> dict[str, Any]:
    return {
        "course_id": course_id,
        "dry_run": True,
        "operation": "create-assignment",
        "data": {
            "Name": _compact_display(name),
            "CategoryId": None,
            "CustomInstructions": {
                "Content": _compact_display(instructions),
                "Type": "Text",
            },
            "Availability": None,
            "DueDate": None,
            "IsHidden": True,
            "Assessment": None,
            "IsAnonymous": False,
            "DropboxType": 2,
            "SubmissionType": 0 if submission_type == "file" else 1,
            "CompletionType": 0,
            "GradeItemId": None,
            "AllowOnlyUsersWithSpecialAccess": False,
        },
    }


@case(
    "CREATE-03-assignment-create-dry-run",
    "assignment create validation, dry-run projected hidden assignment and no side effects",
    "CREATE-03",
)
def create_03_assignment_create_dry_run(tc: Any) -> dict[str, Any]:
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

    def _assert_order(data: dict[str, Any], label: str) -> None:
        payload = data.get("data")
        if not isinstance(payload, dict):
            raise AssertionError(f"{label}: dry-run data is not an object: {payload!r}")
        if list(payload) != ASSIGNMENT_PROJECTED_KEYS:
            raise AssertionError(
                f"{label}: projected key order mismatch: {list(payload)!r}"
            )

    def _dry_run_json(
        label: str,
        expected: dict[str, Any],
        **kwargs: Any,
    ) -> None:
        result = tc.run(_assignment_create_argv(tc, str(CREATE03_COURSE), **kwargs))
        expect_exit(result, 0, label)
        _assert_no_stderr(result, label)
        data = parse_success(tc, result, label)
        if data != expected:
            raise AssertionError(
                f"{label}: JSON document mismatch: {data!r} != {expected!r}"
            )
        _assert_order(data, label)
        _assert_clean(result, label)

    def _dry_run_human(
        label: str,
        expected: dict[str, Any],
        course: str = str(CREATE03_COURSE),
        **kwargs: Any,
    ) -> None:
        result = tc.run(_assignment_create_argv(tc, course, **kwargs))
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
        _assert_order(data, label)
        _assert_clean(result, label)

    def _validation_json(
        label: str,
        *,
        forbidden: str | None = None,
        **kwargs: Any,
    ) -> None:
        result = tc.run(_assignment_create_argv(tc, str(CREATE03_COURSE), **kwargs))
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
        result = tc.run(_assignment_create_argv(tc, str(CREATE03_COURSE), **kwargs))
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
        result = tc.run(
            _assignment_create_argv(tc, str(CREATE03_COURSE), extra=("--help",))
        )
        expect_exit(result, 0, label)
        _assert_no_stderr(result, label)
        if "Usage:" not in result.stdout:
            raise AssertionError(f"{label}: help lacks Usage line")
        required = (
            "--name",
            "--instructions",
            "--submission-type",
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
        if tc.is_native:
            group = tc.run(["instructor", "assignment", "--help"])
            expect_exit(group, 0, f"{label}-group")
            _assert_no_stderr(group, f"{label}-group")
            if "create" not in group.stdout or "submissions" not in group.stdout:
                raise AssertionError(
                    f"{label}-group: assignment group help lacks create/submissions"
                )
            _assert_clean(group, f"{label}-group")

    _check(
        "defaults-json",
        lambda: _dry_run_json(
            "defaults-json",
            _expected_assignment_dry_run(),
            name="Practice",
            dry_run=True,
            json_output=True,
        ),
    )
    _check(
        "text-instructions-equals-json",
        lambda: _dry_run_json(
            "text-instructions-equals-json",
            _expected_assignment_dry_run(
                name="Practice",
                instructions="Write an answer",
                submission_type="text",
            ),
            name="Practice",
            instructions="Write an answer",
            submission_type="text",
            dry_run=True,
            json_output=True,
            yes=True,
            allow_real_native=True,
            equals=True,
        ),
    )
    _check(
        "human-spacing-normalization",
        lambda: _dry_run_human(
            "human-spacing-normalization",
            _expected_assignment_dry_run(
                name="Practice Quiz",
                instructions="Write an answer",
                submission_type="file",
            ),
            name="  Practice   Quiz  ",
            instructions="  Write   an   answer  ",
            submission_type="file",
            dry_run=True,
            yes=True,
        ),
    )
    _check(
        "name-max-256-json",
        lambda: _dry_run_json(
            "name-max-256-json",
            _expected_assignment_dry_run(name="a" * 256),
            name="a" * 256,
            dry_run=True,
            json_output=True,
        ),
    )
    long_instructions = "b" * 65536
    _check(
        "instructions-max-65536-json",
        lambda: _dry_run_json(
            "instructions-max-65536-json",
            _expected_assignment_dry_run(instructions=long_instructions),
            name="Practice",
            instructions=long_instructions,
            dry_run=True,
            json_output=True,
        ),
    )

    _check(
        "empty-name-json",
        lambda: _validation_json(
            "empty-name-json",
            name="",
            instructions="Keep",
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
    too_long_instructions = "z" * 65537
    _check(
        "instructions-over-65536-json",
        lambda: _validation_json(
            "instructions-over-65536-json",
            forbidden=too_long_instructions,
            name="Practice",
            instructions=too_long_instructions,
            dry_run=True,
            json_output=True,
        ),
    )
    _check(
        "invalid-settings-before-real-gates",
        lambda: _validation_json(
            "invalid-settings-before-real-gates",
            name="",
            instructions="Keep",
            yes=True,
            json_output=True,
            allow_real_native=True,
        ),
    )

    _check(
        "submission-type-invalid-json",
        lambda: _usage_failure(
            "submission-type-invalid-json",
            json_mode=True,
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
                name="Practice",
                submission_type="bogus",
                dry_run=True,
                json_output=True,
            ),
            forbidden="bogus",
        ),
    )
    _check(
        "submission-type-invalid-human",
        lambda: _usage_failure(
            "submission-type-invalid-human",
            json_mode=False,
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
                name="Practice",
                submission_type="markdown",
                dry_run=True,
            ),
            forbidden="markdown",
        ),
    )
    _check(
        "submission-type-missing-value-json",
        lambda: _usage_failure(
            "submission-type-missing-value-json",
            json_mode=True,
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
                name="Practice",
                dry_run=True,
                json_output=True,
                extra=("--submission-type",),
            ),
        ),
    )
    _check(
        "invalid-submission-type-precedes-settings",
        lambda: _usage_failure(
            "invalid-submission-type-precedes-settings",
            json_mode=True,
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
                name="",
                submission_type="bogus",
                dry_run=True,
                json_output=True,
            ),
            forbidden="bogus",
        ),
    )
    _check(
        "missing-name-human",
        lambda: _usage_failure(
            "missing-name-human",
            json_mode=False,
            argv=_assignment_create_argv(tc, str(CREATE03_COURSE), dry_run=True),
        ),
    )
    _check(
        "bad-course-json",
        lambda: _usage_failure(
            "bad-course-json",
            json_mode=True,
            argv=_assignment_create_argv(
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
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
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
                    "assignment",
                    "create",
                    str(CREATE03_COURSE),
                    "--name",
                    "Practice",
                    "--dry-run",
                    "--json=yes",
                ]
                if tc.is_native
                else [
                    "instructor",
                    "assignment-create",
                    str(CREATE03_COURSE),
                    "--name",
                    "Practice",
                    "--dry-run",
                    "--json=yes",
                ]
            ),
            forbidden="yes",
        ),
    )
    _check(
        "unknown-option-json",
        lambda: _usage_failure(
            "unknown-option-json",
            json_mode=True,
            argv=_assignment_create_argv(
                tc,
                str(CREATE03_COURSE),
                name="Practice",
                dry_run=True,
                json_output=True,
                extra=("--layout=one-way",),
            ),
            forbidden="one-way",
        ),
    )
    _check("help", lambda: _help("help"))

    if failures:
        raise AssertionError("CREATE-03 failed: " + " | ".join(failures))
    return {"scenarios": 20}


# ---------------------------------------------------------------------------
# CREATE-04 — assignment create real write
# ---------------------------------------------------------------------------

CREATE04_COURSE = 22985
ASSIGNMENT_ENDPOINT = f"/d2l/api/le/1.93/{CREATE04_COURSE}/dropbox/folders/"
CREATE04_NEEDS_OPT_IN = (
    "Refusing to create an assignment without --allow-real-assessment-create. "
    "Pass --allow-real-assessment-create to confirm this remote write."
)
CREATE04_HIDDEN_RESPONSE_MARKER = "CREATE04_HIDDEN_VALUE"
PROJECTED_ASSIGNMENT_RESPONSE_KEYS = [
    "Id",
    "Name",
    "CategoryId",
    "CustomInstructions",
    "Availability",
    "DueDate",
    "IsHidden",
    "Assessment",
    "IsAnonymous",
    "DropboxType",
    "SubmissionType",
    "CompletionType",
    "GradeItemId",
    "AllowOnlyUsersWithSpecialAccess",
]


def _expected_assignment_payload(
    *,
    name: str = "Practice Assignment",
    instructions: str = "Write an answer",
    submission_type: str = "text",
) -> dict[str, Any]:
    return {
        "Name": name,
        "CategoryId": None,
        "CustomInstructions": {"Content": instructions, "Type": "Text"},
        "Availability": None,
        "GroupTypeId": None,
        "DueDate": None,
        "DisplayInCalendar": False,
        "NotificationEmail": None,
        "IsHidden": True,
        "Assessment": None,
        "IsAnonymous": False,
        "DropboxType": 2,
        "SubmissionType": 0 if submission_type == "file" else 1,
        "CompletionType": 0,
        "GradeItemId": None,
        "AllowOnlyUsersWithSpecialAccess": False,
    }


def _assignment_response(
    *,
    id_value: Any = 701,
    name: str = "Practice Assignment",
    instructions: str = "Write an answer",
    submission_type: str = "text",
) -> dict[str, Any]:
    return {
        "Id": id_value,
        "Name": name,
        "CategoryId": None,
        "CustomInstructions": {"Content": instructions, "Type": "Text"},
        "Availability": None,
        "GroupTypeId": None,
        "DueDate": None,
        "DisplayInCalendar": False,
        "NotificationEmail": None,
        "IsHidden": True,
        "Assessment": None,
        "IsAnonymous": False,
        "DropboxType": 2,
        "SubmissionType": 0 if submission_type == "file" else 1,
        "CompletionType": 0,
        "GradeItemId": None,
        "AllowOnlyUsersWithSpecialAccess": False,
        "UnknownSecret": CREATE04_HIDDEN_RESPONSE_MARKER,
    }


def _projected_assignment_response(response: dict[str, Any]) -> dict[str, Any]:
    return {key: response[key] for key in PROJECTED_ASSIGNMENT_RESPONSE_KEYS}


def _assignment_routes(
    *,
    home: Any = None,
    post: Any = None,
) -> dict[tuple[str, str], Any]:
    return {
        ("GET", CSRF_HOME): home if home is not None else _csrf_homepage(),
        ("POST", ASSIGNMENT_ENDPOINT): post
        if post is not None
        else json_reply(_assignment_response()),
    }


def _assert_created_assignment_post(
    tc: Any,
    result: Any,
    cookies: dict[str, str],
    label: str,
    *,
    expected_payload: dict[str, Any],
) -> None:
    assert_requests(
        result,
        [("GET", CSRF_HOME), ("POST", ASSIGNMENT_ENDPOINT)],
        label,
        cookies=cookies,
    )
    post = result.requests[1]
    request_headers = getattr(post, "headers", {})
    content_type = request_headers.get("content-type", "")
    if content_type != "application/json":
        raise AssertionError(
            f"{label}: unexpected POST Content-Type {content_type!r}"
        )
    csrf_header = request_headers.get("x-csrf-token", "")
    if csrf_header != CSRF_TOKEN:
        raise AssertionError(
            f"{label}: POST carried wrong/missing X-Csrf-Token header: {csrf_header!r}"
        )
    content_length = request_headers.get("content-length", "")
    if content_length != str(len(post.body)):
        raise AssertionError(
            f"{label}: POST Content-Length {content_length!r} != body length {len(post.body)}"
        )
    try:
        body = json.loads(post.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(f"{label}: POST body is not JSON: {exc}") from None
    if body != expected_payload:
        raise AssertionError(
            f"{label}: assignment payload mismatch: {body!r} != {expected_payload!r}"
        )
    if list(body) != list(expected_payload):
        raise AssertionError(
            f"{label}: assignment payload key order mismatch: {list(body)!r}"
        )


@case(
    "CREATE-04-assignment-create-real-write",
    "assignment create confirmation, opt-in, CSRF bootstrap, single POST, projection, unknown outcomes and 4xx refusals",
    "CREATE-04",
)
def create_04_assignment_create_real_write(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_config_unchanged(label: str) -> None:
        after = tree_state(tc.config)
        if after != config_before:
            raise AssertionError(f"{label}: config/session tree changed")

    def _cancel_non_tty() -> None:
        for json_mode in (True, False):
            label = f"non-TTY cancel {'json' if json_mode else 'human'}"
            install_routes(tc, _assignment_routes())
            result = tc.run(
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=json_mode,
                    allow_real_native=True,
                )
            )
            if json_mode:
                _assert_plain_failure(
                    tc,
                    result,
                    label,
                    CREATE_NEEDS_YES,
                    native_code="cancelled",
                    native_details={"cancelled": True},
                    reference_doc={"cancelled": True},
                )
                _assert_no_leaks(result, secrets, label)
            else:
                expect_exit(result, 1, label)
                if result.stdout != "":
                    raise AssertionError(f"{label}: expected empty stdout")
                if canonical_message(stderr_error_line(result)) != CREATE_NEEDS_YES:
                    raise AssertionError(
                        f"{label}: stderr mismatch: {result.stderr[:300]!r}"
                    )
            if result.requests:
                raise AssertionError(
                    f"{label}: cancel contacted fixture: {len(result.requests)} requests"
                )
            _assert_config_unchanged(label)

    def _opt_in_gate() -> None:
        if tc.is_native:
            for label, extra_env in (
                ("missing opt-in", None),
                (
                    "env opt-in bypass",
                    {
                        "LH_ALLOW_REAL_ASSESSMENT_CREATE": "1",
                        "LIGHTHOUSE_ALLOW_REAL_ASSESSMENT_CREATE": "1",
                        "LH_ALLOW_REAL_ASSESSMENT_CREATION": "1",
                    },
                ),
            ):
                install_routes(tc, _assignment_routes())
                result = tc.run(
                    _assignment_create_argv(
                        tc,
                        str(CREATE04_COURSE),
                        name="Practice Assignment",
                        instructions="Write an answer",
                        submission_type="text",
                        json_output=True,
                        yes=True,
                    ),
                    extra_env=extra_env,
                )
                _assert_plain_failure(
                    tc,
                    result,
                    label,
                    CREATE04_NEEDS_OPT_IN,
                    native_code="refused",
                    native_details=None,
                    reference_doc={},
                )
                if result.requests:
                    raise AssertionError(f"{label}: gate contacted fixture")
                _assert_no_leaks(result, secrets, label)
                _assert_config_unchanged(label)

            install_routes(tc, _assignment_routes())
            result = run_scripted_tty(
                tc,
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=True,
                ),
                timeout=10.0,
            )
            _assert_plain_failure(
                tc,
                result,
                "tty missing opt-in",
                CREATE04_NEEDS_OPT_IN,
                native_code="refused",
                native_details=None,
                reference_doc={},
            )
            if "Create a hidden assignment" in result.stderr:
                raise AssertionError("tty missing opt-in unexpectedly prompted")
            if result.requests:
                raise AssertionError("tty missing opt-in contacted fixture")
        else:
            label = "reference rejects unknown opt-in flag"
            install_routes(tc, _assignment_routes())
            result = tc.run(
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=True,
                    yes=True,
                    extra=("--allow-real-assessment-create",),
                )
            )
            expect_exit(result, 1, label)
            doc = parse_json_document(result.stdout)
            if doc != {"error": USAGE_MESSAGE}:
                raise AssertionError(f"{label}: unexpected usage document: {doc!r}")
            if USAGE_MESSAGE not in result.stderr:
                raise AssertionError(f"{label}: missing sanitized usage error")
            if "Usage:" not in result.stderr:
                raise AssertionError(f"{label}: missing usage line")
            if result.requests:
                raise AssertionError(f"{label}: usage failure contacted fixture")
            _assert_no_leaks(result, secrets, label)
            _assert_config_unchanged(label)

    def _real_create_json() -> None:
        label = "real create json"
        response = _assignment_response()
        install_routes(tc, _assignment_routes(post=json_reply(response)))
        result = tc.run(
            _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                yes=True,
                allow_real_native=True,
            )
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:400]!r}"
            )
        data = parse_success(tc, result, label)
        expected_doc = {
            "course_id": CREATE04_COURSE,
            "data": _projected_assignment_response(response),
        }
        if data != expected_doc:
            raise AssertionError(
                f"{label}: success document mismatch: {data!r} != {expected_doc!r}"
            )
        payload_data = data.get("data")
        if not isinstance(payload_data, dict) or list(payload_data) != PROJECTED_ASSIGNMENT_RESPONSE_KEYS:
            raise AssertionError(
                f"{label}: projected assignment key order mismatch: {payload_data!r}"
            )
        _assert_created_assignment_post(
            tc,
            result,
            cookies,
            label,
            expected_payload=_expected_assignment_payload(),
        )
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
        )
        _assert_config_unchanged(label)

    def _real_create_human() -> None:
        label = "real create human"
        response = _assignment_response(
            id_value="702",
            name="Practice Assignment",
            instructions="",
            submission_type="file",
        )
        install_routes(tc, _assignment_routes(post=json_reply(response)))
        result = tc.run(
            _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                json_output=False,
                yes=True,
                allow_real_native=True,
            )
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:400]!r}"
            )
        expected_doc = {
            "course_id": CREATE04_COURSE,
            "data": _projected_assignment_response(response),
        }
        try:
            actual = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"{label}: human output is not JSON: {exc}") from None
        if actual != expected_doc:
            raise AssertionError(
                f"{label}: human document mismatch: {actual!r} != {expected_doc!r}"
            )
        pretty = json.dumps(expected_doc, indent=2, ensure_ascii=False) + "\n"
        if result.stdout != pretty:
            raise AssertionError(
                f"{label}: human pretty bytes mismatch: {result.stdout!r} != {pretty!r}"
            )
        _assert_created_assignment_post(
            tc,
            result,
            cookies,
            label,
            expected_payload=_expected_assignment_payload(
                name="Practice Assignment",
                instructions="",
                submission_type="file",
            ),
        )
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
        )
        _assert_config_unchanged(label)

    def _post_outcome_cases() -> None:
        cases: list[tuple[str, Any, str, str]] = [
            ("204 unknown", text_reply("", status=204), WRITE_UNKNOWN, "unknown_outcome"),
            (
                "missing assignment id",
                json_reply({"Name": "Practice Assignment"}),
                WRITE_UNKNOWN,
                "unknown_outcome",
            ),
            ("zero assignment id", json_reply({"Id": 0}), WRITE_UNKNOWN, "unknown_outcome"),
            ("negative assignment id", json_reply({"Id": -1}), WRITE_UNKNOWN, "unknown_outcome"),
            ("bool assignment id", json_reply({"Id": True}), WRITE_UNKNOWN, "unknown_outcome"),
            ("invalid string assignment id", json_reply({"Id": "not-a-number"}), WRITE_UNKNOWN, "unknown_outcome"),
            ("non-object response", json_reply([{"Id": 701}]), WRITE_UNKNOWN, "unknown_outcome"),
            (
                "malformed json response",
                text_reply(
                    "{not-json FORBIDDEN_BAD_JSON_MARKER",
                    content_type="application/json",
                ),
                WRITE_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "401 after dispatch",
                json_reply({"Message": "signed out"}, status=401),
                WRITE_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "429 no replay",
                json_reply({"Message": "slow down"}, status=429),
                WRITE_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "502 no replay",
                json_reply({"Message": "bad gateway"}, status=502),
                WRITE_UNKNOWN,
                "unknown_outcome",
            ),
            (
                "403 permission",
                json_reply({"Message": "FORBIDDEN_BODY_MARKER"}, status=403),
                "Permission denied (HTTP 403).",
                "permission",
            ),
            (
                "404 not found",
                json_reply({"Message": "NOT_FOUND_BODY_MARKER"}, status=404),
                "Not found (HTTP 404).",
                "not_found",
            ),
            (
                "422 refusal",
                json_reply({"Message": "UNPROCESSABLE_BODY_MARKER"}, status=422),
                "Unprocessable Entity (HTTP 422).",
                "refused",
            ),
        ]
        for label, reply, message, code in cases:
            install_routes(tc, _assignment_routes(post=reply))
            result = tc.run(
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                )
            )
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code=code,
                native_details={"course_id": CREATE04_COURSE, "data": None},
                reference_doc={
                    "course_id": CREATE04_COURSE,
                    "data": None,
                    "error": message,
                },
            )
            assert_requests(
                result,
                [("GET", CSRF_HOME), ("POST", ASSIGNMENT_ENDPOINT)],
                label,
                cookies=cookies,
            )
            _assert_no_leaks(
                result,
                secrets,
                label,
                forbidden=(
                    "FORBIDDEN_BODY_MARKER",
                    "NOT_FOUND_BODY_MARKER",
                    "UNPROCESSABLE_BODY_MARKER",
                    "FORBIDDEN_BAD_JSON_MARKER",
                    CREATE04_HIDDEN_RESPONSE_MARKER,
                ),
            )
            _assert_config_unchanged(label)

    def _dropped_post() -> None:
        label = "dropped POST"

        def _drop(_request: Any) -> Any:
            raise DropConnection("synthetic dropped POST connection")

        install_routes(tc, _assignment_routes(post=_drop))
        with mute_fixture_errors(tc.fixture):
            result = tc.run(
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                ),
                timeout=60.0,
            )
        _assert_plain_failure(
            tc,
            result,
            label,
            WRITE_UNKNOWN,
            native_code="unknown_outcome",
            native_details={"course_id": CREATE04_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE04_COURSE,
                "data": None,
                "error": WRITE_UNKNOWN,
            },
        )
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("POST", ASSIGNMENT_ENDPOINT)],
            label,
            cookies=cookies,
        )
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=("synthetic dropped", CREATE04_HIDDEN_RESPONSE_MARKER),
        )
        _assert_config_unchanged(label)

    def _csrf_bootstrap_failures() -> None:
        scenarios: list[tuple[str, Any, str, str]] = [
            (
                "csrf no script token",
                text_reply(
                    "<html><body><div>localStorage.setItem('XSRF.Token', 'div-only')</div></body></html>",
                    content_type="text/html; charset=utf-8",
                ),
                NETWORK_ERROR,
                "network",
            ),
            (
                "csrf homepage 404",
                json_reply({"Message": "homepage missing"}, status=404),
                "Not found (HTTP 404).",
                "not_found",
            ),
        ]
        for label, home_reply, message, code in scenarios:
            install_routes(tc, _assignment_routes(home=home_reply))
            result = tc.run(
                _assignment_create_argv(
                    tc,
                    str(CREATE04_COURSE),
                    name="Practice Assignment",
                    instructions="Write an answer",
                    submission_type="text",
                    json_output=True,
                    yes=True,
                    allow_real_native=True,
                )
            )
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code=code,
                native_details={"course_id": CREATE04_COURSE, "data": None},
                reference_doc={
                    "course_id": CREATE04_COURSE,
                    "data": None,
                    "error": message,
                },
            )
            assert_requests(
                result,
                [("GET", CSRF_HOME)],
                label,
                cookies=cookies,
            )
            _assert_no_leaks(
                result,
                secrets,
                label,
                forbidden=("homepage missing", "div-only"),
            )
            _assert_config_unchanged(label)

    def _missing_session() -> None:
        label = "missing session"
        empty_config = tc.root / "create04-missing-session-config"
        empty_config.mkdir(mode=0o700, exist_ok=True)
        empty_config.chmod(0o700)
        install_routes(tc, _assignment_routes())
        env_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
        result = tc.run(
            _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                yes=True,
                allow_real_native=True,
            ),
            extra_env={env_key: str(empty_config)},
        )
        _assert_plain_failure(
            tc,
            result,
            label,
            SESSION_EXPIRED,
            native_code="session_expired",
            native_details={"course_id": CREATE04_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE04_COURSE,
                "data": None,
                "error": SESSION_EXPIRED,
            },
        )
        if result.requests:
            raise AssertionError(f"{label}: missing session contacted fixture")
        if list(empty_config.iterdir()):
            raise AssertionError(f"{label}: missing session wrote config files")
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
        )
        _assert_config_unchanged(label)

    def _interactive() -> None:
        prompt = (
            f"Create a hidden assignment in course {CREATE04_COURSE}? [y/N]:"
        )

        def _accept() -> None:
            label = "interactive accept"
            response = _assignment_response()
            install_routes(tc, _assignment_routes(post=json_reply(response)))
            argv = _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, "y\n", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 0, label)
            if prompt not in result.stderr:
                raise AssertionError(
                    f"{label}: missing stderr prompt: {result.stderr[:400]!r}"
                )
            if "Create a hidden assignment" in result.stdout:
                raise AssertionError(f"{label}: prompt unexpectedly leaked to stdout")
            data = parse_success(tc, result, label)
            if data != {
                "course_id": CREATE04_COURSE,
                "data": _projected_assignment_response(response),
            }:
                raise AssertionError(f"{label}: success document mismatch: {data!r}")
            _assert_created_assignment_post(
                tc,
                result,
                cookies,
                label,
                expected_payload=_expected_assignment_payload(),
            )
            _assert_no_leaks(
                result,
                secrets,
                label,
                forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
            )
            _assert_config_unchanged(label)

        def _invalid_then_yes() -> None:
            label = "interactive invalid then yes"
            response = _assignment_response()
            install_routes(tc, _assignment_routes(post=json_reply(response)))
            argv = _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[
                    TtyAction(prompt, "maybe\n", stream="stderr", occurrence=0),
                    TtyAction(prompt, " YES \n", stream="stderr", occurrence=1),
                ],
                timeout=15.0,
            )
            expect_exit(result, 0, label)
            if result.stderr.count(prompt) < 2:
                raise AssertionError(
                    f"{label}: prompt was not repeated: {result.stderr[:500]!r}"
                )
            if "Error: invalid input" not in result.stderr:
                raise AssertionError(
                    f"{label}: missing invalid-input message: {result.stderr[:500]!r}"
                )
            data = parse_success(tc, result, label)
            if data != {
                "course_id": CREATE04_COURSE,
                "data": _projected_assignment_response(response),
            }:
                raise AssertionError(f"{label}: success document mismatch: {data!r}")
            _assert_created_assignment_post(
                tc,
                result,
                cookies,
                label,
                expected_payload=_expected_assignment_payload(),
            )
            _assert_no_leaks(
                result,
                secrets,
                label,
                forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
            )
            _assert_config_unchanged(label)

        def _decline() -> None:
            label = "interactive decline"
            install_routes(tc, _assignment_routes())
            argv = _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, "\n", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 1, label)
            if prompt not in result.stderr or CREATE_NEEDS_YES not in result.stderr:
                raise AssertionError(
                    f"{label}: missing prompt/cancel stderr: {result.stderr[:500]!r}"
                )
            doc = parse_json_document(result.stdout)
            if tc.is_native:
                if set(doc) != {"ok", "error", "details"}:
                    raise AssertionError(
                        f"{label}: native cancel keys mismatch: {doc!r}"
                    )
                if doc.get("ok") is not False:
                    raise AssertionError(f"{label}: native ok must be false")
                error = doc.get("error")
                if (
                    not isinstance(error, dict)
                    or error.get("code") != "cancelled"
                    or error.get("message") != CREATE_NEEDS_YES
                ):
                    raise AssertionError(
                        f"{label}: native cancel error mismatch: {error!r}"
                    )
                if doc.get("details") != {"cancelled": True}:
                    raise AssertionError(
                        f"{label}: native cancel details mismatch: {doc.get('details')!r}"
                    )
            elif doc != {"cancelled": True}:
                raise AssertionError(
                    f"{label}: reference cancel doc mismatch: {doc!r}"
                )
            if result.requests:
                raise AssertionError(
                    f"{label}: declined confirmation sent requests"
                )
            _assert_no_leaks(result, secrets, label)
            _assert_config_unchanged(label)

        def _eof_aborts() -> None:
            label = "interactive EOF"
            install_routes(tc, _assignment_routes())
            argv = _assignment_create_argv(
                tc,
                str(CREATE04_COURSE),
                name="Practice Assignment",
                instructions="Write an answer",
                submission_type="text",
                json_output=True,
                allow_real_native=True,
            )
            result = run_scripted_tty(
                tc,
                argv,
                actions=[TtyAction(prompt, b"\x04", stream="stderr")],
                timeout=15.0,
            )
            expect_exit(result, 1, label)
            if "Aborted!" not in result.stderr:
                raise AssertionError(
                    f"{label}: missing Aborted! stderr: {result.stderr[:400]!r}"
                )
            if result.stdout.strip() != "":
                raise AssertionError(
                    f"{label}: unexpected stdout on abort: {result.stdout[:400]!r}"
                )
            if result.requests:
                raise AssertionError(f"{label}: EOF sent requests")
            _assert_no_leaks(result, secrets, label)
            _assert_config_unchanged(label)

        for label, fn in (
            ("accept", _accept),
            ("invalid-then-yes", _invalid_then_yes),
            ("decline", _decline),
            ("eof", _eof_aborts),
        ):
            _check(f"interactive-{label}", fn)

    _check("non-tty-cancel", _cancel_non_tty)
    _check("opt-in-gate", _opt_in_gate)
    _check("real-create-json", _real_create_json)
    _check("real-create-human", _real_create_human)
    _check("post-outcomes", _post_outcome_cases)
    _check("dropped-post", _dropped_post)
    _check("csrf-failures", _csrf_bootstrap_failures)
    _check("missing-session", _missing_session)
    _check("interactive", _interactive)

    assert_no_secrets_in_config(tc, secrets)
    _assert_config_unchanged("final")
    if failures:
        raise AssertionError("CREATE-04 failed: " + " | ".join(failures))
    return {"scenarios": 30}


# ---------------------------------------------------------------------------
# CREATE-05 — shared assessment write transport: CSRF bootstrap retries
# ---------------------------------------------------------------------------

def _assert_retried_post(
    result: Any,
    label: str,
    *,
    expected_payload: dict[str, Any],
) -> None:
    post = result.requests[-1]
    request_headers = getattr(post, "headers", {})
    if request_headers.get("content-type", "") != "application/json":
        raise AssertionError(
            f"{label}: unexpected POST Content-Type {request_headers.get('content-type', '')!r}"
        )
    if request_headers.get("x-csrf-token", "") != CSRF_TOKEN:
        raise AssertionError(
            f"{label}: POST carried wrong/missing X-Csrf-Token header"
        )
    try:
        body = json.loads(post.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssertionError(f"{label}: POST body is not JSON: {exc}") from None
    if body != expected_payload or list(body) != list(expected_payload):
        raise AssertionError(f"{label}: POST payload mismatch: {body!r}")


@case(
    "CREATE-05-assessment-write-csrf-bootstrap-retry",
    "shared assessment write CSRF bootstrap retries 429/network before dispatch, bounded failure is retry-safe and POST is never replayed",
    "CREATE-05",
)
def create_05_assessment_write_csrf_bootstrap_retry(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_config_unchanged(label: str) -> None:
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config/session tree changed")

    def _quiz_argv() -> list[str]:
        return _quiz_create_argv(
            tc,
            str(CREATE02_COURSE),
            name="Practice Quiz",
            json_output=True,
            yes=True,
            allow_real_native=True,
        )

    def _assignment_argv() -> list[str]:
        return _assignment_create_argv(
            tc,
            str(CREATE04_COURSE),
            name="Practice Assignment",
            instructions="Write an answer",
            submission_type="text",
            json_output=True,
            yes=True,
            allow_real_native=True,
        )

    def _assert_quiz_success(result: Any, label: str) -> None:
        expect_exit(result, 0, label)
        data = parse_success(tc, result, label)
        if data != {"course_id": CREATE02_COURSE, "data": PROJECTED_QUIZ}:
            raise AssertionError(f"{label}: quiz success document mismatch: {data!r}")
        _assert_retried_post(
            result, label, expected_payload=_expected_quiz_payload()
        )
        _assert_no_leaks(result, secrets, label)

    def _assert_assignment_success(result: Any, label: str) -> None:
        expect_exit(result, 0, label)
        data = parse_success(tc, result, label)
        expected = _projected_assignment_response(_assignment_response())
        if data != {"course_id": CREATE04_COURSE, "data": expected}:
            raise AssertionError(
                f"{label}: assignment success document mismatch: {data!r}"
            )
        _assert_retried_post(
            result,
            label,
            expected_payload=_expected_assignment_payload(),
        )
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
        )

    def _bootstrap_429_retry_quiz() -> None:
        label = "quiz bootstrap 429 retry"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                return json_reply(
                    {"Message": "slow down"}, status=429, headers={"Retry-After": "0"}
                )
            return _csrf_homepage()

        install_routes(tc, _quiz_routes(home=home))
        result = tc.run(_quiz_argv())
        _assert_quiz_success(result, label)
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            label,
            cookies=cookies,
        )
        if len(calls) != 2:
            raise AssertionError(f"{label}: expected 2 homepage attempts, got {len(calls)}")
        _assert_no_leaks(result, secrets, label, forbidden=("slow down",))
        _assert_config_unchanged(label)

    def _bootstrap_429_retry_assignment() -> None:
        label = "assignment bootstrap 429 retry"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                return json_reply(
                    {"Message": "slow down"}, status=429, headers={"Retry-After": "0"}
                )
            return _csrf_homepage()

        install_routes(tc, _assignment_routes(home=home))
        result = tc.run(_assignment_argv())
        _assert_assignment_success(result, label)
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("GET", CSRF_HOME), ("POST", ASSIGNMENT_ENDPOINT)],
            label,
            cookies=cookies,
        )
        if len(calls) != 2:
            raise AssertionError(f"{label}: expected 2 homepage attempts, got {len(calls)}")
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=("slow down", CREATE04_HIDDEN_RESPONSE_MARKER),
        )
        _assert_config_unchanged(label)

    def _bootstrap_drop_retry_quiz() -> None:
        label = "quiz bootstrap dropped connection retry"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                raise DropConnection("synthetic dropped homepage connection")
            return _csrf_homepage()

        install_routes(tc, _quiz_routes(home=home))
        with mute_fixture_errors(tc.fixture):
            result = tc.run(_quiz_argv(), timeout=40.0)
        _assert_quiz_success(result, label)
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            label,
            cookies=cookies,
        )
        if len(calls) != 2:
            raise AssertionError(f"{label}: expected 2 homepage attempts, got {len(calls)}")
        _assert_no_leaks(result, secrets, label)
        _assert_config_unchanged(label)

    def _bootstrap_429_exhaust_then_retry() -> None:
        label = "bootstrap 429 exhausted"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) <= 4:
                return json_reply(
                    {"Message": "slow down"}, status=429, headers={"Retry-After": "0"}
                )
            return _csrf_homepage()

        install_routes(tc, _quiz_routes(home=home))
        failed = tc.run(_quiz_argv())
        _assert_plain_failure(
            tc,
            failed,
            label,
            "Rate limited (HTTP 429).",
            native_code="network",
            native_details={"course_id": CREATE02_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE02_COURSE,
                "data": None,
                "error": "Rate limited (HTTP 429).",
            },
        )
        assert_requests(
            failed, [("GET", CSRF_HOME)] * 4, label, cookies=cookies
        )
        if len(calls) != 4:
            raise AssertionError(f"{label}: expected 4 homepage attempts, got {len(calls)}")
        _assert_no_leaks(failed, secrets, label, forbidden=("slow down",))

        retry_label = "bootstrap 429 exhausted safe retry"
        retried = tc.run(_quiz_argv())
        _assert_quiz_success(retried, retry_label)
        assert_requests(
            retried,
            [("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            retry_label,
            cookies=cookies,
        )
        if len(calls) != 5:
            raise AssertionError(
                f"{retry_label}: expected total 5 homepage attempts, got {len(calls)}"
            )
        _assert_no_leaks(retried, secrets, retry_label)
        _assert_config_unchanged("bootstrap 429 exhausted")

    def _bootstrap_502_then_retry() -> None:
        label = "assignment bootstrap 502"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                return json_reply({"Message": "bad gateway"}, status=502)
            return _csrf_homepage()

        install_routes(tc, _assignment_routes(home=home))
        failed = tc.run(_assignment_argv())
        _assert_plain_failure(
            tc,
            failed,
            label,
            "Remote server error (HTTP 502).",
            native_code="network",
            native_details={"course_id": CREATE04_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE04_COURSE,
                "data": None,
                "error": "Remote server error (HTTP 502).",
            },
        )
        assert_requests(
            failed, [("GET", CSRF_HOME)], label, cookies=cookies
        )
        if len(calls) != 1:
            raise AssertionError(
                f"{label}: terminal 502 was retried ({len(calls)} attempts)"
            )
        _assert_no_leaks(failed, secrets, label, forbidden=("bad gateway",))

        retry_label = "assignment bootstrap 502 safe retry"
        retried = tc.run(_assignment_argv())
        _assert_assignment_success(retried, retry_label)
        assert_requests(
            retried,
            [("GET", CSRF_HOME), ("POST", ASSIGNMENT_ENDPOINT)],
            retry_label,
            cookies=cookies,
        )
        if len(calls) != 2:
            raise AssertionError(
                f"{retry_label}: expected total 2 homepage attempts, got {len(calls)}"
            )
        _assert_no_leaks(
            retried,
            secrets,
            retry_label,
            forbidden=(CREATE04_HIDDEN_RESPONSE_MARKER,),
        )
        _assert_config_unchanged("bootstrap 502")

    def _bootstrap_parse_then_retry() -> None:
        label = "bootstrap parse failure"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                return text_reply(
                    "<html><body><div>localStorage.setItem('XSRF.Token', 'not-a-script')</div></body></html>",
                    content_type="text/html; charset=utf-8",
                )
            return _csrf_homepage()

        install_routes(tc, _quiz_routes(home=home))
        failed = tc.run(_quiz_argv())
        _assert_plain_failure(
            tc,
            failed,
            label,
            NETWORK_ERROR,
            native_code="network",
            native_details={"course_id": CREATE02_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE02_COURSE,
                "data": None,
                "error": NETWORK_ERROR,
            },
        )
        assert_requests(failed, [("GET", CSRF_HOME)], label, cookies=cookies)
        if len(calls) != 1:
            raise AssertionError(
                f"{label}: parse failure was retried ({len(calls)} attempts)"
            )
        _assert_no_leaks(failed, secrets, label)

        retry_label = "bootstrap parse failure safe retry"
        retried = tc.run(_quiz_argv())
        _assert_quiz_success(retried, retry_label)
        assert_requests(
            retried,
            [("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            retry_label,
            cookies=cookies,
        )
        _assert_no_leaks(retried, secrets, retry_label)
        _assert_config_unchanged("bootstrap parse failure")

    def _post_after_retried_bootstrap_not_replayed() -> None:
        label = "post after retried bootstrap no replay"
        calls: list[int] = []

        def home(_request: Any) -> Any:
            calls.append(1)
            if len(calls) == 1:
                return json_reply(
                    {"Message": "slow down"}, status=429, headers={"Retry-After": "0"}
                )
            return _csrf_homepage()

        install_routes(
            tc,
            _quiz_routes(
                home=home,
                post=json_reply({"Message": "secret upstream detail"}, status=502),
            ),
        )
        result = tc.run(_quiz_argv())
        _assert_plain_failure(
            tc,
            result,
            label,
            WRITE_UNKNOWN,
            native_code="unknown_outcome",
            native_details={"course_id": CREATE02_COURSE, "data": None},
            reference_doc={
                "course_id": CREATE02_COURSE,
                "data": None,
                "error": WRITE_UNKNOWN,
            },
        )
        assert_requests(
            result,
            [("GET", CSRF_HOME), ("GET", CSRF_HOME), ("POST", QUIZ_ENDPOINT)],
            label,
            cookies=cookies,
        )
        if len(calls) != 2:
            raise AssertionError(f"{label}: expected 2 homepage attempts, got {len(calls)}")
        _assert_no_leaks(
            result,
            secrets,
            label,
            forbidden=("slow down", "secret upstream detail"),
        )
        _assert_config_unchanged(label)

    _check("bootstrap-429-retry-quiz", _bootstrap_429_retry_quiz)
    _check("bootstrap-429-retry-assignment", _bootstrap_429_retry_assignment)
    _check("bootstrap-drop-retry-quiz", _bootstrap_drop_retry_quiz)
    _check("bootstrap-429-exhaust-then-retry", _bootstrap_429_exhaust_then_retry)
    _check("bootstrap-502-then-retry", _bootstrap_502_then_retry)
    _check("bootstrap-parse-then-retry", _bootstrap_parse_then_retry)
    _check(
        "post-after-retried-bootstrap-no-replay",
        _post_after_retried_bootstrap_not_replayed,
    )

    assert_no_secrets_in_config(tc, secrets)
    _assert_config_unchanged("final")
    if failures:
        raise AssertionError("CREATE-05 failed: " + " | ".join(failures))
    return {"scenarios": 10}


# ---------------------------------------------------------------------------
# CREATE-06 — explicit opt-in gate for real assessment creation
# ---------------------------------------------------------------------------

CREATE06_QUIZ_COURSE = 22985
CREATE06_ASSIGNMENT_COURSE = 22985


@case(
    "CREATE-06-real-assessment-create-opt-in-gate",
    "explicit --allow-real-assessment-create gate, env bypasses, dry-run without opt-in, confirmation retained and remote-write help",
    "CREATE-06",
)
def create_06_real_assessment_create_opt_in_gate(tc: Any) -> dict[str, Any]:
    _, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _assert_config_unchanged(label: str) -> None:
        after = tree_state(tc.config)
        if after != config_before:
            raise AssertionError(f"{label}: config/session tree changed")

    def _assert_no_requests(result: Any, label: str) -> None:
        if result.requests:
            raise AssertionError(
                f"{label}: unexpected fixture requests: {len(result.requests)}"
            )

    def _assert_clean(result: Any, label: str) -> None:
        _assert_no_requests(result, label)
        _assert_no_leaks(result, secrets, label)
        _assert_config_unchanged(label)

    def _assert_gate_refusal(
        result: Any, label: str, message: str, *, json_mode: bool
    ) -> None:
        if json_mode:
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code="refused",
                native_details=None,
                reference_doc={},
            )
        else:
            expect_exit(result, 1, label)
            if result.stdout != "":
                raise AssertionError(
                    f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
                )
            actual = canonical_message(stderr_error_line(result))
            if actual != canonical_message(message):
                raise AssertionError(
                    f"{label}: stderr mismatch: {result.stderr[:300]!r}"
                )
        _assert_clean(result, label)

    def _assert_cancelled(result: Any, label: str, *, tty: bool = False) -> None:
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": CREATE_NEEDS_YES},
                "details": {"cancelled": True},
            }
        else:
            expected = {"cancelled": True}
        if doc != expected:
            raise AssertionError(
                f"{label}: cancel document mismatch: {doc!r} != {expected!r}"
            )
        if tty:
            if CREATE_NEEDS_YES not in result.stderr:
                raise AssertionError(
                    f"{label}: missing cancellation message: {result.stderr[:300]!r}"
                )
        elif canonical_message(stderr_error_line(result)) != canonical_message(
            CREATE_NEEDS_YES
        ):
            raise AssertionError(
                f"{label}: missing cancellation message: {result.stderr[:300]!r}"
            )
        _assert_clean(result, label)

    def _dry_run(leaf: str, *, with_opt_in: bool) -> None:
        label = (
            f"dry-run {leaf} {'with' if with_opt_in else 'without'} opt-in"
        )
        empty_config = tc.root / f"create06-{label.replace(' ', '-')}"
        empty_config.mkdir(mode=0o700, exist_ok=True)
        empty_config.chmod(0o700)
        env_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                dry_run=True,
                json_output=True,
                allow_real_native=with_opt_in,
            )
            expected = _expected_dry_run(name="Practice")
        else:
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                dry_run=True,
                json_output=True,
                allow_real_native=with_opt_in,
            )
            expected = _expected_assignment_dry_run(
                course_id=CREATE06_ASSIGNMENT_COURSE, name="Practice"
            )
        result = tc.run(argv, extra_env={env_key: str(empty_config)})
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:300]!r}"
            )
        data = parse_success(tc, result, label)
        if data != expected:
            raise AssertionError(
                f"{label}: dry-run document mismatch: {data!r} != {expected!r}"
            )
        _assert_no_requests(result, label)
        if list(empty_config.iterdir()):
            raise AssertionError(f"{label}: dry-run created config files")
        _assert_no_leaks(result, secrets, label)

    def _cancel_non_tty(leaf: str) -> None:
        label = f"non-TTY cancel {leaf} with opt-in"
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                json_output=True,
                allow_real_native=True,
            )
        else:
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                json_output=True,
                allow_real_native=True,
            )
        _assert_cancelled(tc.run(argv), label)

    def _native_gate(leaf: str, *, json_mode: bool) -> None:
        if not tc.is_native:
            return
        message = (
            CREATE_NEEDS_OPT_IN
            if leaf == "quiz"
            else CREATE04_NEEDS_OPT_IN
        )
        label = f"native {leaf} missing opt-in {'json' if json_mode else 'human'}"
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                yes=True,
                json_output=json_mode,
            )
        else:
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                yes=True,
                json_output=json_mode,
            )
        result = tc.run(argv)
        _assert_gate_refusal(result, label, message, json_mode=json_mode)

    def _native_env_bypass(leaf: str) -> None:
        if not tc.is_native:
            return
        message = (
            CREATE_NEEDS_OPT_IN
            if leaf == "quiz"
            else CREATE04_NEEDS_OPT_IN
        )
        label = f"native {leaf} env opt-in bypass"
        extra_env = {
            "LH_ALLOW_REAL_ASSESSMENT_CREATE": "1",
            "LIGHTHOUSE_ALLOW_REAL_ASSESSMENT_CREATE": "true",
            "LH_ALLOW_REAL_ASSESSMENT_CREATION": "yes",
            "LIGHTHOUSE_ALLOW_REAL_ASSESSMENT_CREATION": "1",
            "LH_ALLOW_ASSESSMENT_CREATE": "1",
            "LIGHTHOUSE_ALLOW_ASSESSMENT_CREATE": "true",
            "LH_REAL_ASSESSMENT_CREATE": "1",
            "LIGHTHOUSE_REAL_ASSESSMENT_CREATE": "1",
        }
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                yes=True,
                json_output=True,
            )
        else:
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                yes=True,
                json_output=True,
            )
        result = tc.run(argv, extra_env=extra_env)
        _assert_gate_refusal(result, label, message, json_mode=True)

    def _native_missing_session(leaf: str) -> None:
        if not tc.is_native:
            return
        message = (
            CREATE_NEEDS_OPT_IN
            if leaf == "quiz"
            else CREATE04_NEEDS_OPT_IN
        )
        label = f"native {leaf} missing session no opt-in"
        empty_config = tc.root / f"create06-empty-{leaf}"
        empty_config.mkdir(mode=0o700, exist_ok=True)
        empty_config.chmod(0o700)
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                yes=True,
                json_output=True,
            )
        else:
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                yes=True,
                json_output=True,
            )
        result = tc.run(argv, extra_env={"LH_CONFIG_DIR": str(empty_config)})
        _assert_gate_refusal(result, label, message, json_mode=True)
        if list(empty_config.iterdir()):
            raise AssertionError(f"{label}: gate wrote config files")

    def _native_tty_no_opt_in(leaf: str) -> None:
        if not tc.is_native:
            return
        message = (
            CREATE_NEEDS_OPT_IN
            if leaf == "quiz"
            else CREATE04_NEEDS_OPT_IN
        )
        prompt = (
            f"Create a hidden {leaf} in course "
            f"{CREATE06_QUIZ_COURSE}? [y/N]:"
        )
        label = f"native TTY {leaf} missing opt-in"
        if leaf == "quiz":
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                json_output=True,
            )
        else:
            install_routes(tc, _assignment_routes())
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                json_output=True,
            )
        result = run_scripted_tty(tc, argv, timeout=10.0)
        _assert_gate_refusal(result, label, message, json_mode=True)
        if prompt in result.stderr or prompt in result.stdout:
            raise AssertionError(f"{label}: prompted before refusing opt-in")

    def _tty_decline(leaf: str) -> None:
        label = f"TTY {leaf} decline after opt-in"
        prompt = (
            f"Create a hidden {leaf} in course "
            f"{CREATE06_QUIZ_COURSE}? [y/N]:"
        )
        if leaf == "quiz":
            install_routes(tc, _quiz_routes())
            argv = _quiz_create_argv(
                tc,
                str(CREATE06_QUIZ_COURSE),
                name="Practice",
                json_output=True,
                allow_real_native=True,
            )
        else:
            install_routes(tc, _assignment_routes())
            argv = _assignment_create_argv(
                tc,
                str(CREATE06_ASSIGNMENT_COURSE),
                name="Practice",
                json_output=True,
                allow_real_native=True,
            )
        result = run_scripted_tty(
            tc,
            argv,
            actions=[TtyAction(prompt, "\n", stream="stderr")],
            timeout=15.0,
        )
        if prompt not in result.stderr:
            raise AssertionError(
                f"{label}: missing stderr prompt: {result.stderr[:400]!r}"
            )
        if prompt in result.stdout:
            raise AssertionError(f"{label}: prompt leaked to stdout")
        _assert_cancelled(result, label, tty=True)

    def _malformed_opt_in(leaf: str) -> None:
        label = f"malformed opt-in syntax {leaf}"
        tokens = (
            "--allow-real-assessment-create=true",
            "--allow-real-assessment-create=1",
            "--allow-real-assessment",
        )
        for token in tokens:
            if leaf == "quiz":
                argv = _quiz_create_argv(
                    tc,
                    str(CREATE06_QUIZ_COURSE),
                    name="Practice",
                    yes=True,
                    json_output=True,
                    extra=(token,),
                )
            else:
                argv = _assignment_create_argv(
                    tc,
                    str(CREATE06_ASSIGNMENT_COURSE),
                    name="Practice",
                    yes=True,
                    json_output=True,
                    extra=(token,),
                )
            result = tc.run(argv)
            expect_exit(result, 1, f"{label} {token}")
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
                    f"{label} {token}: usage document mismatch: {doc!r} != {expected!r}"
                )
            if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
                raise AssertionError(
                    f"{label} {token}: missing sanitized usage diagnostics"
                )
            _assert_clean(result, f"{label} {token}")

    def _help(leaf: str) -> None:
        label = f"help {leaf}"
        if leaf == "quiz":
            argv = _quiz_create_argv(
                tc, str(CREATE06_QUIZ_COURSE), extra=("--help",)
            )
            expected_option = (
                "--allow-real-assessment-create  "
                "Required opt-in for a real remote creation."
            )
        else:
            argv = _assignment_create_argv(
                tc, str(CREATE06_ASSIGNMENT_COURSE), extra=("--help",)
            )
            expected_option = (
                "--allow-real-assessment-create  "
                "Required opt-in for a real remote creation."
            )
        result = tc.run(argv)
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:300]!r}"
            )
        if "Usage:" not in result.stdout:
            raise AssertionError(f"{label}: help lacks Usage line")
        if tc.is_native:
            if (
                "This remote write requires --allow-real-assessment-create."
                not in result.stdout
            ):
                raise AssertionError(f"{label}: help lacks remote-write label")
            if expected_option not in result.stdout:
                raise AssertionError(
                    f"{label}: help lacks remote-write opt-in option text"
                )
            for token in ("--dry-run", "--yes", "--json", "--help"):
                if token not in result.stdout:
                    raise AssertionError(f"{label}: help lacks {token}")
        else:
            if "--allow-real-assessment-create" in result.stdout:
                raise AssertionError(
                    f"{label}: reference help unexpectedly lists native opt-in"
                )
            for token in ("--dry-run", "--yes", "--json", "--help"):
                if token not in result.stdout:
                    raise AssertionError(f"{label}: help lacks {token}")
        _assert_clean(result, label)

    _check("dry-run-quiz-no-opt-in", lambda: _dry_run("quiz", with_opt_in=False))
    _check(
        "dry-run-assignment-no-opt-in",
        lambda: _dry_run("assignment", with_opt_in=False),
    )
    _check("dry-run-quiz-with-opt-in", lambda: _dry_run("quiz", with_opt_in=True))
    _check(
        "dry-run-assignment-with-opt-in",
        lambda: _dry_run("assignment", with_opt_in=True),
    )
    _check("cancel-quiz-with-opt-in", lambda: _cancel_non_tty("quiz"))
    _check(
        "cancel-assignment-with-opt-in",
        lambda: _cancel_non_tty("assignment"),
    )
    _check(
        "native-quiz-missing-opt-in-json",
        lambda: _native_gate("quiz", json_mode=True),
    )
    _check(
        "native-quiz-missing-opt-in-human",
        lambda: _native_gate("quiz", json_mode=False),
    )
    _check(
        "native-assignment-missing-opt-in-json",
        lambda: _native_gate("assignment", json_mode=True),
    )
    _check(
        "native-assignment-missing-opt-in-human",
        lambda: _native_gate("assignment", json_mode=False),
    )
    _check("native-env-bypass-quiz", lambda: _native_env_bypass("quiz"))
    _check(
        "native-env-bypass-assignment",
        lambda: _native_env_bypass("assignment"),
    )
    _check(
        "native-missing-session-no-opt-in-quiz",
        lambda: _native_missing_session("quiz"),
    )
    _check(
        "native-missing-session-no-opt-in-assignment",
        lambda: _native_missing_session("assignment"),
    )
    _check(
        "native-tty-no-opt-in-quiz",
        lambda: _native_tty_no_opt_in("quiz"),
    )
    _check(
        "native-tty-no-opt-in-assignment",
        lambda: _native_tty_no_opt_in("assignment"),
    )
    _check("tty-decline-quiz", lambda: _tty_decline("quiz"))
    _check("tty-decline-assignment", lambda: _tty_decline("assignment"))
    _check("malformed-opt-in-quiz", lambda: _malformed_opt_in("quiz"))
    _check(
        "malformed-opt-in-assignment",
        lambda: _malformed_opt_in("assignment"),
    )
    _check("help-quiz", lambda: _help("quiz"))
    _check("help-assignment", lambda: _help("assignment"))

    assert_no_secrets_in_config(tc, secrets)
    _assert_config_unchanged("final")
    if failures:
        raise AssertionError("CREATE-06 failed: " + " | ".join(failures))
    return {"scenarios": 22}


# ---------------------------------------------------------------------------
# FB-01 — draft assignment feedback file validation and gate order
# ---------------------------------------------------------------------------

FB01_COURSE = 12
FB01_FOLDER = 34
FB01_USER = 56
FB01_CONTROL = "Synthetic draft note: revisit the second proof.\r\nLine two."
FB01_UNREADABLE = "Could not read the feedback file."
FB01_EMPTY = "The feedback file is empty."
FB01_NUL = "The feedback file contains a NUL character."
FB01_TOO_LONG = "The feedback is longer than 65536 characters."
FB01_BAD_UTF8 = "The feedback file is not valid UTF-8."
FB01_CANCEL = "Feedback cancelled. Use --yes for non-interactive saving."
FB01_SESSION = "Session expired. Run: lh auth login"


@case(
    "FB-01-assignment-feedback-file-validation",
    "draft feedback file validation, plain --file path, cancellation and no-request failure gates",
    "FB-01",
)
def fb_01_assignment_feedback_file_validation(tc: Any) -> dict[str, Any]:
    failures: list[str] = []
    config_before = tree_state(tc.config)
    files = tc.root / "fb01-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    counter = 0

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _run(tag: str, argv: list[str]) -> Any:
        nonlocal counter
        counter += 1
        config_dir = tc.root / f"fb01-config-{counter:02d}-{tag}"
        config_dir.mkdir(mode=0o700, exist_ok=True)
        config_dir.chmod(0o700)
        env_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
        result = tc.run(argv, extra_env={env_key: str(config_dir)})
        if result.requests:
            raise AssertionError(f"{tag}: unexpected fixture requests: {len(result.requests)}")
        if list(config_dir.iterdir()):
            raise AssertionError(f"{tag}: config directory changed")
        return result

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _argv(
        *,
        course: str = str(FB01_COURSE),
        folder: str = str(FB01_FOLDER),
        user: str = str(FB01_USER),
        file_path: str | None = None,
        equals: bool = False,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_output: bool = False,
        extra: tuple[str, ...] = (),
    ) -> list[str]:
        argv = [*_base(), course, folder, user]
        if file_path is not None:
            if equals:
                argv.append(f"--file={file_path}")
            else:
                argv.extend(["--file", file_path])
        if replace_draft:
            argv.append("--replace-draft")
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if json_output:
            argv.append("--json")
        argv.extend(extra)
        return argv

    def _write(name: str, content: bytes) -> Any:
        path = files / name
        path.write_bytes(content)
        path.chmod(0o600)
        return path

    def _assert_no_echo(result: Any, label: str) -> None:
        output = result.stdout + result.stderr
        for marker in (
            "NEVER_PRINT",
            "revisit the second proof",
            "Line two.",
            "Synthetic draft note",
        ):
            if marker in output:
                raise AssertionError(f"{label}: output leaked {marker!r}: {output[:400]!r}")

    def _assert_human_failure(result: Any, label: str, message: str) -> None:
        expect_exit(result, 1, label)
        if result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
            )
        actual = canonical_message(stderr_error_line(result))
        if actual != canonical_message(message):
            raise AssertionError(
                f"{label}: stderr message mismatch: {actual!r} != {message!r}"
            )
        _assert_no_echo(result, label)

    def _assert_validation(result: Any, label: str, message: str, *, json_mode: bool = True) -> None:
        details = {
            "course_id": FB01_COURSE,
            "folder_id": FB01_FOLDER,
            "user_id": FB01_USER,
            "data": None,
        }
        if json_mode:
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code="validation",
                native_details=details,
                reference_doc={**details, "error": message},
            )
            _assert_no_echo(result, label)
        else:
            _assert_human_failure(result, label, message)

    def _assert_cancelled(result: Any, label: str, *, json_mode: bool = True) -> None:
        if json_mode:
            _assert_plain_failure(
                tc,
                result,
                label,
                FB01_CANCEL,
                native_code="cancelled",
                native_details={"cancelled": True},
                reference_doc={"cancelled": True},
            )
            _assert_no_echo(result, label)
        else:
            _assert_human_failure(result, label, FB01_CANCEL)

    def _assert_session_expired(result: Any, label: str, *, json_mode: bool = True) -> None:
        details = {
            "course_id": FB01_COURSE,
            "folder_id": FB01_FOLDER,
            "user_id": FB01_USER,
            "data": None,
        }
        if json_mode:
            _assert_plain_failure(
                tc,
                result,
                label,
                FB01_SESSION,
                native_code="session_expired",
                native_details=details,
                reference_doc={**details, "error": FB01_SESSION},
            )
            _assert_no_echo(result, label)
        else:
            _assert_human_failure(result, label, FB01_SESSION)

    def _assert_usage(
        result: Any,
        label: str,
        *,
        json_mode: bool,
        forbidden: tuple[str, ...] = (),
    ) -> None:
        expect_exit(result, 1 if json_mode else 2, label)
        if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
            raise AssertionError(
                f"{label}: missing sanitized usage diagnostics: {result.stderr[:300]!r}"
            )
        if json_mode:
            doc = parse_json_document(result.stdout)
            expected = (
                {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
                if tc.is_native
                else {"error": USAGE_MESSAGE}
            )
            if doc != expected:
                raise AssertionError(
                    f"{label}: usage document mismatch: {doc!r} != {expected!r}"
                )
        elif result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
            )
        for marker in forbidden:
            if marker in result.stdout or marker in result.stderr:
                raise AssertionError(f"{label}: rejected value echoed: {marker!r}")

    good = _write("good.txt", FB01_CONTROL.encode("utf-8"))
    empty = _write("empty.txt", b"")
    blank = _write("blank.txt", b"  \n\t")
    bad_utf8 = _write("bad-utf8.txt", b"\xff\xfe bad")
    nul = _write("nul.txt", b"a\x00b")
    over_bytes = _write("over-bytes.txt", b"x" * (4 * 65536 + 8))
    over_bytes_bad = _write("over-bytes-bad.txt", b"\xff" * (4 * 65536 + 8))
    over_chars = _write("over-chars.txt", b"x" * 65537)
    over_norm_chars = _write("over-norm-chars.txt", b"x" * 65536 + b"\r\n")
    bom_only = _write("bom-only.txt", b"\xef\xbb\xbf")
    bom_max = _write("bom-max.txt", b"\xef\xbb\xbf" + b"x" * 65536)
    crlf_max = _write("crlf-max.txt", b"x" * 65535 + b"\r\n")
    cr_max = _write("cr-max.txt", b"x" * 65535 + b"\r")
    multi_max = _write("multi-max.txt", ("é" * 65536).encode("utf-8"))
    missing = files / "NEVER_PRINT-missing"
    directory = files / "NEVER_PRINT-dir"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    fifo = files / "fb01-pipe"
    os.mkfifo(fifo, 0o600)
    symlink_good = files / "good-link.txt"
    symlink_good.symlink_to(good)
    symlink_dangling = files / "NEVER_PRINT-dangling"
    symlink_dangling.symlink_to(files / "NEVER_PRINT-target")

    def _valid_dry_run_json() -> None:
        label = "valid dry-run JSON session gate"
        result = _run(
            "valid-dry-json",
            _argv(file_path=str(good), dry_run=True, json_output=True),
        )
        _assert_session_expired(result, label)

    def _valid_dry_run_human() -> None:
        label = "valid dry-run human session gate"
        result = _run("valid-dry-human", _argv(file_path=str(good), dry_run=True))
        _assert_session_expired(result, label, json_mode=False)

    def _valid_dry_run_flags() -> None:
        label = "valid dry-run with yes and replace-draft"
        result = _run(
            "valid-dry-flags",
            _argv(
                file_path=str(good),
                dry_run=True,
                yes=True,
                replace_draft=True,
                json_output=True,
            ),
        )
        _assert_session_expired(result, label)

    def _valid_yes() -> None:
        label = "valid --yes JSON session gate"
        result = _run(
            "valid-yes",
            _argv(file_path=str(good), yes=True, json_output=True),
        )
        _assert_session_expired(result, label)

    def _valid_cancel_json() -> None:
        label = "valid non-TTY cancel JSON"
        result = _run("valid-cancel-json", _argv(file_path=str(good), json_output=True))
        _assert_cancelled(result, label)

    def _valid_cancel_human() -> None:
        label = "valid non-TTY cancel human"
        result = _run("valid-cancel-human", _argv(file_path=str(good)))
        _assert_cancelled(result, label, json_mode=False)

    def _valid_cancel_replace() -> None:
        label = "valid replace-draft without yes cancels"
        result = _run(
            "valid-cancel-replace",
            _argv(file_path=str(good), replace_draft=True, json_output=True),
        )
        _assert_cancelled(result, label)

    def _missing_cases() -> None:
        cases = (
            ("missing-json", str(missing), True),
            ("missing-human", str(missing), False),
            ("directory", str(directory), True),
            ("fifo", str(fifo), True),
            ("symlink-dangling", str(symlink_dangling), True),
            ("empty", str(empty), True),
            ("blank", str(blank), True),
            ("bom-only", str(bom_only), True),
            ("bad-utf8", str(bad_utf8), True),
            ("nul", str(nul), True),
            ("over-bytes", str(over_bytes), True),
            ("over-bytes-bad-utf8", str(over_bytes_bad), True),
            ("over-chars", str(over_chars), True),
            ("over-normalized-chars", str(over_norm_chars), True),
        )
        messages = {
            "missing-json": FB01_UNREADABLE,
            "missing-human": FB01_UNREADABLE,
            "directory": FB01_UNREADABLE,
            "fifo": FB01_UNREADABLE,
            "symlink-dangling": FB01_UNREADABLE,
            "empty": FB01_EMPTY,
            "blank": FB01_EMPTY,
            "bom-only": FB01_EMPTY,
            "bad-utf8": FB01_BAD_UTF8,
            "nul": FB01_NUL,
            "over-bytes": FB01_TOO_LONG,
            "over-bytes-bad-utf8": FB01_TOO_LONG,
            "over-chars": FB01_TOO_LONG,
            "over-normalized-chars": FB01_TOO_LONG,
        }
        for tag, path, json_mode in cases:
            label = f"validation {tag}"
            argv = _argv(file_path=path, yes=True, json_output=json_mode)
            result = _run(tag, argv)
            _assert_validation(result, label, messages[tag], json_mode=json_mode)

    def _accepted_files() -> None:
        cases = (
            ("bom-max", str(bom_max)),
            ("crlf-max", str(crlf_max)),
            ("lone-cr-max", str(cr_max)),
            ("multibyte-max", str(multi_max)),
            ("symlink-good", str(symlink_good)),
        )
        for tag, path in cases:
            label = f"accepted file {tag}"
            result = _run(tag, _argv(file_path=path, json_output=True))
            _assert_cancelled(result, label)

    def _file_value_edges() -> None:
        label = "equals file valid"
        result = _run(
            "file-equals",
            _argv(file_path=str(good), equals=True, json_output=True),
        )
        _assert_cancelled(result, label)

        label = "equals file empty"
        result = _run(
            "file-equals-empty",
            _argv(file_path="", equals=True, yes=True, json_output=True),
        )
        _assert_validation(result, label, FB01_UNREADABLE)

        label = "file consumes --json as path"
        result = _run("file-swallows-json", [*_base(), "12", "34", "56", "--file", "--json"])
        _assert_human_failure(result, label, FB01_UNREADABLE)

        label = "file consumes option-shaped path"
        result = _run(
            "file-option-shaped",
            [*_base(), "12", "34", "56", "--file", "--NEVER_PRINT-path", "--json"],
        )
        _assert_validation(result, label, FB01_UNREADABLE)

    def _usage_cases() -> None:
        label = "usage missing --file JSON"
        result = _run(
            "usage-no-file-json",
            [*_base(), "12", "34", "56", "--json"],
        )
        _assert_usage(result, label, json_mode=True)

        label = "usage missing --file human"
        result = _run("usage-no-file-human", [*_base(), "12", "34", "56"])
        _assert_usage(result, label, json_mode=False)

        label = "usage missing --file value"
        result = _run("usage-file-end", [*_base(), "12", "34", "56", "--file"])
        _assert_usage(result, label, json_mode=False)

        label = "usage missing --file value JSON"
        result = _run("usage-file-end-json", [*_base(), "12", "34", "56", "--json", "--file"])
        _assert_usage(result, label, json_mode=True)

        for tag, ids in (
            ("zero", ("0", "34", "56")),
            ("negative", ("12", "-1", "56")),
            ("nonnumeric", ("12", "34", "abc")),
            ("folder-zero", ("12", "0", "56")),
        ):
            label = f"usage invalid ids {tag}"
            result = _run(
                f"usage-{tag}",
                _argv(course=ids[0], folder=ids[1], user=ids[2], file_path=str(good), yes=True, json_output=True),
            )
            _assert_usage(result, label, json_mode=True, forbidden=("abc",))

        label = "usage invalid id human"
        result = _run(
            "usage-invalid-human",
            _argv(course="0", file_path=str(good), yes=True),
        )
        _assert_usage(result, label, json_mode=False)

        label = "usage extra positional"
        result = _run(
            "usage-extra-pos",
            _argv(file_path=str(good), yes=True, json_output=True, extra=("99",)),
        )
        _assert_usage(result, label, json_mode=True)

        for option in (
            ("score", ("--score", "1")),
            ("publish", ("--publish",)),
            ("save-published", ("--save-published",)),
        ):
            tag, extra = option
            label = f"usage forbidden option {tag}"
            result = _run(
                f"usage-forbidden-{tag}",
                _argv(file_path=str(good), yes=True, json_output=True, extra=extra),
            )
            _assert_usage(result, label, json_mode=True, forbidden=(tag,))

        label = "usage forbidden option human"
        result = _run(
            "usage-forbidden-human",
            _argv(file_path=str(good), yes=True, extra=("--publish",)),
        )
        _assert_usage(result, label, json_mode=False)

        label = "usage does not echo --file value"
        result = _run(
            "usage-path-echo",
            _argv(
                file_path=str(missing),
                yes=True,
                json_output=True,
                extra=("--not-a-real-option-SECRETCANARY",),
            ),
        )
        _assert_usage(
            result,
            label,
            json_mode=True,
            forbidden=("NEVER_PRINT", "SECRETCANARY"),
        )

    def _help() -> None:
        label = "draft feedback help"
        result = _run("help", [*_base(), "--help"])
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:300]!r}")
        for token in ("Usage:", "--file", "--replace-draft", "--yes", "--dry-run", "--json", "--help"):
            if token not in result.stdout:
                raise AssertionError(f"{label}: help lacks {token}")
        for token in ("--publish", "--score", "--save-published"):
            if token in result.stdout:
                raise AssertionError(f"{label}: help unexpectedly lists {token}")
        if "draft" not in result.stdout.lower():
            raise AssertionError(f"{label}: help does not state draft-only behavior")

    _check("valid-dry-run-json", _valid_dry_run_json)
    _check("valid-dry-run-human", _valid_dry_run_human)
    _check("valid-dry-run-flags", _valid_dry_run_flags)
    _check("valid-yes", _valid_yes)
    _check("valid-cancel-json", _valid_cancel_json)
    _check("valid-cancel-human", _valid_cancel_human)
    _check("valid-cancel-replace", _valid_cancel_replace)
    _check("validation-cases", _missing_cases)
    _check("accepted-files", _accepted_files)
    _check("file-value-edges", _file_value_edges)
    _check("usage-cases", _usage_cases)
    _check("help", _help)

    if tree_state(tc.config) != config_before:
        failures.append("final: default config tree changed")
    if failures:
        raise AssertionError("FB-01 failed: " + " | ".join(failures))
    return {"scenarios": counter}


# ---------------------------------------------------------------------------
# FB-02 — draft feedback payload secrecy and dry-run projection
# ---------------------------------------------------------------------------

FB02_COURSE = 12
FB02_FOLDER = 34
FB02_USER = 56
FB02_COMMENT = 'Synthetic FB02_COMMENT_CANARY <b>"x" & y\'</b>\nLine two. Café'
FB02_VISIBILITY = "draft: not published, not visible to the learner, no score"
FB02_ROOT = "/d2l/api/le/1.93"


@case(
    "FB-02-assignment-feedback-payload-secrecy-dry-run",
    "draft feedback dry-run projection, replaces-draft state, character count and comment secrecy without saving",
    "FB-02",
)
def fb_02_assignment_feedback_payload_secrecy_dry_run(tc: Any) -> dict[str, Any]:
    _, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []
    files = tc.root / "fb02-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    comment = files / "comment.txt"
    comment.write_bytes(FB02_COMMENT.encode("utf-8"))
    comment.chmod(0o600)
    max_comment = files / "max-comment.txt"
    max_comment.write_bytes(("é" * 65536).encode("utf-8"))
    max_comment.chmod(0o600)
    folder_path = f"{FB02_ROOT}/{FB02_COURSE}/dropbox/folders/{FB02_FOLDER}"
    submissions_path = f"{folder_path}/submissions/user/{FB02_USER}"
    counter = 0

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _install_target(existing: bool) -> None:
        folder = {"Id": FB02_FOLDER, "Name": "Synthetic assignment", "GroupTypeId": None}
        entity = {
            "Entity": {
                "EntityId": FB02_USER,
                "EntityType": "User",
                "DisplayName": "Synthetic Learner",
            },
            "Status": 2 if existing else 1,
            "Feedback": None,
            "Submissions": [
                {
                    "Id": 901,
                    "SubmittedBy": {"Id": str(FB02_USER), "DisplayName": "Synthetic Learner"},
                    "Files": [],
                }
            ],
        }
        if existing:
            entity["Feedback"] = {
                "Score": None,
                "Feedback": {"Text": "Old draft comment", "Html": None},
                "RubricAssessments": [],
                "IsGraded": False,
                "Files": [],
                "Links": [],
                "GradedSymbol": None,
            }
        install_routes(
            tc,
            {
                ("GET", folder_path): lambda _request: json_reply(folder),
                ("GET", submissions_path): lambda _request: json_reply([entity]),
            },
        )

    def _assert_no_leak(result: Any, label: str) -> None:
        assert_no_secrets_in_result(result, secrets, label)
        output = result.stdout + result.stderr
        for marker in (
            "FB02_COMMENT_CANARY",
            "Synthetic",
            "Line two.",
            "Café",
            "<b>",
            "&lt;b&gt;",
            "&quot;x&quot;",
            "<br />",
            str(comment),
            str(max_comment),
        ):
            if marker in output:
                raise AssertionError(f"{label}: output leaked {marker!r}: {output[:400]!r}")

    def _assert_requests(result: Any, label: str) -> None:
        seen = [(request.method, request.path) for request in result.requests]
        expected = [("GET", folder_path), ("GET", submissions_path)]
        if seen != expected:
            raise AssertionError(f"{label}: unexpected fixture requests: {seen!r} != {expected!r}")

    def _expected(replaces_draft: bool, characters: int = len(FB02_COMMENT)) -> dict[str, Any]:
        return {
            "course_id": FB02_COURSE,
            "folder_id": FB02_FOLDER,
            "user_id": FB02_USER,
            "host": "lighthouse.manipal.edu",
            "dry_run": True,
            "operation": "save-draft-feedback",
            "visibility": FB02_VISIBILITY,
            "replaces_draft": replaces_draft,
            "feedback_characters": characters,
        }

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _run(
        tag: str,
        *,
        existing: bool,
        file_path: Any,
        dry_run: bool = True,
        replace_draft: bool = False,
        yes: bool = False,
        json_mode: bool = True,
    ) -> Any:
        nonlocal counter
        counter += 1
        _install_target(existing)
        argv = [*_base(), str(FB02_COURSE), str(FB02_FOLDER), str(FB02_USER), "--file", str(file_path)]
        if replace_draft:
            argv.append("--replace-draft")
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if json_mode:
            argv.append("--json")
        result = tc.run(argv)
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{tag}: config tree changed")
        return result

    def _assert_success(result: Any, label: str, expected: dict[str, Any], style: str) -> None:
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:400]!r}")
        if style == "json":
            data = parse_success(tc, result, label)
        else:
            try:
                data = json.loads(result.stdout)
            except json.JSONDecodeError as exc:
                raise AssertionError(
                    f"{label}: human dry-run is not JSON: {exc}: {result.stdout[:400]!r}"
                ) from None
        if data != expected:
            raise AssertionError(f"{label}: dry-run document mismatch: {data!r} != {expected!r}")
        _assert_requests(result, label)
        _assert_no_leak(result, label)

    def _fresh_json() -> None:
        label = "fresh-target-json"
        result = _run("fresh-json", existing=False, file_path=comment)
        _assert_success(result, label, _expected(False), "json")

    def _fresh_human() -> None:
        label = "fresh-target-human"
        result = _run("fresh-human", existing=False, file_path=comment, json_mode=False)
        _assert_success(result, label, _expected(False), "human")

    def _fresh_replace_yes_json() -> None:
        label = "fresh-target-replace-yes-json"
        result = _run(
            "fresh-replace-yes-json",
            existing=False,
            file_path=comment,
            replace_draft=True,
            yes=True,
        )
        _assert_success(result, label, _expected(False), "json")

    def _existing_replace_json() -> None:
        label = "existing-draft-replace-json"
        result = _run(
            "existing-replace-json",
            existing=True,
            file_path=comment,
            replace_draft=True,
        )
        _assert_success(result, label, _expected(True), "json")

    def _max_length_json() -> None:
        label = "max-length-json"
        result = _run("max-length-json", existing=False, file_path=max_comment)
        _assert_success(result, label, _expected(False, 65536), "json")

    _check("fresh-json", _fresh_json)
    _check("fresh-human", _fresh_human)
    _check("fresh-replace-yes-json", _fresh_replace_yes_json)
    _check("existing-replace-json", _existing_replace_json)
    _check("max-length-json", _max_length_json)

    assert_no_secrets_in_config(tc, secrets)
    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("FB-02 failed: " + " | ".join(failures))
    return {"scenarios": counter}


# ---------------------------------------------------------------------------
# FB-03 — draft feedback preflight target validation
# ---------------------------------------------------------------------------

FB03_COURSE = 12
FB03_FOLDER = 34
FB03_USER = 56
FB03_COMMENT = "Synthetic FB03_COMMENT_CANARY target probe."
FB03_VISIBILITY = "draft: not published, not visible to the learner, no score"
FB03_ROOT = "/d2l/api/le/1.93"
FB03_FOLDER_PATH = f"{FB03_ROOT}/{FB03_COURSE}/dropbox/folders/{FB03_FOLDER}"
FB03_SUBMISSIONS_PATH = f"{FB03_FOLDER_PATH}/submissions/user/{FB03_USER}"
FB03_HIDDEN = "FB03_HIDDEN_RESPONSE_NEVER_PRINT"
FB03_ONE = "Brightspace did not return exactly one submission record for this user. Nothing was sent."
FB03_NO_ENTITY = "The submission record has no entity. Nothing was sent."
FB03_GROUP_ENTITY = "This is not an individual submission; group feedback is not supported. Nothing was sent."
FB03_OTHER_USER = "The submission record belongs to a different user. Nothing was sent."
FB03_NO_SUB = "This user has no submission in this assignment. Nothing was sent."
FB03_BAD_STATUS = "The submission record has no readable status. Nothing was sent."
FB03_PUBLISHED = (
    "Feedback for this submission is already published; it is never turned back into a draft. "
    "Nothing was sent."
)
FB03_INCOMPLETE = "The existing feedback is incomplete or has an unexpected shape. Nothing was sent."
FB03_BAD_STATE = "The existing feedback's draft state could not be read. Nothing was sent."
FB03_SCORE = "The existing draft has a score, which a comment-only save could clear. Nothing was sent."
FB03_ATTACH = (
    "The existing draft has rubric assessments or attachments, which a comment-only save could clear. "
    "Nothing was sent."
)
FB03_SHAPE = "The existing feedback has an unexpected shape. Nothing was sent."
FB03_MISSING_FEEDBACK = "The submission record is incomplete. Nothing was sent."
FB03_DRAFT_NONE = (
    "The submission is marked as having draft feedback, but none was returned. Nothing was sent."
)
FB03_REPLACE = (
    "This submission already has a draft comment. Pass --replace-draft to replace it. Nothing was sent."
)
FB03_UNREADABLE_REPLACE = (
    "This submission already has draft feedback whose comment could not be read. "
    "Pass --replace-draft to replace it. Nothing was sent."
)
FB03_GROUP_FOLDER = "This is a group assignment; group feedback is not supported. Nothing was sent."
FB03_UNREADABLE_ASSIGNMENT = "Brightspace returned an unreadable assignment. Nothing was sent."
FB03_UNREADABLE_RECORD = "Brightspace returned an unreadable record. Nothing was sent."
FB03_403 = (
    "Brightspace refused reading this assignment or user's submissions (HTTP 403); "
    "your account cannot assess this assignment. Nothing was sent."
)
FB03_404 = "No such course, assignment or user submission (HTTP 404). Nothing was sent."


@case(
    "FB-03-assignment-feedback-preflight-target-validation",
    "draft feedback preflight target validation, replacement rules and refusal secrecy with zero writes",
    "FB-03",
)
def fb_03_assignment_feedback_preflight_target_validation(tc: Any) -> dict[str, Any]:
    _, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []
    files = tc.root / "fb03-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    comment = files / "comment.txt"
    comment.write_bytes(FB03_COMMENT.encode("utf-8"))
    comment.chmod(0o600)
    counter = 0
    unset = object()

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _folder() -> dict[str, Any]:
        return {"Id": FB03_FOLDER, "Name": "Synthetic assignment", "GroupTypeId": None}

    def _base_entity() -> dict[str, Any]:
        return {
            "Entity": {
                "EntityId": FB03_USER,
                "EntityType": "User",
                "DisplayName": "Synthetic Learner",
            },
            "Status": 1,
            "Feedback": None,
            "Submissions": [
                {
                    "Id": 901,
                    "SubmittedBy": {"Id": str(FB03_USER), "DisplayName": "Synthetic Learner"},
                    "Files": [],
                }
            ],
        }

    def _entity_with(feedback: Any = None, **overrides: Any) -> dict[str, Any]:
        entity = _base_entity()
        entity["Feedback"] = feedback
        entity.update(overrides)
        return entity

    def _draft_fb(content: str = "Older synthetic draft", **overrides: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "Score": None,
            "Feedback": {"Text": content, "Html": None},
            "RubricAssessments": [],
            "IsGraded": False,
            "Files": [],
            "Links": [],
            "GradedSymbol": None,
        }
        out.update(overrides)
        return out

    def _without(mapping: dict[str, Any], *keys: str) -> dict[str, Any]:
        return {key: value for key, value in mapping.items() if key not in keys}

    def _no_leak(result: Any, label: str) -> None:
        assert_no_secrets_in_result(result, secrets, label)
        output = result.stdout + result.stderr
        for marker in (
            "FB03_COMMENT_CANARY",
            FB03_COMMENT,
            FB03_HIDDEN,
            str(comment),
        ):
            if marker in output:
                raise AssertionError(f"{label}: output leaked {marker!r}: {output[:400]!r}")

    def _run(
        label: str,
        *,
        folder_payload: Any = unset,
        submissions_payload: Any = unset,
        folder_status: int | None = None,
        submissions_status: int | None = None,
        folder_raw: bool = False,
        submissions_raw: bool = False,
        replace_draft: bool = False,
        json_mode: bool = True,
        expected_submissions: bool = True,
    ) -> Any:
        nonlocal counter
        counter += 1
        if folder_raw:
            folder_route = lambda _request: text_reply("{not-json", 200, "application/json")
        elif folder_status is not None:
            folder_route = lambda _request, s=folder_status: json_reply(
                {"Detail": FB03_HIDDEN}, status=s
            )
        else:
            folder_value = _folder() if folder_payload is unset else folder_payload
            folder_route = lambda _request, p=folder_value: json_reply(p)
        if submissions_raw:
            submissions_route = lambda _request: text_reply("{not-json", 200, "application/json")
        elif submissions_status is not None:
            submissions_route = lambda _request, s=submissions_status: json_reply(
                {"Detail": FB03_HIDDEN}, status=s
            )
        else:
            submissions_value = (
                [_base_entity()] if submissions_payload is unset else submissions_payload
            )
            submissions_route = lambda _request, p=submissions_value: json_reply(p)
        install_routes(
            tc,
            {
                ("GET", FB03_FOLDER_PATH): folder_route,
                ("GET", FB03_SUBMISSIONS_PATH): submissions_route,
            },
        )
        argv = [
            *_base(),
            str(FB03_COURSE),
            str(FB03_FOLDER),
            str(FB03_USER),
            "--file",
            str(comment),
            "--dry-run",
        ]
        if replace_draft:
            argv.append("--replace-draft")
        if json_mode:
            argv.append("--json")
        result = tc.run(argv)
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")
        expected_paths = [FB03_FOLDER_PATH]
        if expected_submissions:
            expected_paths.append(FB03_SUBMISSIONS_PATH)
        seen = [(request.method, request.path) for request in result.requests]
        expected = [("GET", path) for path in expected_paths]
        if seen != expected:
            raise AssertionError(f"{label}: unexpected fixture requests: {seen!r} != {expected!r}")
        if any(method != "GET" for method, _path in seen):
            raise AssertionError(f"{label}: preflight issued a write: {seen!r}")
        _no_leak(result, label)
        return result

    def _details() -> dict[str, Any]:
        return {
            "course_id": FB03_COURSE,
            "folder_id": FB03_FOLDER,
            "user_id": FB03_USER,
            "data": None,
        }

    def _assert_refused(
        label: str,
        result: Any,
        message: str,
        *,
        json_mode: bool = True,
    ) -> None:
        if json_mode:
            details = _details()
            _assert_plain_failure(
                tc,
                result,
                label,
                message,
                native_code="refused",
                native_details=details,
                reference_doc={**details, "error": message},
            )
        else:
            expect_exit(result, 1, label)
            if result.stdout != "":
                raise AssertionError(
                    f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
                )
            actual = canonical_message(stderr_error_line(result))
            if actual != canonical_message(message):
                raise AssertionError(
                    f"{label}: stderr message mismatch: {actual!r} != {message!r}"
                )

    def _expected_doc(replaces_draft: bool) -> dict[str, Any]:
        return {
            "course_id": FB03_COURSE,
            "folder_id": FB03_FOLDER,
            "user_id": FB03_USER,
            "host": "lighthouse.manipal.edu",
            "dry_run": True,
            "operation": "save-draft-feedback",
            "visibility": FB03_VISIBILITY,
            "replaces_draft": replaces_draft,
            "feedback_characters": len(FB03_COMMENT),
        }

    def _assert_success(label: str, result: Any, replaces_draft: bool) -> None:
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:300]!r}")
        data = parse_success(tc, result, label)
        expected = _expected_doc(replaces_draft)
        if data != expected:
            raise AssertionError(f"{label}: dry-run document mismatch: {data!r} != {expected!r}")

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _run_refusal(
        label: str,
        *,
        message: str,
        submissions_payload: Any = unset,
        folder_payload: Any = unset,
        folder_status: int | None = None,
        submissions_status: int | None = None,
        folder_raw: bool = False,
        submissions_raw: bool = False,
        replace_draft: bool = False,
        json_mode: bool = True,
        expected_submissions: bool = True,
    ) -> None:
        result = _run(
            label,
            folder_payload=folder_payload,
            submissions_payload=submissions_payload,
            folder_status=folder_status,
            submissions_status=submissions_status,
            folder_raw=folder_raw,
            submissions_raw=submissions_raw,
            replace_draft=replace_draft,
            json_mode=json_mode,
            expected_submissions=expected_submissions,
        )
        _assert_refused(label, result, message, json_mode=json_mode)

    def _run_success(
        label: str,
        *,
        replaces_draft: bool,
        submissions_payload: Any,
        replace_draft: bool,
    ) -> None:
        result = _run(
            label,
            submissions_payload=submissions_payload,
            replace_draft=replace_draft,
        )
        _assert_success(label, result, replaces_draft)

    # Accepted target shapes and non-replacement drafts.
    accepted = (
        ("accepted-single-object", _base_entity(), False),
        ("accepted-one-item-list", [_base_entity()], False),
        ("accepted-status-digit-string", [_entity_with(None, Status="1")], False),
        (
            "accepted-empty-draft-text-empty",
            [_entity_with(_draft_fb(content=""), Status=1)],
            False,
        ),
        (
            "accepted-empty-draft-both-empty",
            [_entity_with(_draft_fb(Feedback={"Text": "", "Html": ""}), Status=2)],
            False,
        ),
    )
    for label, payload, replaces in accepted:
        _check(
            label,
            lambda label=label, payload=payload, replaces=replaces: _run_success(
                label,
                replaces_draft=replaces,
                submissions_payload=payload,
                replace_draft=False,
            ),
        )

    # Existing or unreadable comments require --replace-draft and are replaceable.
    replace_required = (
        ("existing-text-needs-replace", [_entity_with(_draft_fb(), Status=2)], False, FB03_REPLACE),
        (
            "existing-html-only-needs-replace",
            [_entity_with(_draft_fb(Feedback={"Text": None, "Html": "<p>Old</p>"}), Status=2)],
            False,
            FB03_REPLACE,
        ),
        (
            "existing-html-only-missing-text-needs-replace",
            [_entity_with(_draft_fb(Feedback={"Html": "<p>Old</p>"}), Status=2)],
            False,
            FB03_REPLACE,
        ),
        (
            "unreadable-rich-null-needs-replace",
            [_entity_with(_draft_fb(Feedback=None), Status=2)],
            False,
            FB03_UNREADABLE_REPLACE,
        ),
        (
            "unreadable-rich-empty-object-needs-replace",
            [_entity_with(_draft_fb(Feedback={}), Status=2)],
            False,
            FB03_UNREADABLE_REPLACE,
        ),
        (
            "unreadable-rich-null-parts-needs-replace",
            [_entity_with(_draft_fb(Feedback={"Text": None, "Html": None}), Status=2)],
            False,
            FB03_UNREADABLE_REPLACE,
        ),
    )
    for label, payload, replace_flag, message in replace_required:
        _check(
            label,
            lambda label=label, payload=payload, replace_flag=replace_flag, message=message: (
                _run_refusal(
                    label,
                    message=message,
                    submissions_payload=payload,
                    replace_draft=replace_flag,
                )
            ),
        )

    replaceable = (
        ("existing-text-replace", [_entity_with(_draft_fb(), Status=2)]),
        (
            "existing-html-only-replace",
            [_entity_with(_draft_fb(Feedback={"Text": None, "Html": "<p>Old</p>"}), Status=2)],
        ),
        (
            "unreadable-rich-null-replace",
            [_entity_with(_draft_fb(Feedback=None), Status=2)],
        ),
        (
            "unreadable-rich-empty-object-replace",
            [_entity_with(_draft_fb(Feedback={}), Status=2)],
        ),
        (
            "unreadable-rich-null-parts-replace",
            [_entity_with(_draft_fb(Feedback={"Text": None, "Html": None}), Status=2)],
        ),
    )
    for label, payload in replaceable:
        _check(
            label,
            lambda label=label, payload=payload: _run_success(
                label,
                replaces_draft=True,
                submissions_payload=payload,
                replace_draft=True,
            ),
        )

    # Draft status with no feedback object is inconsistent and cannot be replaced.
    _check(
        "draft-status-without-feedback-refused",
        lambda: _run_refusal(
            "draft-status-without-feedback-refused",
            message=FB03_DRAFT_NONE,
            submissions_payload=[_entity_with(None, Status=2)],
        ),
    )
    _check(
        "draft-status-without-feedback-replace-refused",
        lambda: _run_refusal(
            "draft-status-without-feedback-replace-refused",
            message=FB03_DRAFT_NONE,
            submissions_payload=[_entity_with(None, Status=2)],
            replace_draft=True,
        ),
    )

    missing_entity = _without(_base_entity(), "Entity")
    missing_submissions = _without(_base_entity(), "Submissions")
    missing_status = _without(_base_entity(), "Status")
    missing_feedback_key = _without(_base_entity(), "Feedback")
    feedback_missing = tuple(
        (
            f"feedback-missing-{key}",
            [_entity_with(_without(_draft_fb(), key), Status=1)],
            FB03_INCOMPLETE,
        )
        for key in (
            "Score",
            "Feedback",
            "RubricAssessments",
            "IsGraded",
            "Files",
            "Links",
            "GradedSymbol",
        )
    )
    refusals: list[tuple[str, Any, str]] = [
        ("empty-list", [], FB03_ONE),
        ("two-entities", [_base_entity(), _base_entity()], FB03_ONE),
        ("top-level-number", 5, FB03_ONE),
        ("top-level-string", "text", FB03_ONE),
        ("one-item-nonobject", [5], FB03_ONE),
        ("missing-entity", missing_entity, FB03_NO_ENTITY),
        ("entity-not-object", _entity_with(Entity="user"), FB03_NO_ENTITY),
        ("no-entity-id", _entity_with(Entity={"EntityType": "User"}), FB03_OTHER_USER),
        ("other-user", _entity_with(Entity={"EntityType": "User", "EntityId": FB03_USER + 1}), FB03_OTHER_USER),
        ("bool-user-id", _entity_with(Entity={"EntityType": "User", "EntityId": True}), FB03_OTHER_USER),
        ("string-user-id", _entity_with(Entity={"EntityType": "User", "EntityId": str(FB03_USER)}), FB03_OTHER_USER),
        ("group-entity", _entity_with(Entity={"EntityType": "Group", "EntityId": FB03_USER}), FB03_GROUP_ENTITY),
        ("missing-entity-type", _entity_with(Entity={"EntityId": FB03_USER}), FB03_GROUP_ENTITY),
        ("numeric-entity-type", _entity_with(Entity={"EntityType": 1, "EntityId": FB03_USER}), FB03_GROUP_ENTITY),
        ("no-submissions", _entity_with(Submissions=[]), FB03_NO_SUB),
        ("submissions-not-list", _entity_with(Submissions="1"), FB03_NO_SUB),
        ("missing-submissions", missing_submissions, FB03_NO_SUB),
        ("missing-status", missing_status, FB03_BAD_STATUS),
        ("bool-status", _entity_with(None, Status=True), FB03_BAD_STATUS),
        ("unknown-status", _entity_with(None, Status=7), FB03_BAD_STATUS),
        ("negative-status", _entity_with(None, Status=-1), FB03_BAD_STATUS),
        ("digit-string-out-of-range", _entity_with(None, Status="4"), FB03_BAD_STATUS),
        ("published-name-status", _entity_with(None, Status="Published"), FB03_BAD_STATUS),
        ("published-status", _entity_with(_draft_fb(), Status=3), FB03_PUBLISHED),
        ("published-digit-string", _entity_with(_draft_fb(), Status="3"), FB03_PUBLISHED),
        ("unsubmitted-status", _entity_with(None, Status=0), FB03_NO_SUB),
        ("unsubmitted-digit-string", _entity_with(None, Status="0"), FB03_NO_SUB),
        ("feedback-key-absent", missing_feedback_key, FB03_MISSING_FEEDBACK),
        ("feedback-not-object", _entity_with("text"), FB03_INCOMPLETE),
        ("empty-feedback-object", _entity_with({}), FB03_INCOMPLETE),
        *feedback_missing,
        ("graded-feedback", _entity_with(_draft_fb(IsGraded=True)), FB03_PUBLISHED),
        ("string-is-graded", _entity_with(_draft_fb(IsGraded="false")), FB03_BAD_STATE),
        ("numeric-is-graded", _entity_with(_draft_fb(IsGraded=1)), FB03_BAD_STATE),
        ("draft-score", _entity_with(_draft_fb(Score=7)), FB03_SCORE),
        ("zero-score", _entity_with(_draft_fb(Score=0)), FB03_SCORE),
        ("graded-symbol", _entity_with(_draft_fb(GradedSymbol="A")), FB03_SCORE),
        ("rubric", _entity_with(_draft_fb(RubricAssessments=[{"RubricId": 1}])), FB03_ATTACH),
        ("files", _entity_with(_draft_fb(Files=[{"FileId": 1}])), FB03_ATTACH),
        ("links", _entity_with(_draft_fb(Links=[{"LinkId": 1}])), FB03_ATTACH),
        ("rubric-null", _entity_with(_draft_fb(RubricAssessments=None)), FB03_SHAPE),
        ("files-not-list", _entity_with(_draft_fb(Files="x")), FB03_SHAPE),
        ("links-not-list", _entity_with(_draft_fb(Links={})), FB03_SHAPE),
        ("rich-feedback-not-object", _entity_with(_draft_fb(Feedback="text")), FB03_SHAPE),
        ("rich-text-not-string", _entity_with(_draft_fb(Feedback={"Text": 5, "Html": ""})), FB03_SHAPE),
        ("rich-html-not-string", _entity_with(_draft_fb(Feedback={"Text": "", "Html": ["x"]})), FB03_SHAPE),
        ("rich-both-not-string", _entity_with(_draft_fb(Feedback={"Text": None, "Html": ["x"]})), FB03_SHAPE),
    ]
    for label, payload, message in refusals:
        _check(
            label,
            lambda label=label, payload=payload, message=message: _run_refusal(
                label,
                message=message,
                submissions_payload=payload,
                replace_draft=True,
            ),
        )

    # Folder-level refusals and unreadable records stop before the submissions GET.
    _check(
        "group-folder-with-user-shaped-record",
        lambda: _run_refusal(
            "group-folder-with-user-shaped-record",
            message=FB03_GROUP_FOLDER,
            folder_payload={**_folder(), "GroupTypeId": 77},
            submissions_payload=[_base_entity()],
            replace_draft=True,
            expected_submissions=False,
        ),
    )
    _check(
        "group-folder-string-id",
        lambda: _run_refusal(
            "group-folder-string-id",
            message=FB03_GROUP_FOLDER,
            folder_payload={**_folder(), "GroupTypeId": "group"},
            submissions_payload=[_base_entity()],
            replace_draft=True,
            expected_submissions=False,
        ),
    )
    _check(
        "folder-not-object",
        lambda: _run_refusal(
            "folder-not-object",
            message=FB03_UNREADABLE_ASSIGNMENT,
            folder_payload=["not", "a", "folder"],
            replace_draft=True,
            expected_submissions=False,
        ),
    )
    _check(
        "folder-scalar",
        lambda: _run_refusal(
            "folder-scalar",
            message=FB03_UNREADABLE_ASSIGNMENT,
            folder_payload=5,
            replace_draft=True,
            expected_submissions=False,
        ),
    )
    _check(
        "folder-malformed-json",
        lambda: _run_refusal(
            "folder-malformed-json",
            message=FB03_UNREADABLE_RECORD,
            folder_raw=True,
            replace_draft=True,
            expected_submissions=False,
        ),
    )
    _check(
        "submissions-malformed-json",
        lambda: _run_refusal(
            "submissions-malformed-json",
            message=FB03_UNREADABLE_RECORD,
            submissions_raw=True,
            replace_draft=True,
        ),
    )

    # Permission and identity failures stay fixed, hidden bodies never print, no writes.
    for label, status, message, folder_side in (
        ("folder-http-403", 403, FB03_403, True),
        ("folder-http-404", 404, FB03_404, True),
        ("submissions-http-403", 403, FB03_403, False),
        ("submissions-http-404", 404, FB03_404, False),
    ):
        _check(
            label,
            lambda label=label, status=status, message=message, folder_side=folder_side: (
                _run_refusal(
                    label,
                    message=message,
                    folder_status=status if folder_side else None,
                    submissions_status=None if folder_side else status,
                    replace_draft=True,
                    expected_submissions=not folder_side,
                )
            ),
        )

    # Representative human-mode refusals use the plain message on stderr and no stdout.
    _check(
        "human-published-refusal",
        lambda: _run_refusal(
            "human-published-refusal",
            message=FB03_PUBLISHED,
            submissions_payload=[_entity_with(_draft_fb(), Status=3)],
            replace_draft=True,
            json_mode=False,
        ),
    )
    _check(
        "human-group-folder-refusal",
        lambda: _run_refusal(
            "human-group-folder-refusal",
            message=FB03_GROUP_FOLDER,
            folder_payload={**_folder(), "GroupTypeId": 77},
            submissions_payload=[_base_entity()],
            replace_draft=True,
            json_mode=False,
            expected_submissions=False,
        ),
    )
    _check(
        "human-folder-403-refusal",
        lambda: _run_refusal(
            "human-folder-403-refusal",
            message=FB03_403,
            folder_status=403,
            replace_draft=True,
            json_mode=False,
            expected_submissions=False,
        ),
    )

    assert_no_secrets_in_config(tc, secrets)
    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("FB-03 failed: " + " | ".join(failures))
    return {"scenarios": counter}


# ---------------------------------------------------------------------------
# FB-04 — draft feedback confirmation and re-preflight
# ---------------------------------------------------------------------------

FB04_COURSE = 12
FB04_FOLDER = 34
FB04_USER = 56
FB04_COMMENT = "Synthetic FB04_COMMENT_CANARY confirmation probe."
FB04_VISIBILITY = "draft: not published, not visible to the learner, no score"
FB04_HOST = "lighthouse.manipal.edu"
FB04_ROOT = "/d2l/api/le/1.93"
FB04_FOLDER_PATH = f"{FB04_ROOT}/{FB04_COURSE}/dropbox/folders/{FB04_FOLDER}"
FB04_SUBMISSIONS_PATH = f"{FB04_FOLDER_PATH}/submissions/user/{FB04_USER}"
FB04_HIDDEN = "FB04_HIDDEN_RESPONSE_NEVER_PRINT"
FB04_CANCEL = "Feedback cancelled. Use --yes for non-interactive saving."
FB04_PROMPT_CANCEL = "Feedback cancelled."
FB04_CHANGED = (
    "The feedback changed while you were confirming. Nothing was sent; run the command again."
)
FB04_PUBLISHED = (
    "Feedback for this submission is already published; it is never turned back into a draft. "
    "Nothing was sent."
)
FB04_REPLACE = (
    "This submission already has a draft comment. Pass --replace-draft to replace it. Nothing was sent."
)
FB04_GROUP = "This is a group assignment; group feedback is not supported. Nothing was sent."


@case(
    "FB-04-assignment-feedback-confirmation-repreflight",
    "draft feedback interactive confirmation, cancellation, destination/visibility prompt and post-prompt re-preflight refusal without writes",
    "FB-04",
)
def fb_04_assignment_feedback_confirmation_repreflight(tc: Any) -> dict[str, Any]:
    _, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []
    files = tc.root / "fb04-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    comment = files / "comment.txt"
    comment.write_bytes(FB04_COMMENT.encode("utf-8"))
    comment.chmod(0o600)
    counter = 0

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _folder(**overrides: Any) -> dict[str, Any]:
        value: dict[str, Any] = {
            "Id": FB04_FOLDER,
            "Name": "Synthetic assignment",
            "GroupTypeId": None,
        }
        value.update(overrides)
        return value

    def _base_entity() -> dict[str, Any]:
        return {
            "Entity": {
                "EntityId": FB04_USER,
                "EntityType": "User",
                "DisplayName": "Synthetic Learner",
            },
            "Status": 1,
            "Feedback": None,
            "Submissions": [
                {
                    "Id": 901,
                    "SubmittedBy": {"Id": str(FB04_USER), "DisplayName": "Synthetic Learner"},
                    "Files": [],
                }
            ],
        }

    def _entity_with(feedback: Any = None, **overrides: Any) -> dict[str, Any]:
        entity = _base_entity()
        entity["Feedback"] = feedback
        entity.update(overrides)
        return entity

    def _draft_fb(content: str = "Older synthetic draft", **overrides: Any) -> dict[str, Any]:
        out: dict[str, Any] = {
            "Score": None,
            "Feedback": {"Text": content, "Html": None},
            "RubricAssessments": [],
            "IsGraded": False,
            "Files": [],
            "Links": [],
            "GradedSymbol": None,
        }
        out.update(overrides)
        return out

    def _question(replacing: bool) -> str:
        suffix = ", replacing the existing draft comment" if replacing else ""
        return (
            "Save DRAFT feedback (not published, not visible to the learner, no score) "
            f"for user {FB04_USER} in assignment {FB04_FOLDER}, course {FB04_COURSE} on "
            f"{FB04_HOST}{suffix}?"
        )

    def _argv(
        *,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
    ) -> list[str]:
        argv = [
            *_base(),
            str(FB04_COURSE),
            str(FB04_FOLDER),
            str(FB04_USER),
            "--file",
            str(comment),
        ]
        if replace_draft:
            argv.append("--replace-draft")
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if json_mode:
            argv.append("--json")
        return argv

    def _install(
        *,
        folder: Any = None,
        folder_later: Any = None,
        initial: Any = None,
        later: Any = None,
    ) -> None:
        folder_value = _folder() if folder is None else folder
        first_value = [_base_entity()] if initial is None else initial
        state = {"folder": 0, "submissions": 0}

        def folder_route(_request: Any) -> Any:
            index = state["folder"]
            state["folder"] = index + 1
            payload = folder_value if index == 0 or folder_later is None else folder_later
            return json_reply(payload)

        def submissions_route(_request: Any) -> Any:
            index = state["submissions"]
            state["submissions"] = index + 1
            payload = first_value if index == 0 or later is None else later
            return json_reply(payload)

        install_routes(
            tc,
            {
                ("GET", CSRF_HOME): lambda _request: _csrf_homepage(),
                ("GET", FB04_FOLDER_PATH): folder_route,
                ("GET", FB04_SUBMISSIONS_PATH): submissions_route,
            },
        )

    def _details() -> dict[str, Any]:
        return {
            "course_id": FB04_COURSE,
            "folder_id": FB04_FOLDER,
            "user_id": FB04_USER,
            "data": None,
        }

    def _no_leak(result: Any, label: str, *, extra: tuple[str, ...] = ()) -> None:
        assert_no_secrets_in_result(result, secrets, label)
        output = result.stdout + result.stderr
        for marker in (
            "FB04_COMMENT_CANARY",
            FB04_COMMENT,
            FB04_HIDDEN,
            str(comment),
            CSRF_TOKEN,
            *extra,
        ):
            if marker in output:
                raise AssertionError(f"{label}: output leaked {marker!r}: {output[:400]!r}")

    def _assert_paths(result: Any, label: str, paths: list[str]) -> None:
        seen = [(request.method, request.path) for request in result.requests]
        expected = [("GET", path) for path in paths]
        if seen != expected:
            raise AssertionError(f"{label}: unexpected fixture requests: {seen!r} != {expected!r}")
        if any(method != "GET" for method, _path in seen):
            raise AssertionError(f"{label}: confirmation path issued a write: {seen!r}")

    def _run_regular(
        label: str,
        *,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
        folder: Any = None,
        folder_later: Any = None,
        initial: Any = None,
        later: Any = None,
    ) -> Any:
        nonlocal counter
        counter += 1
        _install(folder=folder, folder_later=folder_later, initial=initial, later=later)
        result = tc.run(
            _argv(
                replace_draft=replace_draft,
                yes=yes,
                dry_run=dry_run,
                json_mode=json_mode,
            )
        )
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")
        _no_leak(result, label)
        return result

    def _run_tty(
        label: str,
        *,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
        folder: Any = None,
        folder_later: Any = None,
        initial: Any = None,
        later: Any = None,
        actions: tuple[Any, ...] | list[Any] = (),
    ) -> Any:
        nonlocal counter
        counter += 1
        _install(folder=folder, folder_later=folder_later, initial=initial, later=later)
        result = run_scripted_tty(
            tc,
            _argv(
                replace_draft=replace_draft,
                yes=yes,
                dry_run=dry_run,
                json_mode=json_mode,
            ),
            actions=list(actions),
            timeout=15.0,
        )
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")
        _no_leak(result, label)
        return result

    def _assert_regular_cancel(result: Any, label: str) -> None:
        _assert_plain_failure(
            tc,
            result,
            label,
            FB04_CANCEL,
            native_code="cancelled",
            native_details={"cancelled": True},
            reference_doc={"cancelled": True},
        )

    def _assert_regular_refusal(result: Any, label: str, message: str) -> None:
        details = _details()
        _assert_plain_failure(
            tc,
            result,
            label,
            message,
            native_code="refused",
            native_details=details,
            reference_doc={**details, "error": message},
        )

    def _assert_regular_human_refusal(result: Any, label: str, message: str) -> None:
        expect_exit(result, 1, label)
        if result.stdout != "":
            raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:300]!r}")
        actual = canonical_message(stderr_error_line(result))
        if actual != canonical_message(message):
            raise AssertionError(
                f"{label}: stderr message mismatch: {actual!r} != {message!r}"
            )

    def _assert_tty_failure(
        result: Any,
        label: str,
        message: str,
        prompt: str,
        *,
        native_code: str,
        native_details: Any,
        reference_doc: Any,
    ) -> None:
        expect_exit(result, 1, label)
        doc = _parse_interactive_json(tc, result, label)
        if tc.is_native:
            expected: dict[str, Any] = {
                "ok": False,
                "error": {"code": native_code, "message": message},
            }
            if native_details is not None:
                expected["details"] = native_details
            if doc != expected:
                raise AssertionError(
                    f"{label}: native failure document mismatch: {doc!r} != {expected!r}"
                )
        else:
            if doc != reference_doc:
                raise AssertionError(
                    f"{label}: reference document mismatch: {doc!r} != {reference_doc!r}"
                )
        if prompt in result.stdout:
            raise AssertionError(f"{label}: prompt leaked to stdout")
        expected_stderr = f"{prompt}{' ' if tc.is_native else ''}{message}\n"
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )

    def _assert_tty_human_cancel(result: Any, label: str, prompt: str) -> None:
        expect_exit(result, 1, label)
        if tc.is_native:
            if result.stdout != "":
                raise AssertionError(
                    f"{label}: native human cancel must keep stdout empty, got {result.stdout[:300]!r}"
                )
            expected_stderr = f"{prompt} {FB04_PROMPT_CANCEL}\n"
        else:
            if result.stdout != " ":
                raise AssertionError(
                    f"{label}: reference cancellation must have only Click's prompt space on "
                    f"stdout, got {result.stdout[:300]!r}"
                )
            expected_stderr = f"{prompt}{FB04_PROMPT_CANCEL}\n"
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _noninteractive_cancel(replace: bool) -> None:
        label = "non-TTY-without-yes-replace" if replace else "non-TTY-without-yes"
        result = _run_regular(label, replace_draft=replace)
        _assert_regular_cancel(result, label)
        if result.requests:
            raise AssertionError(f"{label}: cancel contacted fixture: {len(result.requests)} requests")

    def _dry_run_tty_no_prompt() -> None:
        label = "tty-dry-run-no-confirmation"
        result = _run_tty(label, dry_run=True, json_mode=True)
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:300]!r}")
        data = parse_success(tc, result, label)
        expected = {
            "course_id": FB04_COURSE,
            "folder_id": FB04_FOLDER,
            "user_id": FB04_USER,
            "host": FB04_HOST,
            "dry_run": True,
            "operation": "save-draft-feedback",
            "visibility": FB04_VISIBILITY,
            "replaces_draft": False,
            "feedback_characters": len(FB04_COMMENT),
        }
        if data != expected:
            raise AssertionError(f"{label}: dry-run document mismatch: {data!r} != {expected!r}")
        _assert_paths(result, label, [FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _decline_fresh(json_mode: bool) -> None:
        label = f"tty-decline-fresh-{'json' if json_mode else 'human'}"
        replacing = False
        prompt = f"{_question(replacing)} [y/N]:"
        result = _run_tty(
            label,
            json_mode=json_mode,
            actions=[TtyAction("Save DRAFT feedback", "n\n", stream="stderr")],
        )
        if json_mode:
            _assert_tty_failure(
                result,
                label,
                FB04_PROMPT_CANCEL,
                prompt,
                native_code="cancelled",
                native_details={"cancelled": True},
                reference_doc={"cancelled": True},
            )
        else:
            _assert_tty_human_cancel(result, label, prompt)
        if "replacing the existing draft comment" in result.stderr:
            raise AssertionError(f"{label}: fresh prompt unexpectedly mentioned replacement")
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _decline_empty_default() -> None:
        label = "tty-decline-empty-default"
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            actions=[TtyAction("Save DRAFT feedback", "\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_PROMPT_CANCEL,
            prompt,
            native_code="cancelled",
            native_details={"cancelled": True},
            reference_doc={"cancelled": True},
        )
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _decline_existing_replace() -> None:
        label = "tty-decline-existing-replace"
        initial = [_entity_with(_draft_fb(), Status=2)]
        prompt = f"{_question(True)} [y/N]:"
        result = _run_tty(
            label,
            replace_draft=True,
            initial=initial,
            actions=[TtyAction("Save DRAFT feedback", "n\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_PROMPT_CANCEL,
            prompt,
            native_code="cancelled",
            native_details={"cancelled": True},
            reference_doc={"cancelled": True},
        )
        if ", replacing the existing draft comment?" not in result.stderr:
            raise AssertionError(
                f"{label}: prompt did not identify the replaced draft: {result.stderr[:500]!r}"
            )
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _interrupt(proc: Any) -> None:
        time.sleep(0.25)
        os.kill(proc.pid, 2)

    def _ctrl_c_at_prompt() -> None:
        label = "tty-ctrl-c-at-prompt"
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            actions=[TtyAction("Save DRAFT feedback", _interrupt, stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_PROMPT_CANCEL,
            prompt,
            native_code="cancelled",
            native_details={"cancelled": True},
            reference_doc={"cancelled": True},
        )
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _accept_changed_existing_fingerprint() -> None:
        label = "tty-accept-changed-existing-fingerprint"
        first = [_entity_with(_draft_fb("Older synthetic draft"), Status=2)]
        later = [_entity_with(_draft_fb("Another assessor's synthetic draft"), Status=2)]
        prompt = f"{_question(True)} [y/N]:"
        result = _run_tty(
            label,
            replace_draft=True,
            initial=first,
            later=later,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_CHANGED,
            prompt,
            native_code="refused",
            native_details=_details(),
            reference_doc={**_details(), "error": FB04_CHANGED},
        )
        if "Another assessor" in result.stdout + result.stderr:
            raise AssertionError(f"{label}: changed draft text leaked")
        _assert_paths(
            result,
            label,
            [
                CSRF_HOME,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
            ],
        )

    def _accept_changed_fresh_to_draft() -> None:
        label = "tty-accept-changed-fresh-to-draft"
        later = [_entity_with(_draft_fb("Another assessor's synthetic draft"), Status=2)]
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            replace_draft=True,
            later=later,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_CHANGED,
            prompt,
            native_code="refused",
            native_details=_details(),
            reference_doc={**_details(), "error": FB04_CHANGED},
        )
        if "Another assessor" in result.stdout + result.stderr:
            raise AssertionError(f"{label}: changed draft text leaked")
        _assert_paths(
            result,
            label,
            [
                CSRF_HOME,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
            ],
        )

    def _accept_second_preflight_graded() -> None:
        label = "tty-accept-second-preflight-graded"
        later = [_entity_with(_draft_fb(IsGraded=True), Status=1)]
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            later=later,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_PUBLISHED,
            prompt,
            native_code="refused",
            native_details=_details(),
            reference_doc={**_details(), "error": FB04_PUBLISHED},
        )
        _assert_paths(
            result,
            label,
            [
                CSRF_HOME,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
            ],
        )

    def _accept_second_preflight_draft_added() -> None:
        label = "tty-accept-second-preflight-draft-added"
        later = [_entity_with(_draft_fb(), Status=2)]
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            later=later,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_REPLACE,
            prompt,
            native_code="refused",
            native_details=_details(),
            reference_doc={**_details(), "error": FB04_REPLACE},
        )
        _assert_paths(
            result,
            label,
            [
                CSRF_HOME,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
                FB04_FOLDER_PATH,
                FB04_SUBMISSIONS_PATH,
            ],
        )

    def _accept_second_preflight_group_folder() -> None:
        label = "tty-accept-second-preflight-group-folder"
        prompt = f"{_question(False)} [y/N]:"
        result = _run_tty(
            label,
            folder_later=_folder(GroupTypeId=77),
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_tty_failure(
            result,
            label,
            FB04_GROUP,
            prompt,
            native_code="refused",
            native_details=_details(),
            reference_doc={**_details(), "error": FB04_GROUP},
        )
        _assert_paths(
            result,
            label,
            [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH, FB04_FOLDER_PATH],
        )

    def _yes_preflight_published() -> None:
        label = "yes-preflight-refusal-published"
        result = _run_regular(
            label,
            yes=True,
            initial=[_entity_with(_draft_fb(), Status=3)],
        )
        _assert_regular_refusal(result, label, FB04_PUBLISHED)
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _yes_preflight_existing_no_replace() -> None:
        label = "yes-preflight-refusal-existing-draft"
        result = _run_regular(
            label,
            yes=True,
            initial=[_entity_with(_draft_fb(), Status=2)],
        )
        _assert_regular_refusal(result, label, FB04_REPLACE)
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    def _yes_preflight_group_folder() -> None:
        label = "yes-preflight-refusal-group-folder"
        result = _run_regular(
            label,
            yes=True,
            folder=_folder(GroupTypeId=77),
            initial=[_base_entity()],
        )
        _assert_regular_refusal(result, label, FB04_GROUP)
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH])

    def _yes_preflight_human_published() -> None:
        label = "yes-preflight-human-refusal-published"
        result = _run_regular(
            label,
            yes=True,
            json_mode=False,
            initial=[_entity_with(_draft_fb(), Status=3)],
        )
        _assert_regular_human_refusal(result, label, FB04_PUBLISHED)
        _assert_paths(result, label, [CSRF_HOME, FB04_FOLDER_PATH, FB04_SUBMISSIONS_PATH])

    _check("non-TTY-without-yes", lambda: _noninteractive_cancel(False))
    _check("non-TTY-without-yes-replace", lambda: _noninteractive_cancel(True))
    _check("tty-dry-run-no-confirmation", _dry_run_tty_no_prompt)
    _check("tty-decline-fresh-json", lambda: _decline_fresh(True))
    _check("tty-decline-fresh-human", lambda: _decline_fresh(False))
    _check("tty-decline-empty-default", _decline_empty_default)
    _check("tty-decline-existing-replace", _decline_existing_replace)
    _check("tty-ctrl-c-at-prompt", _ctrl_c_at_prompt)
    _check("tty-accept-changed-existing-fingerprint", _accept_changed_existing_fingerprint)
    _check("tty-accept-changed-fresh-to-draft", _accept_changed_fresh_to_draft)
    _check("tty-accept-second-preflight-graded", _accept_second_preflight_graded)
    _check("tty-accept-second-preflight-draft-added", _accept_second_preflight_draft_added)
    _check("tty-accept-second-preflight-group-folder", _accept_second_preflight_group_folder)
    _check("yes-preflight-refusal-published", _yes_preflight_published)
    _check("yes-preflight-refusal-existing-draft", _yes_preflight_existing_no_replace)
    _check("yes-preflight-refusal-group-folder", _yes_preflight_group_folder)
    _check("yes-preflight-human-refusal-published", _yes_preflight_human_published)

    assert_no_secrets_in_config(tc, secrets)
    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("FB-04 failed: " + " | ".join(failures))
    return {"scenarios": counter}


# ---------------------------------------------------------------------------
# FB-05 — draft feedback save, readback and outcome classification
# ---------------------------------------------------------------------------

FB05_COURSE = 12
FB05_FOLDER = 34
FB05_USER = 56
FB05_COMMENT = "Synthetic FB05_COMMENT_CANARY note: a&b < c.\nSecond line."
FB05_REPLACED = "Synthetic FB05_REPLACED_CANARY replacement note."
FB05_VISIBILITY = "draft: not published, not visible to the learner, no score"
FB05_HOST = "lighthouse.manipal.edu"
FB05_ROOT = "/d2l/api/le/1.93"
FB05_FOLDER_PATH = f"{FB05_ROOT}/{FB05_COURSE}/dropbox/folders/{FB05_FOLDER}"
FB05_SUBMISSIONS_PATH = f"{FB05_FOLDER_PATH}/submissions/user/{FB05_USER}"
FB05_FEEDBACK_PATH = f"{FB05_FOLDER_PATH}/feedback/user/{FB05_USER}"
FB05_HIDDEN = "FB05_HIDDEN_RESPONSE_NEVER_PRINT"
FB05_EMPTY = "The feedback file is empty."
FB05_PROMPT_CANCELLED = "Feedback cancelled."
FB05_WRITE_UNKNOWN = "Write outcome unknown. Inspect the assessment before retrying."
FB05_UNVERIFIED = (
    "Feedback outcome unknown: it may have been saved, but it could not be verified as a draft. "
    "Inspect it in Brightspace before retrying."
)
FB05_APPEARS_PUBLISHED = (
    "Feedback outcome unknown: the readback shows this feedback as published, graded or scored, "
    "so the learner may see it. Check it in Brightspace now; do not retry."
)
FB05_CSRF_NETWORK = "Network error. Check your connection and try again."
FB05_PREFLIGHT_PATHS = [
    ("GET", CSRF_HOME),
    ("GET", FB05_FOLDER_PATH),
    ("GET", FB05_SUBMISSIONS_PATH),
]
FB05_POST_PATH = [("POST", FB05_FEEDBACK_PATH)]
FB05_READBACK_PATHS = [
    ("GET", FB05_FEEDBACK_PATH),
    ("GET", FB05_SUBMISSIONS_PATH),
]
FB05_INTERACTIVE_PREFLIGHT_PATHS = [
    ("GET", CSRF_HOME),
    ("GET", FB05_FOLDER_PATH),
    ("GET", FB05_SUBMISSIONS_PATH),
    ("GET", FB05_FOLDER_PATH),
    ("GET", FB05_SUBMISSIONS_PATH),
]


def _fb05_html(text: str) -> str:
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    escaped = escaped.replace('"', "&quot;").replace("'", "&#x27;").replace("\n", "<br />")
    return f"<p>{escaped}</p>"


@case(
    "FB-05-assignment-feedback-save-readback",
    "draft feedback single CSRF-protected POST, documented success and refusals, unknown outcomes, readback verification and comment secrecy",
    "FB-05",
)
def fb_05_assignment_feedback_save_readback(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []
    files = tc.root / "fb05-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    comment = files / "comment.txt"
    comment.write_bytes(FB05_COMMENT.encode("utf-8"))
    comment.chmod(0o600)
    counter = 0

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _folder(**overrides: Any) -> dict[str, Any]:
        value: dict[str, Any] = {
            "Id": FB05_FOLDER,
            "Name": "Synthetic assignment",
            "GroupTypeId": None,
        }
        value.update(overrides)
        return value

    def _base_entity() -> dict[str, Any]:
        return {
            "Entity": {
                "EntityId": FB05_USER,
                "EntityType": "User",
                "DisplayName": "Synthetic Learner",
            },
            "Status": 1,
            "Feedback": None,
            "Submissions": [
                {
                    "Id": 901,
                    "SubmittedBy": {"Id": str(FB05_USER), "DisplayName": "Synthetic Learner"},
                    "Files": [],
                }
            ],
        }

    def _entity_with(feedback: Any = None, **overrides: Any) -> dict[str, Any]:
        entity = _base_entity()
        entity["Feedback"] = feedback
        entity.update(overrides)
        return entity

    def _draft_feedback(
        content: str = FB05_COMMENT,
        *,
        rich: Any = None,
        **overrides: Any,
    ) -> dict[str, Any]:
        feedback_value: dict[str, Any] = {
            "Score": None,
            "Feedback": (
                {"Text": content, "Html": _fb05_html(content)}
                if rich is None
                else rich
            ),
            "RubricAssessments": [],
            "IsGraded": False,
            "Files": [],
            "Links": [],
            "GradedSymbol": None,
        }
        feedback_value.update(overrides)
        return feedback_value

    def _argv(
        *,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
    ) -> list[str]:
        argv = [
            *_base(),
            str(FB05_COURSE),
            str(FB05_FOLDER),
            str(FB05_USER),
            "--file",
            str(comment),
        ]
        if replace_draft:
            argv.append("--replace-draft")
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if json_mode:
            argv.append("--json")
        return argv

    def _install(
        *,
        home: Any = None,
        folder: Any = None,
        initial: Any = None,
        post_reply: Any = None,
        post_override: Any = None,
        feedback_value: Any = None,
        feedback_reply: Any = None,
        readback_entity: Any = None,
        readback_reply: Any = None,
    ) -> None:
        folder_value = _folder() if folder is None else folder
        first_value = [_base_entity()] if initial is None else initial
        state = {"posted": False}

        def home_route(_request: Any) -> Any:
            return _csrf_homepage() if home is None else home

        def folder_route(_request: Any) -> Any:
            return json_reply(folder_value)

        def submissions_route(_request: Any) -> Any:
            if state["posted"]:
                if readback_reply is not None:
                    return readback_reply
                saved = _entity_with(
                    _draft_feedback(FB05_COMMENT) if feedback_value is None else feedback_value,
                    Status=2,
                )
                if readback_entity is not None:
                    return json_reply(readback_entity)
                return json_reply([saved])
            return json_reply(first_value)

        def post_route(request: Any) -> Any:
            state["posted"] = True
            if post_override is not None:
                return post_override(request)
            if post_reply is not None:
                return post_reply
            return json_reply({"Message": FB05_HIDDEN})

        def feedback_route(_request: Any) -> Any:
            if feedback_reply is not None:
                return feedback_reply
            value = _draft_feedback(FB05_COMMENT) if feedback_value is None else feedback_value
            return json_reply(value)

        install_routes(
            tc,
            {
                ("GET", CSRF_HOME): home_route,
                ("GET", FB05_FOLDER_PATH): folder_route,
                ("GET", FB05_SUBMISSIONS_PATH): submissions_route,
                ("POST", FB05_FEEDBACK_PATH): post_route,
                ("GET", FB05_FEEDBACK_PATH): feedback_route,
            },
        )

    def _details() -> dict[str, Any]:
        return {
            "course_id": FB05_COURSE,
            "folder_id": FB05_FOLDER,
            "user_id": FB05_USER,
            "data": None,
        }

    def _outcome_details(outcome: str) -> dict[str, Any]:
        return {**_details(), "outcome": outcome}

    def _no_leak(result: Any, label: str) -> None:
        assert_no_secrets_in_result(result, secrets, label)
        output = result.stdout + result.stderr
        for marker in (
            "FB05_COMMENT_CANARY",
            FB05_COMMENT,
            "FB05_REPLACED_CANARY",
            FB05_REPLACED,
            "Existing synthetic draft",
            FB05_HIDDEN,
            str(comment),
            CSRF_TOKEN,
        ):
            if marker in output:
                raise AssertionError(f"{label}: output leaked {marker!r}: {output[:400]!r}")

    def _assert_paths(result: Any, label: str, paths: list[tuple[str, str]]) -> None:
        assert_requests(result, paths, label, cookies=cookies)

    def _assert_post(
        result: Any,
        label: str,
        *,
        comment_text: str = FB05_COMMENT,
    ) -> None:
        posts = [request for request in result.requests if request.method == "POST"]
        if len(posts) != 1:
            raise AssertionError(
                f"{label}: expected exactly one POST, got {len(posts)}: "
                f"{[(r.method, r.path) for r in result.requests]!r}"
            )
        post = posts[0]
        if post.path != FB05_FEEDBACK_PATH:
            raise AssertionError(f"{label}: POST path mismatch: {post.path!r}")
        request_headers = getattr(post, "headers", {})
        content_type = request_headers.get("content-type", "")
        if content_type != "application/json":
            raise AssertionError(f"{label}: unexpected POST Content-Type {content_type!r}")
        csrf_header = request_headers.get("x-csrf-token", "")
        if csrf_header != CSRF_TOKEN:
            raise AssertionError(
                f"{label}: POST carried wrong/missing X-Csrf-Token header: {csrf_header!r}"
            )
        content_length = request_headers.get("content-length", "")
        if content_length != str(len(post.body)):
            raise AssertionError(
                f"{label}: POST Content-Length {content_length!r} != body length {len(post.body)}"
            )
        try:
            body = json.loads(post.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AssertionError(f"{label}: POST body is not JSON: {exc}") from None
        expected = {
            "Score": None,
            "Feedback": {"Text": comment_text, "Html": _fb05_html(comment_text)},
            "RubricAssessments": [],
            "IsGraded": False,
            "GradedSymbol": None,
        }
        if body != expected:
            raise AssertionError(f"{label}: feedback payload mismatch: {body!r} != {expected!r}")
        if list(body) != list(expected):
            raise AssertionError(
                f"{label}: feedback payload key order mismatch: {list(body)!r}"
            )
        rich = body.get("Feedback")
        if not isinstance(rich, dict) or list(rich) != ["Text", "Html"]:
            raise AssertionError(f"{label}: rich text key order mismatch: {rich!r}")

    def _run(
        label: str,
        *,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
        comment_text: str = FB05_COMMENT,
        home: Any = None,
        folder: Any = None,
        initial: Any = None,
        post_reply: Any = None,
        post_override: Any = None,
        feedback_value: Any = None,
        feedback_reply: Any = None,
        readback_entity: Any = None,
        readback_reply: Any = None,
        mute: bool = False,
    ) -> Any:
        nonlocal counter
        counter += 1
        comment.write_bytes(comment_text.encode("utf-8"))
        comment.chmod(0o600)
        _install(
            home=home,
            folder=folder,
            initial=initial,
            post_reply=post_reply,
            post_override=post_override,
            feedback_value=feedback_value,
            feedback_reply=feedback_reply,
            readback_entity=readback_entity,
            readback_reply=readback_reply,
        )
        argv = _argv(
            replace_draft=replace_draft,
            yes=yes,
            dry_run=dry_run,
            json_mode=json_mode,
        )
        if mute:
            with mute_fixture_errors(tc.fixture):
                result = tc.run(argv)
        else:
            result = tc.run(argv)
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")
        _no_leak(result, label)
        return result

    def _run_tty(
        label: str,
        *,
        replace_draft: bool = False,
        yes: bool = False,
        json_mode: bool = True,
        comment_text: str = FB05_COMMENT,
        home: Any = None,
        folder: Any = None,
        initial: Any = None,
        post_reply: Any = None,
        post_override: Any = None,
        feedback_value: Any = None,
        feedback_reply: Any = None,
        readback_entity: Any = None,
        readback_reply: Any = None,
        actions: list[Any] | tuple[Any, ...] = (),
        mute: bool = False,
        literal_control_chars: bool = False,
    ) -> Any:
        nonlocal counter
        counter += 1
        comment.write_bytes(comment_text.encode("utf-8"))
        comment.chmod(0o600)
        _install(
            home=home,
            folder=folder,
            initial=initial,
            post_reply=post_reply,
            post_override=post_override,
            feedback_value=feedback_value,
            feedback_reply=feedback_reply,
            readback_entity=readback_entity,
            readback_reply=readback_reply,
        )
        argv = _argv(replace_draft=replace_draft, yes=yes, json_mode=json_mode)
        if mute:
            with mute_fixture_errors(tc.fixture):
                result = run_scripted_tty(
                    tc,
                    argv,
                    actions=list(actions),
                    timeout=15.0,
                    literal_control_chars=literal_control_chars,
                )
                # The synthetic POST handler may still be replying after a reference interrupt.
                time.sleep(0.4)
        else:
            result = run_scripted_tty(
                tc,
                argv,
                actions=list(actions),
                timeout=15.0,
                literal_control_chars=literal_control_chars,
            )
        if tree_state(tc.config) != config_before:
            raise AssertionError(f"{label}: config tree changed")
        _no_leak(result, label)
        return result

    def _question() -> str:
        return (
            "Save DRAFT feedback (not published, not visible to the learner, no score) "
            f"for user {FB05_USER} in assignment {FB05_FOLDER}, course {FB05_COURSE} on "
            f"{FB05_HOST}?"
        )

    def _expected_success(
        replaces_draft: bool,
        *,
        comment_text: str = FB05_COMMENT,
    ) -> dict[str, Any]:
        return {
            "course_id": FB05_COURSE,
            "folder_id": FB05_FOLDER,
            "user_id": FB05_USER,
            "host": FB05_HOST,
            "visibility": FB05_VISIBILITY,
            "replaces_draft": replaces_draft,
            "feedback_characters": len(comment_text),
            "outcome": "saved-draft",
            "is_graded": False,
        }

    def _assert_success(
        result: Any,
        label: str,
        replaces_draft: bool,
        *,
        json_mode: bool = True,
        interactive: bool = False,
        comment_text: str = FB05_COMMENT,
    ) -> None:
        expect_exit(result, 0, label)
        if interactive:
            prompt = _question()
            prompt_prefix = f"{prompt} [y/N]:"
            _assert_interactive_json_stdout(tc, result, label)
            if prompt in result.stdout or "[y/N]" in result.stdout:
                raise AssertionError(f"{label}: prompt leaked to stdout")
            expected_stderr = f"{prompt_prefix}{' ' if tc.is_native else ''}"
            if result.stderr != expected_stderr:
                raise AssertionError(
                    f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
                )
        elif result.stderr != "":
            raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:400]!r}")
        if json_mode:
            data = parse_success(tc, result, label)
        else:
            try:
                raw_json = result.stdout[1:] if interactive and not tc.is_native else result.stdout
                data = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise AssertionError(
                    f"{label}: human success is not JSON: {exc}: {result.stdout[:400]!r}"
                ) from None
        expected = _expected_success(replaces_draft, comment_text=comment_text)
        if data != expected:
            raise AssertionError(f"{label}: success document mismatch: {data!r} != {expected!r}")

    def _assert_interactive_json_clean(
        result: Any,
        label: str,
        question: str,
        *,
        accepted: bool,
    ) -> None:
        _assert_interactive_json_stdout(tc, result, label)
        if any(ch in result.stdout for ch in "\x1c\x1d\x1e\x1f"):
            raise AssertionError(
                f"{label}: control whitespace leaked into stdout: {result.stdout[:300]!r}"
            )
        if question in result.stdout or "[y/N]" in result.stdout:
            raise AssertionError(
                f"{label}: prompt leaked into stdout: {result.stdout[:300]!r}"
            )
        prefix = f"{question} [y/N]:"
        if result.stderr.count("[y/N]:") != 1:
            raise AssertionError(
                f"{label}: expected exactly one prompt, got: {result.stderr[:500]!r}"
            )
        if "Error: invalid input" in result.stderr:
            raise AssertionError(
                f"{label}: control-whitespace answer was rejected: {result.stderr[:500]!r}"
            )
        if any(ch in result.stderr for ch in "\x1c\x1d\x1e\x1f"):
            raise AssertionError(
                f"{label}: control whitespace leaked into stderr: {result.stderr[:500]!r}"
            )
        expected_stderr = (
            prefix
            + (" " if tc.is_native else "")
            + ("" if accepted else f"{FB05_PROMPT_CANCELLED}\n")
        )
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: interactive stderr mismatch: {result.stderr!r} != {expected_stderr!r}"
            )

    def _assert_tty_control_cancel(result: Any, label: str) -> None:
        expect_exit(result, 1, label)
        doc = _parse_interactive_json(tc, result, label)
        if tc.is_native:
            expected: dict[str, Any] = {
                "ok": False,
                "error": {"code": "cancelled", "message": FB05_PROMPT_CANCELLED},
                "details": {"cancelled": True},
            }
        else:
            expected = {"cancelled": True}
        if doc != expected:
            raise AssertionError(
                f"{label}: cancellation document mismatch: {doc!r} != {expected!r}"
            )

    def _tty_control_whitespace(label: str, answer: str, *, accepted: bool) -> None:
        question = _question()
        controls = "\x1c\x1d\x1e\x1f"
        payload = f"{controls}{answer}{controls[::-1]}\n"
        result = _run_tty(
            label,
            actions=[TtyAction("Save DRAFT feedback", payload, stream="stderr")],
            literal_control_chars=True,
        )
        if accepted:
            _assert_success(result, label, False, interactive=True)
            _assert_post(result, label)
            _assert_paths(
                result,
                label,
                [*FB05_INTERACTIVE_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
            )
        else:
            _assert_tty_control_cancel(result, label)
            _assert_paths(
                result,
                label,
                [
                    ("GET", CSRF_HOME),
                    ("GET", FB05_FOLDER_PATH),
                    ("GET", FB05_SUBMISSIONS_PATH),
                ],
            )
            if any(request.method == "POST" for request in result.requests):
                raise AssertionError(
                    f"{label}: declined control-whitespace answer sent a POST"
                )
        _assert_interactive_json_clean(result, label, question, accepted=accepted)

    def _assert_outcome_failure(
        result: Any,
        label: str,
        message: str,
        outcome: str,
        *,
        paths: list[tuple[str, str]],
    ) -> None:
        _assert_post(result, label)
        code = "refused" if outcome == "refused" else "unknown_outcome"
        _assert_plain_failure(
            tc,
            result,
            label,
            message,
            native_code=code,
            native_details=_outcome_details(outcome),
            reference_doc={**_details(), "error": message, "outcome": outcome},
        )
        _assert_paths(result, label, paths)

    def _assert_human_failure(
        result: Any,
        label: str,
        message: str,
        *,
        paths: list[tuple[str, str]],
    ) -> None:
        _assert_post(result, label)
        expect_exit(result, 1, label)
        if result.stdout != "":
            raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:300]!r}")
        actual = canonical_message(stderr_error_line(result))
        if actual != canonical_message(message):
            raise AssertionError(f"{label}: stderr message mismatch: {actual!r} != {message!r}")
        _assert_paths(result, label, paths)

    def _check(label: str, fn: Any) -> None:
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    def _yes_success_text_crlf() -> None:
        label = "yes-success-text-crlf"
        crlf = FB05_COMMENT.replace("\n", "\r\n")
        rich = {"Text": crlf, "Html": _fb05_html(FB05_COMMENT)}
        saved_feedback = _draft_feedback(FB05_COMMENT, rich=rich)
        result = _run(
            label,
            yes=True,
            feedback_value=saved_feedback,
            readback_entity=[_entity_with(saved_feedback, Status=2)],
        )
        _assert_success(result, label, False)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _yes_success_human() -> None:
        label = "yes-success-human"
        result = _run(label, yes=True, json_mode=False)
        _assert_success(result, label, False, json_mode=False)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _tty_accept_success_json() -> None:
        label = "tty-accept-success-json"
        result = _run_tty(
            label,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_success(result, label, False, interactive=True)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_INTERACTIVE_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _tty_accept_success_human() -> None:
        label = "tty-accept-success-human"
        result = _run_tty(
            label,
            json_mode=False,
            actions=[TtyAction("Save DRAFT feedback", "y\n", stream="stderr")],
        )
        _assert_success(result, label, False, json_mode=False, interactive=True)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_INTERACTIVE_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _yes_success_replace_draft() -> None:
        label = "yes-success-replace-draft"
        existing = _entity_with(
            _draft_feedback("Existing synthetic draft", rich={"Text": "Existing synthetic draft", "Html": None}),
            Status=2,
        )
        result = _run(
            label,
            yes=True,
            replace_draft=True,
            initial=[existing],
        )
        _assert_success(result, label, True)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _yes_success_html_reformat_only() -> None:
        label = "yes-success-html-reformat-only"
        reformatted = (
            "\n<P>\nSynthetic&nbsp;FB05_COMMENT_CANARY&#32;note:&#32;a&#38;b&#32;&#x3C;&#32;c.\n"
            "<BR/>\nSecond&#32;line.\n</P>\r\n"
        )
        saved_feedback = _draft_feedback(FB05_COMMENT, rich={"Text": None, "Html": reformatted})
        result = _run(
            label,
            yes=True,
            feedback_value=saved_feedback,
            readback_entity=[_entity_with(saved_feedback, Status=2)],
        )
        _assert_success(result, label, False)
        _assert_post(result, label)
        _assert_paths(
            result,
            label,
            [*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _yes_success_all_html5_named_entities() -> None:
        label = "yes-success-all-html5-named-entities"
        pairs = sorted(
            (key[:-1], value)
            for key, value in html.entities.html5.items()
            if key.endswith(";") and key != "NewLine;"
        )
        entity_comment = "".join(value for _, value in pairs)
        if "\n" in entity_comment or "\r" in entity_comment:
            raise AssertionError(f"{label}: entity fixture contains a raw line break")
        reformatted = "<p>" + "".join(f"&{name};" for name, _ in pairs) + "</p>"
        saved_feedback = _draft_feedback(
            entity_comment,
            rich={"Text": None, "Html": reformatted},
        )
        result = _run(
            label,
            yes=True,
            comment_text=entity_comment,
            feedback_value=saved_feedback,
            readback_entity=[_entity_with(saved_feedback, Status=2)],
        )
        _assert_success(result, label, False, comment_text=entity_comment)
        _assert_post(result, label, comment_text=entity_comment)
        _assert_paths(
            result,
            label,
            [*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    def _validation_control_whitespace_only() -> None:
        label = "validation-control-whitespace-only"
        result = _run(label, yes=True, comment_text="\x1c\x1d\x1e\x1f")
        _assert_plain_failure(
            tc,
            result,
            label,
            FB05_EMPTY,
            native_code="validation",
            native_details=_details(),
            reference_doc={**_details(), "error": FB05_EMPTY},
        )
        _assert_paths(result, label, [])

    def _dry_run_control_whitespace_draft() -> None:
        label = "dry-run-control-whitespace-draft"
        control_ws = "\x1c\x1d\x1e\x1f"
        existing = _entity_with(
            _draft_feedback(rich={"Text": control_ws, "Html": control_ws}),
            Status=2,
        )
        result = _run(label, dry_run=True, initial=[existing])
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:300]!r}"
            )
        data = parse_success(tc, result, label)
        expected = {
            "course_id": FB05_COURSE,
            "folder_id": FB05_FOLDER,
            "user_id": FB05_USER,
            "host": FB05_HOST,
            "dry_run": True,
            "operation": "save-draft-feedback",
            "visibility": FB05_VISIBILITY,
            "replaces_draft": False,
            "feedback_characters": len(FB05_COMMENT),
        }
        if data != expected:
            raise AssertionError(
                f"{label}: dry-run document mismatch: {data!r} != {expected!r}"
            )
        _assert_paths(
            result,
            label,
            [("GET", FB05_FOLDER_PATH), ("GET", FB05_SUBMISSIONS_PATH)],
        )

    def _csrf_bootstrap_failure() -> None:
        label = "csrf-bootstrap-failure-no-post"
        result = _run(
            label,
            yes=True,
            home=text_reply(
                "<html><body><div>FB05_HIDDEN</div></body></html>",
                content_type="text/html; charset=utf-8",
            ),
        )
        _assert_plain_failure(
            tc,
            result,
            label,
            FB05_CSRF_NETWORK,
            native_code="network",
            native_details=_details(),
            reference_doc={**_details(), "error": FB05_CSRF_NETWORK},
        )
        _assert_paths(result, label, [("GET", CSRF_HOME)])
        if any(request.method == "POST" for request in result.requests):
            raise AssertionError(f"{label}: POST was sent after CSRF bootstrap failed")

    def _post_refused(status: int) -> None:
        label = f"post-refused-{status}"
        result = _run(
            label,
            yes=True,
            post_reply=json_reply({"Message": FB05_HIDDEN}, status=status),
        )
        message = f"Brightspace refused the save (HTTP {status}); the feedback was not saved."
        _assert_outcome_failure(
            result,
            label,
            message,
            "refused",
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH],
        )

    def _post_unknown_status(
        label: str,
        *,
        status: int,
        reply: Any,
        message: str,
    ) -> None:
        result = _run(label, yes=True, post_reply=reply)
        _assert_outcome_failure(
            result,
            label,
            message,
            "unknown",
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH],
        )

    def _post_transport_dropped() -> None:
        label = "post-transport-dropped"

        def _drop(_request: Any) -> Any:
            raise DropConnection("synthetic FB05 dropped POST connection")

        result = _run(label, yes=True, post_override=_drop, mute=True)
        _assert_outcome_failure(
            result,
            label,
            FB05_WRITE_UNKNOWN,
            "unknown",
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH],
        )

    def _post_interrupt_sigint() -> None:
        label = "post-interrupt-sigint"
        flags = {"posted": False, "killed": False}

        def _post_override(_request: Any) -> Any:
            flags["posted"] = True
            deadline = time.monotonic() + 2.0
            while not flags["killed"] and time.monotonic() < deadline:
                time.sleep(0.01)
            time.sleep(0.25)
            return json_reply({"Message": FB05_HIDDEN})

        def _send_sigint(proc: Any) -> None:
            os.kill(proc.pid, 2)
            flags["killed"] = True

        result = _run_tty(
            label,
            yes=True,
            post_override=_post_override,
            actions=[TtyAction(lambda: flags["posted"], _send_sigint)],
            mute=True,
        )
        _assert_outcome_failure(
            result,
            label,
            FB05_UNVERIFIED,
            "unknown",
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH],
        )

    def _readback_feedback_failure(
        label: str,
        *,
        feedback_value: Any = None,
        feedback_reply: Any = None,
        message: str,
        outcome: str = "unknown",
    ) -> None:
        result = _run(
            label,
            yes=True,
            feedback_value=feedback_value,
            feedback_reply=feedback_reply,
        )
        _assert_outcome_failure(
            result,
            label,
            message,
            outcome,
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, ("GET", FB05_FEEDBACK_PATH)],
        )

    def _readback_submissions_failure(
        label: str,
        *,
        readback_entity: Any = None,
        readback_reply: Any = None,
        message: str,
        outcome: str = "unknown",
    ) -> None:
        result = _run(
            label,
            yes=True,
            readback_entity=readback_entity,
            readback_reply=readback_reply,
        )
        _assert_outcome_failure(
            result,
            label,
            message,
            outcome,
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, *FB05_READBACK_PATHS],
        )

    _check("yes-success-text-crlf", _yes_success_text_crlf)
    _check("yes-success-human", _yes_success_human)
    _check("tty-accept-success-json", _tty_accept_success_json)
    _check("tty-accept-success-human", _tty_accept_success_human)
    _check(
        "tty-accept-control-whitespace-y-json",
        lambda: _tty_control_whitespace(
            "tty-accept-control-whitespace-y-json", "Y", accepted=True
        ),
    )
    _check(
        "tty-accept-control-whitespace-yes-json",
        lambda: _tty_control_whitespace(
            "tty-accept-control-whitespace-yes-json", "YeS", accepted=True
        ),
    )
    _check(
        "tty-decline-control-whitespace-n-json",
        lambda: _tty_control_whitespace(
            "tty-decline-control-whitespace-n-json", "N", accepted=False
        ),
    )
    _check(
        "tty-decline-control-whitespace-no-json",
        lambda: _tty_control_whitespace(
            "tty-decline-control-whitespace-no-json", "No", accepted=False
        ),
    )
    _check("yes-success-replace-draft", _yes_success_replace_draft)
    _check("yes-success-html-reformat-only", _yes_success_html_reformat_only)
    _check("yes-success-all-html5-named-entities", _yes_success_all_html5_named_entities)
    _check("validation-control-whitespace-only", _validation_control_whitespace_only)
    _check("dry-run-control-whitespace-draft", _dry_run_control_whitespace_draft)
    _check("csrf-bootstrap-failure-no-post", _csrf_bootstrap_failure)
    for _status in (400, 403, 404):
        _check(f"post-refused-{_status}", lambda status=_status: _post_refused(status))
    _check(
        "post-unknown-401",
        lambda: _post_unknown_status(
            "post-unknown-401",
            status=401,
            reply=json_reply({"Message": FB05_HIDDEN}, status=401),
            message=FB05_WRITE_UNKNOWN,
        ),
    )
    _check(
        "post-unknown-429",
        lambda: _post_unknown_status(
            "post-unknown-429",
            status=429,
            reply=json_reply({"Message": FB05_HIDDEN}, status=429),
            message=FB05_WRITE_UNKNOWN,
        ),
    )
    _check(
        "post-unknown-500",
        lambda: _post_unknown_status(
            "post-unknown-500",
            status=500,
            reply=json_reply({"Message": FB05_HIDDEN}, status=500),
            message=FB05_WRITE_UNKNOWN,
        ),
    )
    _check(
        "post-unknown-redirect-302-login",
        lambda: _post_unknown_status(
            "post-unknown-redirect-302-login",
            status=302,
            reply=json_reply(
                {"Message": FB05_HIDDEN},
                status=302,
                headers={"Location": "/d2l/login"},
            ),
            message=FB05_WRITE_UNKNOWN,
        ),
    )
    for _status, _reply in (
        (201, json_reply({"Message": FB05_HIDDEN}, status=201)),
        (204, text_reply("", status=204)),
        (304, text_reply("", status=304)),
        (409, json_reply({"Message": FB05_HIDDEN}, status=409)),
    ):
        _check(
            f"post-unknown-status-{_status}",
            lambda status=_status, reply=_reply: _post_unknown_status(
                f"post-unknown-status-{status}",
                status=status,
                reply=reply,
                message=FB05_UNVERIFIED,
            ),
        )
    _check("post-transport-dropped", _post_transport_dropped)
    _check("post-interrupt-sigint", _post_interrupt_sigint)
    _check(
        "readback-text-mismatch",
        lambda: _readback_feedback_failure(
            "readback-text-mismatch",
            feedback_value=_draft_feedback(
                FB05_COMMENT,
                rich={"Text": "Different synthetic text", "Html": _fb05_html(FB05_COMMENT)},
            ),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-html-attribute",
        lambda: _readback_feedback_failure(
            "readback-html-attribute",
            feedback_value=_draft_feedback(
                FB05_COMMENT,
                rich={
                    "Text": FB05_COMMENT,
                    "Html": _fb05_html(FB05_COMMENT).replace("<p>", "<p hidden>", 1),
                },
            ),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-html-structure",
        lambda: _readback_feedback_failure(
            "readback-html-structure",
            feedback_value=_draft_feedback(
                FB05_COMMENT,
                rich={"Text": FB05_COMMENT, "Html": "<p><span>hello</span></p>"},
            ),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-html-raw-newline",
        lambda: _readback_feedback_failure(
            "readback-html-raw-newline",
            feedback_value=_draft_feedback(
                FB05_COMMENT,
                rich={
                    "Text": FB05_COMMENT,
                    "Html": _fb05_html(FB05_COMMENT).replace("<br />", "\n"),
                },
            ),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-feedback-graded",
        lambda: _readback_feedback_failure(
            "readback-feedback-graded",
            feedback_value=_draft_feedback(FB05_COMMENT, IsGraded=True),
            message=FB05_APPEARS_PUBLISHED,
        ),
    )
    _check(
        "readback-feedback-scored",
        lambda: _readback_feedback_failure(
            "readback-feedback-scored",
            feedback_value=_draft_feedback(FB05_COMMENT, Score=4),
            message=FB05_APPEARS_PUBLISHED,
        ),
    )
    _check(
        "readback-rich-text-missing",
        lambda: _readback_feedback_failure(
            "readback-rich-text-missing",
            feedback_value={**_draft_feedback(FB05_COMMENT), "Feedback": None},
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-feedback-500",
        lambda: _readback_feedback_failure(
            "readback-feedback-500",
            feedback_reply=json_reply({"Message": FB05_HIDDEN}, status=500),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-submissions-status-published",
        lambda: _readback_submissions_failure(
            "readback-submissions-status-published",
            readback_entity=[_entity_with(_draft_feedback(FB05_COMMENT), Status=3)],
            message=FB05_APPEARS_PUBLISHED,
        ),
    )
    _check(
        "readback-submissions-status-submitted",
        lambda: _readback_submissions_failure(
            "readback-submissions-status-submitted",
            readback_entity=[_entity_with(_draft_feedback(FB05_COMMENT), Status=1)],
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-entity-feedback-graded",
        lambda: _readback_submissions_failure(
            "readback-entity-feedback-graded",
            readback_entity=[_entity_with(_draft_feedback(FB05_COMMENT, IsGraded=True), Status=2)],
            message=FB05_APPEARS_PUBLISHED,
        ),
    )
    _check(
        "readback-entity-feedback-file",
        lambda: _readback_submissions_failure(
            "readback-entity-feedback-file",
            readback_entity=[
                _entity_with(_draft_feedback(FB05_COMMENT, Files=[{"FileId": 1}]), Status=2)
            ],
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-submissions-nonjson",
        lambda: _readback_submissions_failure(
            "readback-submissions-nonjson",
            readback_reply=text_reply(
                "<html>FB05_HIDDEN</html>",
                content_type="text/html; charset=utf-8",
            ),
            message=FB05_UNVERIFIED,
        ),
    )
    _check(
        "readback-submissions-404",
        lambda: _readback_submissions_failure(
            "readback-submissions-404",
            readback_reply=json_reply({"Message": FB05_HIDDEN}, status=404),
            message=FB05_UNVERIFIED,
        ),
    )

    def _human_unknown_failure() -> None:
        label = "yes-human-unknown-readback"
        result = _run(
            label,
            yes=True,
            json_mode=False,
            feedback_value=_draft_feedback(
                FB05_COMMENT,
                rich={"Text": "Different synthetic text", "Html": _fb05_html(FB05_COMMENT)},
            ),
        )
        _assert_human_failure(
            result,
            label,
            FB05_UNVERIFIED,
            paths=[*FB05_PREFLIGHT_PATHS, *FB05_POST_PATH, ("GET", FB05_FEEDBACK_PATH)],
        )

    _check("yes-human-unknown-readback", _human_unknown_failure)

    assert_no_secrets_in_config(tc, secrets)
    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("FB-05 failed: " + " | ".join(failures))
    return {"scenarios": counter}


# ---------------------------------------------------------------------------
# FB-06 — assignment feedback help and new-interface safety contract
# ---------------------------------------------------------------------------

FB06_COURSE = 12
FB06_FOLDER = 34
FB06_USER = 56
FB06_COMMENT = "Synthetic FB06_COMMENT_CANARY note: a&b < c.\nSecond line."
FB06_VISIBILITY = "draft: not published, not visible to the learner, no score"
FB06_ROOT = "/d2l/api/le/1.93"
FB06_FOLDER_PATH = f"{FB06_ROOT}/{FB06_COURSE}/dropbox/folders/{FB06_FOLDER}"
FB06_SUBMISSIONS_PATH = f"{FB06_FOLDER_PATH}/submissions/user/{FB06_USER}"
FB06_FEEDBACK_PATH = f"{FB06_FOLDER_PATH}/feedback/user/{FB06_USER}"
FB06_HIDDEN = "FB06_HIDDEN_RESPONSE_NEVER_PRINT"
FB06_CANCEL = "Feedback cancelled. Use --yes for non-interactive saving."
FB06_GROUP_FOLDER = "This is a group assignment; group feedback is not supported. Nothing was sent."
FB06_WRITE_UNKNOWN = "Write outcome unknown. Inspect the assessment before retrying."
FB06_SESSION = "Session expired. Run: lh auth login"
FB06_OPTION_CANARY = "FB06_OPTION_VALUE_NEVER_PRINT"
FB06_FORBIDDEN = ("--publish", "--score", "--grade", "--save-published", "--allow-real")


@case(
    "FB-06-assignment-feedback-safety-help-contract",
    "draft-only feedback help, role and state isolation, forbidden publish/grade flags, guarded write and refusal/unknown JSON documents",
    "FB-06",
)
def fb_06_assignment_feedback_safety_help_contract(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    config_before = tree_state(tc.config)
    failures: list[str] = []
    counter = 0
    files = tc.root / "fb06-files"
    files.mkdir(mode=0o700, exist_ok=True)
    files.chmod(0o700)
    comment = files / "comment.txt"
    comment.write_bytes(FB06_COMMENT.encode("utf-8"))
    comment.chmod(0o600)

    def _base() -> list[str]:
        if tc.is_native:
            return ["instructor", "assignment", "feedback", "draft"]
        return ["instructor", "assignment-feedback"]

    def _argv(
        *,
        file_path: str | None = None,
        replace_draft: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        json_mode: bool = True,
        extra: tuple[str, ...] = (),
    ) -> list[str]:
        argv = [*_base(), str(FB06_COURSE), str(FB06_FOLDER), str(FB06_USER)]
        if file_path is not None:
            argv.extend(["--file", file_path])
        if replace_draft:
            argv.append("--replace-draft")
        if yes:
            argv.append("--yes")
        if dry_run:
            argv.append("--dry-run")
        if json_mode:
            argv.append("--json")
        argv.extend(extra)
        return argv

    def _run(
        tag: str,
        argv: list[str],
        *,
        extra_env: dict[str, str] | None = None,
    ) -> Any:
        before = tree_state(tc.config)
        result = tc.run(argv, extra_env=extra_env)
        if tree_state(tc.config) != before:
            raise AssertionError(f"{tag}: config tree changed")
        return result

    def _no_leak(result: Any, label: str) -> None:
        assert_no_secrets_in_result(result, secrets, label)
        output = result.stdout + result.stderr
        for marker in (
            "FB06_COMMENT_CANARY",
            FB06_COMMENT,
            "fb06-files",
            str(comment),
            FB06_HIDDEN,
            CSRF_TOKEN,
            "FB06_OLD_",
            "FB06_FOREIGN_",
        ):
            if marker in output:
                raise AssertionError(
                    f"{label}: output leaked {marker!r}: {output[:400]!r}"
                )

    def _assert_help(
        label: str,
        argv: list[str],
        *,
        required: tuple[str, ...],
        forbidden: tuple[str, ...] = FB06_FORBIDDEN,
    ) -> Any:
        result = _run(label, argv)
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:300]!r}"
            )
        if not result.stdout.startswith("Usage:"):
            raise AssertionError(
                f"{label}: help is not human-readable usage text: {result.stdout[:200]!r}"
            )
        for token in required:
            if token not in result.stdout:
                raise AssertionError(f"{label}: help lacks {token!r}")
        for token in forbidden:
            if token in result.stdout:
                raise AssertionError(f"{label}: help unexpectedly lists {token!r}")
        if result.requests:
            raise AssertionError(
                f"{label}: help contacted fixture: {len(result.requests)}"
            )
        _no_leak(result, label)
        return result

    def _assert_usage(
        result: Any,
        label: str,
        *,
        json_mode: bool,
        forbidden: tuple[str, ...] = (),
    ) -> None:
        expect_exit(result, 1 if json_mode else 2, label)
        if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
            raise AssertionError(
                f"{label}: missing sanitized usage diagnostics: {result.stderr[:400]!r}"
            )
        if json_mode:
            doc = parse_json_document(result.stdout)
            expected = (
                {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
                if tc.is_native
                else {"error": USAGE_MESSAGE}
            )
            if doc != expected:
                raise AssertionError(
                    f"{label}: usage document mismatch: {doc!r} != {expected!r}"
                )
        elif result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty human stdout, got {result.stdout[:300]!r}"
            )
        for marker in forbidden:
            if marker in result.stdout or marker in result.stderr:
                raise AssertionError(f"{label}: rejected value leaked: {marker!r}")
        if result.requests:
            raise AssertionError(
                f"{label}: usage error contacted fixture: {len(result.requests)}"
            )
        _no_leak(result, label)

    def _assert_paths(
        result: Any,
        label: str,
        expected: list[tuple[str, str]],
        *,
        with_cookies: bool = False,
    ) -> None:
        if with_cookies:
            assert_requests(result, expected, label, cookies=cookies)
            return
        seen = [(request.method, request.path) for request in result.requests]
        if seen != expected:
            raise AssertionError(
                f"{label}: unexpected fixture requests: {seen!r} != {expected!r}"
            )

    def _folder(group: Any = None) -> dict[str, Any]:
        return {"Id": FB06_FOLDER, "Name": "Synthetic assignment", "GroupTypeId": group}

    def _entity() -> dict[str, Any]:
        return {
            "Entity": {
                "EntityId": FB06_USER,
                "EntityType": "User",
                "DisplayName": "Synthetic Learner",
            },
            "Status": 1,
            "Feedback": None,
            "Submissions": [
                {
                    "Id": 901,
                    "SubmittedBy": {"Id": str(FB06_USER), "DisplayName": "Synthetic Learner"},
                    "Files": [],
                }
            ],
        }

    def _details() -> dict[str, Any]:
        return {
            "course_id": FB06_COURSE,
            "folder_id": FB06_FOLDER,
            "user_id": FB06_USER,
            "data": None,
        }

    def _help_instructor_role() -> None:
        label = "help-instructor-role"
        result = _assert_help(
            label,
            ["instructor", "--help"],
            required=(
                "Instructor assessment workflows and submission records.",
                "instructor",
                "assignment",
            ),
        )
        if tc.is_native:
            normalized = " ".join(result.stdout.split())
            role_sentence = (
                "Choosing this group does not grant an instructor role or impersonate another "
                "user; Lighthouse enforces your role in each course."
            )
            if role_sentence not in normalized:
                raise AssertionError(f"{label}: native instructor help lacks role boundary")
            assignment = _assert_help(
                "help-assignment-group",
                ["instructor", "assignment", "--help"],
                required=(
                    "Usage: lh instructor assignment",
                    "create",
                    "feedback",
                    "submissions",
                ),
            )
            if "feedback" not in assignment.stdout:
                raise AssertionError(f"{label}: assignment help lacks feedback")
            group = _assert_help(
                "help-feedback-group",
                ["instructor", "assignment", "feedback", "--help"],
                required=(
                    "Usage: lh instructor assignment feedback",
                    "Draft-only",
                    "individual assignment folder",
                    "never publishes, grades or scores",
                    "Commands:\n  draft  Save a draft comment on one learner's submission.",
                ),
            )
            if group.stdout.count("Commands:") != 1:
                raise AssertionError(f"{label}: feedback group help lacks single command list")
        else:
            if "assignment-feedback" not in result.stdout:
                raise AssertionError(
                    f"{label}: reference instructor help does not expose assignment-feedback"
                )

    def _help_leaf_draft() -> None:
        label = "help-leaf-draft"
        required = (
            "Usage:",
            "instructor",
            "draft",
            "one learner",
            "not published",
            "no score",
            "group assignments",
            "65536",
            "--file",
            "--replace-draft",
            "--yes",
            "--dry-run",
            "--json",
            "--help",
        )
        result = _assert_help(label, [*_base(), "--help"], required=required)
        if tc.is_native:
            normalized = " ".join(result.stdout.split())
            for phrase in (
                "Usage: lh instructor assignment feedback draft COURSE FOLDER USER [OPTIONS]",
                "REMOTE WRITE:",
                "individual assignment folder",
                "interactive confirmation",
                "requires --yes when non-interactive",
                "never retried automatically",
            ):
                if phrase not in normalized:
                    raise AssertionError(f"{label}: native help lacks {phrase!r}")

    def _help_with_json() -> None:
        label = "help-human-with-json"
        for tag, order in (
            ("json-first", ("--json", "--help")),
            ("help-first", ("--help", "--json")),
        ):
            _assert_help(
                f"{label}-{tag}",
                [
                    *_base(),
                    str(FB06_COURSE),
                    str(FB06_FOLDER),
                    str(FB06_USER),
                    "--file",
                    str(comment),
                    *order,
                ],
                required=("Usage:", "draft", "--help"),
            )

    def _forbidden_flag(option: str, *, json_mode: bool) -> None:
        label = f"forbidden-flag-{option.strip('-')}-{'json' if json_mode else 'human'}"
        value = FB06_OPTION_CANARY if option in ("--publish", "--score", "--grade") else None
        extra: tuple[str, ...] = (option,) if value is None else (option, value)
        result = _run(
            label,
            _argv(
                file_path=str(comment),
                yes=True,
                dry_run=True,
                json_mode=json_mode,
                extra=extra,
            ),
        )
        _assert_usage(
            result,
            label,
            json_mode=json_mode,
            forbidden=(FB06_OPTION_CANARY,) if value is not None else (),
        )

    def _publish_subcommand() -> None:
        label = "publish-subcommand-rejected"
        if tc.is_native:
            argv = [
                "instructor",
                "assignment",
                "feedback",
                "publish",
                str(FB06_COURSE),
                str(FB06_FOLDER),
                str(FB06_USER),
                "--file",
                str(comment),
                "--yes",
                "--dry-run",
                "--json",
            ]
        else:
            argv = [
                "instructor",
                "assignment-feedback",
                "publish",
                str(FB06_COURSE),
                str(FB06_FOLDER),
                str(FB06_USER),
                "--file",
                str(comment),
                "--yes",
                "--dry-run",
                "--json",
            ]
        result = _run(label, argv)
        _assert_usage(result, label, json_mode=True)

    def _dry_run_result() -> None:
        label = "dry-run-json-result"
        install_routes(
            tc,
            {
                ("GET", FB06_FOLDER_PATH): lambda _request: json_reply(_folder()),
                ("GET", FB06_SUBMISSIONS_PATH): lambda _request: json_reply([_entity()]),
            },
        )
        result = _run(
            label,
            _argv(file_path=str(comment), dry_run=True, json_mode=True),
        )
        expect_exit(result, 0, label)
        if result.stderr != "":
            raise AssertionError(
                f"{label}: expected empty stderr, got {result.stderr[:300]!r}"
            )
        _assert_paths(
            result,
            label,
            [("GET", FB06_FOLDER_PATH), ("GET", FB06_SUBMISSIONS_PATH)],
        )
        data = parse_success(tc, result, label)
        expected = {
            "course_id": FB06_COURSE,
            "folder_id": FB06_FOLDER,
            "user_id": FB06_USER,
            "host": "lighthouse.manipal.edu",
            "dry_run": True,
            "operation": "save-draft-feedback",
            "visibility": FB06_VISIBILITY,
            "replaces_draft": False,
            "feedback_characters": len(FB06_COMMENT),
        }
        if data != expected:
            raise AssertionError(
                f"{label}: dry-run document mismatch: {data!r} != {expected!r}"
            )
        _no_leak(result, label)

    def _cancel_non_tty() -> None:
        label = "non-tty-cancel-json"
        result = _run(
            label,
            _argv(file_path=str(comment), json_mode=True),
        )
        if result.requests:
            raise AssertionError(
                f"{label}: cancellation contacted fixture: {len(result.requests)}"
            )
        _assert_plain_failure(
            tc,
            result,
            label,
            FB06_CANCEL,
            native_code="cancelled",
            native_details={"cancelled": True},
            reference_doc={"cancelled": True},
        )
        _no_leak(result, label)

    def _refusal_group_json() -> None:
        label = "refusal-group-json"
        install_routes(
            tc,
            {
                ("GET", FB06_FOLDER_PATH): lambda _request: json_reply(_folder(group=77)),
                ("GET", FB06_SUBMISSIONS_PATH): lambda _request: json_reply([_entity()]),
            },
        )
        result = _run(
            label,
            _argv(file_path=str(comment), dry_run=True, json_mode=True),
        )
        _assert_paths(result, label, [("GET", FB06_FOLDER_PATH)])
        details = _details()
        _assert_plain_failure(
            tc,
            result,
            label,
            FB06_GROUP_FOLDER,
            native_code="refused",
            native_details=details,
            reference_doc={**details, "error": FB06_GROUP_FOLDER},
        )
        _no_leak(result, label)

    def _unknown_post_json() -> None:
        label = "unknown-post-json"
        install_routes(
            tc,
            {
                ("GET", CSRF_HOME): lambda _request: _csrf_homepage(),
                ("GET", FB06_FOLDER_PATH): lambda _request: json_reply(_folder()),
                ("GET", FB06_SUBMISSIONS_PATH): lambda _request: json_reply([_entity()]),
                ("POST", FB06_FEEDBACK_PATH): lambda _request: json_reply(
                    {"Message": FB06_HIDDEN}, status=500
                ),
                ("GET", FB06_FEEDBACK_PATH): lambda _request: json_reply({}),
            },
        )
        result = _run(
            label,
            _argv(file_path=str(comment), yes=True, json_mode=True),
        )
        _assert_paths(
            result,
            label,
            [
                ("GET", CSRF_HOME),
                ("GET", FB06_FOLDER_PATH),
                ("GET", FB06_SUBMISSIONS_PATH),
                ("POST", FB06_FEEDBACK_PATH),
            ],
            with_cookies=True,
        )
        details = _details()
        _assert_plain_failure(
            tc,
            result,
            label,
            FB06_WRITE_UNKNOWN,
            native_code="unknown_outcome",
            native_details={**details, "outcome": "unknown"},
            reference_doc={**details, "error": FB06_WRITE_UNKNOWN, "outcome": "unknown"},
        )
        if result.stdout.startswith(" "):
            raise AssertionError(f"{label}: --yes output unexpectedly started with a prompt space")
        if "Save DRAFT feedback" in result.stderr:
            raise AssertionError(f"{label}: --yes unexpectedly prompted")
        _no_leak(result, label)

    def _state_isolation() -> None:
        label = "state-isolation"
        config_parent = tc.home / ".config"
        config_parent.mkdir(parents=True, exist_ok=True)
        config_parent.chmod(0o700)

        def _seed_state_dir(path: Any, tag: str) -> None:
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(0o700)
            attempts = path / "attempts"
            previews = path / "previews"
            for sub in (attempts, previews):
                sub.mkdir(mode=0o700, exist_ok=True)
                sub.chmod(0o700)
            contents = {
                path / "cookies.json": f'{{"stored":"{tag}_COOKIE_NEVER_PRINT"}}',
                path / "session.json": f'{{"stored":"{tag}_SESSION_NEVER_PRINT"}}',
                path / "credentials.json": f'{{"secret":"{tag}_CREDENTIAL_NEVER_PRINT"}}',
                path / "authenticator.json": f'{{"secret":"{tag}_AUTH_NEVER_PRINT"}}',
                path / "course-config.json": '{"tracked_courses":{"9101":{"name":"Old"}}}',
                attempts / "state.json": f'{{"cursor":"{tag}_ATTEMPT_NEVER_PRINT"}}',
                previews / "state.json": f'{{"cursor":"{tag}_PREVIEW_NEVER_PRINT"}}',
            }
            for file_path, text in contents.items():
                file_path.write_text(text, encoding="utf-8")
                file_path.chmod(0o600)

        old_python = tc.home / ".config/lighthouse-cli"
        new_blood = tc.home / ".config/lh"
        foreign_dir = tc.root / "fb06-foreign-config"
        own_dir = tc.root / "fb06-own-config"
        _seed_state_dir(old_python, "FB06_OLD")
        _seed_state_dir(new_blood, "FB06_OLD")
        _seed_state_dir(foreign_dir, "FB06_FOREIGN")
        own_dir.mkdir(mode=0o700, exist_ok=True)
        own_dir.chmod(0o700)
        home_before = tree_state(tc.home)
        foreign_before = tree_state(foreign_dir)
        own_before = tree_state(own_dir)
        own_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
        foreign_key = "LIGHTHOUSE_CONFIG_DIR" if tc.is_native else "LH_CONFIG_DIR"
        result = _run(
            label,
            _argv(file_path=str(comment), dry_run=True, json_mode=True),
            extra_env={own_key: str(own_dir), foreign_key: str(foreign_dir)},
        )
        if result.requests:
            raise AssertionError(
                f"{label}: empty own state unexpectedly made network requests: "
                f"{[(r.method, r.path) for r in result.requests]!r}"
            )
        details = _details()
        _assert_plain_failure(
            tc,
            result,
            label,
            FB06_SESSION,
            native_code="session_expired",
            native_details=details,
            reference_doc={**details, "error": FB06_SESSION},
        )
        if tree_state(tc.home) != home_before:
            raise AssertionError(f"{label}: default/old state tree changed")
        if tree_state(foreign_dir) != foreign_before:
            raise AssertionError(f"{label}: foreign-env state tree changed")
        if tree_state(own_dir) != own_before:
            raise AssertionError(f"{label}: empty own state tree changed")
        _no_leak(result, label)

    def _check(label: str, fn: Any) -> None:
        nonlocal counter
        counter += 1
        try:
            fn()
        except AssertionError as exc:
            failures.append(f"{label}: {exc}")

    _check("help-instructor-role", _help_instructor_role)
    _check("help-leaf-draft", _help_leaf_draft)
    _check("help-human-with-json", _help_with_json)
    _check("flag-publish-json", lambda: _forbidden_flag("--publish", json_mode=True))
    _check("flag-score-json", lambda: _forbidden_flag("--score", json_mode=True))
    _check("flag-grade-human", lambda: _forbidden_flag("--grade", json_mode=False))
    _check(
        "flag-save-published-json",
        lambda: _forbidden_flag("--save-published", json_mode=True),
    )
    _check("publish-subcommand-rejected", _publish_subcommand)
    _check("dry-run-json-result", _dry_run_result)
    _check("non-tty-cancel-json", _cancel_non_tty)
    _check("refusal-group-json", _refusal_group_json)
    _check("unknown-post-json", _unknown_post_json)
    _check("state-isolation", _state_isolation)

    assert_no_secrets_in_config(tc, secrets)
    if tree_state(tc.config) != config_before:
        failures.append("final: config tree changed")
    if failures:
        raise AssertionError("FB-06 failed: " + " | ".join(failures))
    return {"scenarios": counter}
