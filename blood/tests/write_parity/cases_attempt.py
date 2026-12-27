"""Differential cases for learner quiz attempts (ATT-01 summary/dry-run)."""
from __future__ import annotations

import json
from html import escape
from typing import Any

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit
from write_parity.support import (
    USAGE_MESSAGE,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    stderr_error_line,
    text_reply,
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

WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"
QUIZ_DETAIL_PATH = "/d2l/api/le/1.93/10/quizzes/20"
SUMMARY_ROUTE = "/d2l/lms/quizzing/user/quiz_summary.d2l"
SUMMARY_PATH = f"{SUMMARY_ROUTE}?qi=20&ou=10"
QUIZ_SETTINGS = {
    "Name": "Week 3",
    "PreventMovingBackwards": False,
    "SubmissionTimeLimit": {"IsEnforced": False},
    "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": 2},
}
REFUSE_START_UNAVAILABLE = (
    "This quiz cannot be started or continued now (closed, not yet open or out of attempts)."
)


def _bootstrap() -> bytes:
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return f'<script>const graph={{"1":{json.dumps(record)}}};</script>'.encode()


def _hidden_inputs(pairs: list[tuple[str, str]]) -> str:
    return "".join(
        f'<input type="hidden" name="{escape(key, quote=True)}" value="{escape(value, quote=True)}">'
        for key, value in pairs
    )


def _summary_page(
    *,
    impersonating: str = "false",
    can_take: str = "true",
    start: str = "true",
    resume: str = "false",
    password: str = "false",
    button: str | None = "Start Quiz!",
    disabled: bool = False,
    progress: str = "",
    fields: dict[str, str] | None = None,
    protected: bool = True,
    extra: str = "",
    countdown: str = "",
) -> bytes:
    hidden = {
        "d2l_action": "",
        "d2l_actionparam": "",
        "d2l_hitCode": "",
        "d2l_rf": "",
        "d2l_controlMapPrev": "",
        "hps": "",
        "drc": "0",
        "LockDownBrowserUrl": "0",
        "LockDownBrowserLaunchTimeout": "0",
        "d2l_controlMap": "[{},{}]",
        "d2l_state": '[{"1":["pagenum"]},[]]',
        "d2l_referrer": "SESSION_SENTINEL",
        **(fields or {}),
    }
    script = (
        "<script>function StartCountdown(startDateTicks) {\n\tUI.GetControl('BTN_action');\n}</script>"
        f"<script>{countdown}\n\tvar isImpersonatingRole = {impersonating};\nvar canTakeQuiz = {can_take};\n"
        f"var startQuiz = {start};\nvar continueQuiz = {resume};\nvar hasPass = {password};</script>"
        '<script>D2L.Serialization.JsonDeserializerMin.Deserialize(["abababababababababababababababab",77,1,[]])</script>'
    )
    action = (
        f'<button type="button" primary="" class="d2l-button"{" disabled" if disabled else ""}>{button}</button>'
        if button
        else ""
    )
    body = (
        f"<h1>Summary - Quiz</h1><p>{progress}</p>{script}{action}"
        f"<form>{_hidden_inputs(list(hidden.items()))}{extra}</form>"
    ).encode()
    return body + (_bootstrap() if protected else b"")


def _state_without_locks(root: Any) -> dict[str, tuple[Any, ...]]:
    return {
        name: state
        for name, state in tree_state(root).items()
        if not name.endswith(".lock")
    }


def _start_routes(summary: bytes) -> dict[tuple[str, str], Any]:
    return {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
        ("GET", QUIZ_DETAIL_PATH): json_reply(QUIZ_SETTINGS),
        ("GET", SUMMARY_ROUTE): text_reply(
            summary.decode("utf-8"), content_type="text/html; charset=utf-8"
        ),
    }


@case(
    "ATT-01-attempt-start-limit-reached",
    "learner attempt start refuses when no attempts remain without writes or state change",
    "ATT-01",
)
def att_01_attempt_start_limit_reached(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    summary = _summary_page(can_take="false", start="false", button=None)
    install_routes(tc, _start_routes(summary))
    before = _state_without_locks(tc.config)
    result = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True)
    )
    expect_exit(result, 1, "limit-reached")
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if (
            not isinstance(doc, dict)
            or doc.get("ok") is not False
            or not isinstance(doc.get("error"), dict)
            or doc["error"].get("code") != "refused"
            or doc["error"].get("message") != REFUSE_START_UNAVAILABLE
        ):
            raise AssertionError(f"limit-reached: native refusal mismatch: {doc!r}")
    elif doc != {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "error": REFUSE_START_UNAVAILABLE,
    }:
        raise AssertionError(f"limit-reached: reference refusal mismatch: {doc!r}")
    if stderr_error_line(result) != REFUSE_START_UNAVAILABLE:
        raise AssertionError(f"limit-reached: stderr mismatch: {result.stderr!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "limit-reached",
        cookies=cookies,
    )
    if (tc.config / "learner-10-20.json").exists():
        raise AssertionError("limit-reached: learner cursor was created")
    after = _state_without_locks(tc.config)
    if after != before:
        raise AssertionError(
            f"limit-reached: config changed: {sorted(after)!r} != {sorted(before)!r}"
        )
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "refusal": REFUSE_START_UNAVAILABLE,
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
