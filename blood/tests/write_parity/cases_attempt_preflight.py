"""Differential cases for ATT-01 attempt-start negative eligibility preflights."""
from __future__ import annotations

import contextlib
import http.server
import json
import math
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from auth_parity.harness import parse_json_document
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    install_routes,
    json_reply,
    seed_cookies,
    text_reply,
    tree_state,
)

CASES, case = case_registry()

COURSE_ID = 10
QUIZ_ID = 20
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"
QUIZ_DETAIL_PATH = "/d2l/api/le/1.93/10/quizzes/20"
SUMMARY_ROUTE = "/d2l/lms/quizzing/user/quiz_summary.d2l"
SUMMARY_PATH = f"{SUMMARY_ROUTE}?qi={QUIZ_ID}&ou={COURSE_ID}"
QUIZ_SETTINGS = {
    "Name": "Week 3",
    "PreventMovingBackwards": False,
    "SubmissionTimeLimit": {"IsEnforced": False},
    "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": 2},
}
SETTINGS_MESSAGE = "The quiz settings could not be read, so nothing was started."
NOT_CURRENT_MESSAGE = (
    "Brightspace did not return a supported current page of this attempt. "
    "If the attempt changed elsewhere, run attempt start to continue it where Brightspace has it."
)
REFUSE_START_PROCESSING = (
    "Brightspace is still submitting attempt {} after its time ran out, so nothing was started. "
    "Run attempt start again in a few minutes, or attempt verify if the CLI was taking that attempt."
)
REFUSE_START_PASSWORD = "This quiz needs a password, which the CLI does not support."  # pragma: allowlist secret
REFUSE_START_ROLE = "Brightspace does not let an impersonated role take a quiz."
REFUSE_START_UNAVAILABLE = (
    "This quiz cannot be started or continued now (closed, not yet open or out of attempts)."
)
_UNIX_EPOCH_TICKS = 621_355_968_000_000_000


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
    processing: str = "",
    fields: dict[str, str] | None = None,
    protected: bool = True,
    extra: str = "",
    countdown: str = "",
    flag_lines: str | None = None,
    action_html: str | None = None,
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
    if flag_lines is None:
        flag_lines = "\n".join(
            (
                f"var isImpersonatingRole = {impersonating};",
                f"var canTakeQuiz = {can_take};",
                f"var startQuiz = {start};",
                f"var continueQuiz = {resume};",
                f"var hasPass = {password};",
            )
        )
    script = (
        "<script>function StartCountdown(startDateTicks) {\n\tUI.GetControl('BTN_action');\n}</script>"
        f"<script>{countdown}\n\t{flag_lines}</script>"
        '<script>D2L.Serialization.JsonDeserializerMin.Deserialize(["abababababababababababababababab",77,1,[]])</script>'
    )
    if action_html is not None:
        action = action_html
    else:
        action = (
            f'<button type="button" primary="" class="d2l-button"{" disabled" if disabled else ""}>{button}</button>'
            if button
            else ""
        )
    body = (
        f"<h1>Summary - Quiz</h1><p>{progress}{processing}</p>{script}{action}"
        f"<form>{_hidden_inputs(list(hidden.items()))}{extra}</form>"
    ).encode()
    return body + (_bootstrap() if protected else b"")


def _state_without_locks(root: Path) -> dict[str, tuple[Any, ...]]:
    return {
        name: state
        for name, state in tree_state(root).items()
        if not name.endswith(".lock")
    }


def _routes(
    summary: bytes,
    *,
    settings: dict[str, Any] | None = None,
) -> dict[tuple[str, str], Any]:
    return {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
        ("GET", QUIZ_DETAIL_PATH): json_reply(
            QUIZ_SETTINGS if settings is None else settings
        ),
        ("GET", SUMMARY_ROUTE): text_reply(
            summary.decode("utf-8"), content_type="text/html; charset=utf-8"
        ),
    }


def _start_argv(
    tc: Any,
    *,
    yes: bool = True,
    json_output: bool = True,
    allow_real: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", "start", str(COURSE_ID), str(QUIZ_ID)]
    if yes:
        argv.append("--yes")
    if tc.is_native and allow_real:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


@case(
    "ATT-01-attempt-start-refuses-processing",
    "learner attempt start refuses while Brightspace is still submitting an attempt without writes or state change",
    "ATT-01",
)
def att_01_attempt_start_refuses_processing(tc: Any) -> dict[str, Any]:
    label = "processing"
    cookies, secrets = seed_cookies(tc)
    summary = _summary_page(
        can_take="true",
        start="false",
        resume="true",
        password="false",  # pragma: allowlist secret
        button=None,
        processing="(Attempt 777 is being processed)",
    )
    install_routes(tc, _routes(summary))
    before = _state_without_locks(tc.config)
    result = tc.run(_start_argv(tc))
    expect_exit(result, 1, label)
    message = REFUSE_START_PROCESSING.format(777)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {"ok": False, "error": {"code": "refused", "message": message}}
    else:
        expected = {
            "mode": "learner",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "error": message,
        }
    if doc != expected:
        raise AssertionError(f"{label}: refusal document mismatch: {doc!r} != {expected!r}")
    if result.stderr != message + "\n":
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        label,
        cookies=cookies,
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: unexpected non-GET request")
    if (tc.config / "learner-10-20.json").exists():
        raise AssertionError(f"{label}: learner cursor was created")
    after = _state_without_locks(tc.config)
    if after != before:
        raise AssertionError(
            f"{label}: config changed: {sorted(after)!r} != {sorted(before)!r}"
        )
    assert_no_secrets_in_result(result, secrets, label)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "refusal": message,
    }


@case(
    "ATT-01-attempt-start-invalid-settings",
    "learner attempt start rejects unreadable quiz settings before summary fetch without writes or state change",
    "ATT-01",
)
def att_01_attempt_start_invalid_settings(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    valid_summary = _summary_page()
    cases: list[tuple[str, dict[str, Any]]] = [
        (
            "attempts-zero",
            {
                **QUIZ_SETTINGS,
                "AttemptsAllowed": {"IsUnlimited": False, "NumberOfAttemptsAllowed": 0},
            },
        ),
        (
            "timed-missing-limit",
            {
                **QUIZ_SETTINGS,
                "SubmissionTimeLimit": {"IsEnforced": True},
            },
        ),
        (
            "timed-zero-limit",
            {
                **QUIZ_SETTINGS,
                "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 0},
            },
        ),
        (
            "timed-float-limit",
            {
                **QUIZ_SETTINGS,
                "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4.5},
            },
        ),
        (
            "timed-string-limit",
            {
                **QUIZ_SETTINGS,
                "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": "4"},
            },
        ),
        (
            "timed-string-flag",
            {
                **QUIZ_SETTINGS,
                "SubmissionTimeLimit": {"IsEnforced": "true", "TimeLimitValue": 4},
            },
        ),
        (
            "missing-unlimited-flag",
            {
                **QUIZ_SETTINGS,
                "AttemptsAllowed": {"NumberOfAttemptsAllowed": 2},
            },
        ),
        (
            "backward-string",
            {
                **QUIZ_SETTINGS,
                "PreventMovingBackwards": "false",
            },
        ),
    ]
    results: dict[str, Any] = {}
    for name, settings in cases:
        label = f"invalid-settings-{name}"
        install_routes(tc, _routes(valid_summary, settings=settings))
        before = _state_without_locks(tc.config)
        result = tc.run(_start_argv(tc))
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "validation", "message": SETTINGS_MESSAGE},
            }
        else:
            expected = {
                "mode": "learner",
                "course_id": COURSE_ID,
                "quiz_id": QUIZ_ID,
                "error": SETTINGS_MESSAGE,
            }
        if doc != expected:
            raise AssertionError(
                f"{label}: refusal document mismatch: {doc!r} != {expected!r}"
            )
        if result.stderr != SETTINGS_MESSAGE + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
            ],
            label,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: unexpected non-GET request")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: learner cursor was created")
        after = _state_without_locks(tc.config)
        if after != before:
            raise AssertionError(
                f"{label}: config changed: {sorted(after)!r} != {sorted(before)!r}"
            )
        assert_no_secrets_in_result(result, secrets, label)
        results[name] = SETTINGS_MESSAGE
    return {"refusals": results}


@case(
    "ATT-01-attempt-start-inconsistent-summary",
    "learner attempt start rejects inconsistent summary start state with the current-page message and no writes",
    "ATT-01",
)
def att_01_attempt_start_inconsistent_summary(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    button_html = '<button type="button" primary="" class="d2l-button">{}</button>'
    summaries: list[tuple[str, bytes]] = [
        (
            "missing-hasPass-flag",
            _summary_page(
                flag_lines="\n".join(
                    (
                        "var isImpersonatingRole = false;",
                        "var canTakeQuiz = true;",
                        "var startQuiz = true;",
                        "var continueQuiz = false;",
                    )
                )
            ),
        ),
        (
            "continue-without-marker",
            _summary_page(start="false", resume="true", button=None),
        ),
        (
            "processing-with-start",
            _summary_page(
                start="true",
                resume="true",
                button="Start Quiz!",
                processing="(Attempt 777 is being processed)",
            ),
        ),
        (
            "two-actions",
            _summary_page(
                button=None,
                action_html=button_html.format("Start Quiz!") * 2,
            ),
        ),
        (
            "two-markers",
            _summary_page(
                start="false",
                resume="true",
                button=None,
                progress="(Attempt 1 in progress) ",
                processing="(Attempt 777 is being processed)",
            ),
        ),
    ]
    results: dict[str, Any] = {}
    for name, summary in summaries:
        label = f"inconsistent-summary-{name}"
        install_routes(tc, _routes(summary))
        before = _state_without_locks(tc.config)
        result = tc.run(_start_argv(tc))
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "validation", "message": NOT_CURRENT_MESSAGE},
            }
        else:
            expected = {
                "mode": "learner",
                "course_id": COURSE_ID,
                "quiz_id": QUIZ_ID,
                "error": NOT_CURRENT_MESSAGE,
            }
        if doc != expected:
            raise AssertionError(
                f"{label}: refusal document mismatch: {doc!r} != {expected!r}"
            )
        if result.stderr != NOT_CURRENT_MESSAGE + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: unexpected non-GET request")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: learner cursor was created")
        after = _state_without_locks(tc.config)
        if after != before:
            raise AssertionError(
                f"{label}: config changed: {sorted(after)!r} != {sorted(before)!r}"
            )
        assert_no_secrets_in_result(result, secrets, label)
        results[name] = NOT_CURRENT_MESSAGE
    return {"refusals": results}


def _assert_refusal_result(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    code: str,
    cookies: dict[str, str],
    secrets: dict[str, str],
    before: dict[str, tuple[Any, ...]],
    requests: list[tuple[str, str]],
) -> None:
    expect_exit(result, 1, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {"ok": False, "error": {"code": code, "message": message}}
    else:
        expected = {
            "mode": "learner",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "error": message,
        }
    if doc != expected:
        raise AssertionError(f"{label}: refusal document mismatch: {doc!r} != {expected!r}")
    if result.stderr != message + "\n":
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
    assert_requests(result, requests, label, cookies=cookies)
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: unexpected non-GET request")
    if (tc.config / "learner-10-20.json").exists():
        raise AssertionError(f"{label}: learner cursor was created")
    after = _state_without_locks(tc.config)
    if after != before:
        raise AssertionError(
            f"{label}: config changed: {sorted(after)!r} != {sorted(before)!r}"
        )
    assert_no_secrets_in_result(result, secrets, label)


@case(
    "ATT-01-attempt-start-password-and-role",
    "learner attempt start refuses password, role, and processing precedence without writes or state change",
    "ATT-01",
)
def att_01_attempt_start_password_and_role(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    scenarios: list[tuple[str, bytes, str]] = [
        (
            "hasPass-flag",
            _summary_page(
                start="true",
                resume="false",
                password="true",  # pragma: allowlist secret
                button="Start Quiz!",
            ),
            REFUSE_START_PASSWORD,
        ),
        (
            "password-input",
            _summary_page(
                start="true",
                resume="false",
                password="false",
                button="Start Quiz!",
                extra='<input type="password" name="quiz_pass">',
            ),
            REFUSE_START_PASSWORD,
        ),
        (
            "role-over-password",
            _summary_page(
                impersonating="true",
                start="true",
                resume="false",
                password="true",
                button="Start Quiz!",
            ),
            REFUSE_START_ROLE,
        ),
        (
            "processing-over-role-password",
            _summary_page(
                impersonating="true",
                start="false",
                resume="true",
                password="true",
                button=None,
                processing="(Attempt 42 is being processed)",
            ),
            REFUSE_START_PROCESSING.format(42),
        ),
    ]
    results: dict[str, Any] = {}
    for name, summary, message in scenarios:
        label = f"password-role-{name}"
        install_routes(tc, _routes(summary))
        before = _state_without_locks(tc.config)
        result = tc.run(_start_argv(tc))
        _assert_refusal_result(
            tc,
            result,
            label,
            message,
            code="refused",
            cookies=cookies,
            secrets=secrets,
            before=before,
            requests=[
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
        )
        results[name] = message
    return {"refusals": results}


def _local_text(opens_at: int, zone: str) -> str:
    local = datetime.fromtimestamp(opens_at, timezone.utc).astimezone(ZoneInfo(zone))
    return f"{local:%H:%M} {local:%Z} on {local.day} {local:%B %Y}"


def _relative_text(seconds: int) -> str:
    if not 0 < seconds < 3600:
        return ""
    if seconds < 60:
        count, unit = seconds, "second"
    else:
        count, unit = math.ceil(seconds / 60), "minute"
    return f" (in {count} {unit}{'' if count == 1 else 's'})"


def _not_open_message(opens_at: int, seconds: int, zone: str) -> str:
    return (
        f"This quiz opens at {_local_text(opens_at, zone)}"
        f"{_relative_text(seconds)}. Nothing was started."
    )


def _countdown_ticks(opens_at: int) -> int:
    return _UNIX_EPOCH_TICKS + opens_at * 10_000_000


@contextlib.contextmanager
def _without_date_header():
    original = http.server.BaseHTTPRequestHandler.send_response

    def send_response(self: Any, code: int, message: str | None = None) -> None:
        self.send_response_only(code, message)
        self.send_header("Server", self.version_string())

    http.server.BaseHTTPRequestHandler.send_response = send_response
    try:
        yield
    finally:
        http.server.BaseHTTPRequestHandler.send_response = original


@case(
    "ATT-01-attempt-start-not-open",
    "learner attempt start before quiz opens reports opens_at UTC and relative/local representation without writes",
    "ATT-01",
)
def att_01_attempt_start_not_open(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    zone = "Asia/Kolkata"
    fixed_opens_at = int(
        datetime(2030, 5, 6, 7, 8, 9, tzinfo=timezone.utc).timestamp()
    )
    now_base = int(time.time())
    scenarios: list[tuple[str, int, bool]] = [
        ("fixed-utc-local-date", fixed_opens_at, False),
        ("relative-minutes", now_base + 190, True),
        ("relative-seconds", now_base + 35, True),
    ]
    results: dict[str, Any] = {}
    for name, opens_at, expect_relative in scenarios:
        if expect_relative:  # the clock starts with the scenario, not the test
            opens_at += int(time.time()) - now_base
        label = f"not-open-{name}"
        countdown = f"\tStartCountdown({_countdown_ticks(opens_at)});"
        summary = _summary_page(
            start="true",
            resume="false",
            button="Start Quiz!",
            disabled=True,
            countdown=countdown,
        )
        install_routes(tc, _routes(summary))
        before_state = _state_without_locks(tc.config)
        before_time = time.time()
        result = tc.run(_start_argv(tc), extra_env={"TZ": zone})
        after_time = time.time()
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            if not isinstance(doc, dict) or set(doc) != {"ok", "error", "details"}:
                raise AssertionError(
                    f"{label}: native not-open envelope mismatch: {doc!r}"
                )
            if doc.get("ok") is not False:
                raise AssertionError(f"{label}: native not-open ok mismatch: {doc!r}")
            err = doc.get("error")
            if (
                not isinstance(err, dict)
                or set(err) != {"code", "message"}
                or err.get("code") != "refused"
            ):
                raise AssertionError(f"{label}: native not-open error mismatch: {doc!r}")
            details = doc.get("details")
            if not isinstance(details, dict) or set(details) != {
                "opens_at",
                "seconds_until_open",
            }:
                raise AssertionError(
                    f"{label}: native not-open details mismatch: {doc!r}"
                )
            opens_at_value = details.get("opens_at")
            seconds = details.get("seconds_until_open")
            message_value = err.get("message")
        else:
            if not isinstance(doc, dict) or set(doc) != {
                "mode",
                "course_id",
                "quiz_id",
                "error",
                "opens_at",
                "seconds_until_open",
            }:
                raise AssertionError(f"{label}: reference not-open envelope mismatch: {doc!r}")
            if (
                doc.get("mode") != "learner"
                or doc.get("course_id") != COURSE_ID
                or doc.get("quiz_id") != QUIZ_ID
            ):
                raise AssertionError(f"{label}: reference not-open identity mismatch: {doc!r}")
            opens_at_value = doc.get("opens_at")
            seconds = doc.get("seconds_until_open")
            message_value = doc.get("error")
        allowed_seconds = {
            max(0, math.ceil(opens_at - second))
            for second in range(int(before_time), int(after_time) + 1)
        }
        if type(seconds) is not int or seconds not in allowed_seconds:
            raise AssertionError(
                f"{label}: seconds_until_open {seconds!r} not in {sorted(allowed_seconds)!r}"
            )
        expected_iso = (
            datetime.fromtimestamp(opens_at, timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        if opens_at_value != expected_iso:
            raise AssertionError(
                f"{label}: opens_at mismatch: {opens_at_value!r} != {expected_iso!r}"
            )
        expected_message = _not_open_message(opens_at, seconds, zone)
        if expect_relative and " (in " not in expected_message:
            raise AssertionError(f"{label}: expected relative suffix in {expected_message!r}")
        if not expect_relative and " (in " in expected_message:
            raise AssertionError(f"{label}: unexpected relative suffix in {expected_message!r}")
        if message_value != expected_message:
            raise AssertionError(
                f"{label}: message mismatch: {message_value!r} != {expected_message!r}"
            )
        if result.stderr != expected_message + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: unexpected non-GET request")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: learner cursor was created")
        after_state = _state_without_locks(tc.config)
        if after_state != before_state:
            raise AssertionError(
                f"{label}: config changed: {sorted(after_state)!r} != {sorted(before_state)!r}"
            )
        assert_no_secrets_in_result(result, secrets, label)
        results[name] = {
            "opens_at": expected_iso,
            "seconds_until_open": seconds,
            "message": expected_message,
        }
    return {"not_open": results}


@case(
    "ATT-01-attempt-start-not-open-human",
    "learner attempt start before quiz opens prints the opening message to stderr in human mode without writes",
    "ATT-01",
)
def att_01_attempt_start_not_open_human(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    zone = "Asia/Kolkata"
    fixed_opens_at = int(
        datetime(2030, 5, 6, 7, 8, 9, tzinfo=timezone.utc).timestamp()
    )
    now_base = int(time.time())
    scenarios: list[tuple[str, int, bool]] = [
        ("fixed-utc-local-date", fixed_opens_at, False),
        ("relative-minutes", now_base + 190, True),
        ("relative-seconds", now_base + 35, True),
    ]
    results: dict[str, Any] = {}
    for name, opens_at, expect_relative in scenarios:
        if expect_relative:  # the clock starts with the scenario, not the test
            opens_at += int(time.time()) - now_base
        label = f"not-open-human-{name}"
        countdown = f"\tStartCountdown({_countdown_ticks(opens_at)});"
        summary = _summary_page(
            start="true",
            resume="false",
            button="Start Quiz!",
            disabled=True,
            countdown=countdown,
        )
        install_routes(tc, _routes(summary))
        before_state = _state_without_locks(tc.config)
        before_time = time.time()
        result = tc.run(_start_argv(tc, json_output=False), extra_env={"TZ": zone})
        after_time = time.time()
        expect_exit(result, 1, label)
        if result.stdout != "":
            raise AssertionError(
                f"{label}: expected empty stdout, got {result.stdout[:500]!r}"
            )
        allowed_seconds = {
            max(0, math.ceil(opens_at - second))
            for second in range(int(before_time), int(after_time) + 1)
        }
        allowed_stderr = {
            f"{_not_open_message(opens_at, seconds, zone)}\n"
            for seconds in allowed_seconds
        }
        if result.stderr not in allowed_stderr:
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
        message = result.stderr[:-1]
        if expect_relative != (" (in " in message):
            raise AssertionError(
                f"{label}: relative suffix mismatch in {message!r}"
            )
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: unexpected non-GET request")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: learner cursor was created")
        after_state = _state_without_locks(tc.config)
        if after_state != before_state:
            raise AssertionError(
                f"{label}: config changed: {sorted(after_state)!r} != {sorted(before_state)!r}"
            )
        assert_no_secrets_in_result(result, secrets, label)
        results[name] = {"message": message}
    return {"not_open_human": results}


@case(
    "ATT-01-attempt-start-not-open-countdown",
    "learner attempt start validates summary countdowns and not-open refusal precedence without writes",
    "ATT-01",
)
def att_01_attempt_start_not_open_countdown(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    zone = "Asia/Kolkata"
    fixed_opens_at = int(
        datetime(2030, 5, 6, 7, 8, 9, tzinfo=timezone.utc).timestamp()
    )
    fixed_ticks = _countdown_ticks(fixed_opens_at)
    other_ticks = _countdown_ticks(fixed_opens_at + 86400)
    old_ticks = _countdown_ticks(
        int(datetime(1999, 12, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp())
    )
    new_ticks = _countdown_ticks(
        int(datetime(3000, 1, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp())
    )
    scenarios: list[tuple[str, bytes, str]] = [
        (
            "conflicting-countdowns",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=(
                    f"\tStartCountdown({fixed_ticks});\n"
                    f"\tStartCountdown({other_ticks});"
                ),
            ),
            "not-current",
        ),
        (
            "identical-countdowns",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=(
                    f"\tStartCountdown({fixed_ticks});\n"
                    f"\tStartCountdown({fixed_ticks});"
                ),
            ),
            "not-open",
        ),
        (
            "out-of-range-old",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=f"\tStartCountdown({old_ticks});",
            ),
            "not-current",
        ),
        (
            "out-of-range-new",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=f"\tStartCountdown({new_ticks});",
            ),
            "not-current",
        ),
        (
            "malformed-countdown",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown="\tStartCountdown(not-a-number);",
            ),
            "unavailable",
        ),
        (
            "spaced-call-ignored",
            _summary_page(
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=f"\tStartCountdown ({fixed_ticks});",
            ),
            "unavailable",
        ),
        (
            "disabled-without-can-take",
            _summary_page(
                can_take="false",
                start="true",
                resume="false",
                button="Start Quiz!",
                disabled=True,
                countdown=f"\tStartCountdown({fixed_ticks});",
            ),
            "unavailable",
        ),
        (
            "continue-with-disabled-button",
            _summary_page(
                start="false",
                resume="true",
                button=None,
                progress="(Attempt 1 in progress)",
                countdown=f"\tStartCountdown({fixed_ticks});",
            ),
            "unavailable",
        ),
    ]
    results: dict[str, Any] = {}
    for name, summary, outcome in scenarios:
        label = f"countdown-{name}"
        install_routes(tc, _routes(summary))
        before = _state_without_locks(tc.config)
        before_time = time.time()
        result = tc.run(_start_argv(tc), extra_env={"TZ": zone})
        after_time = time.time()
        if outcome == "not-current":
            _assert_refusal_result(
                tc,
                result,
                label,
                NOT_CURRENT_MESSAGE,
                code="validation",
                cookies=cookies,
                secrets=secrets,
                before=before,
                requests=[
                    ("GET", WHOAMI_PATH),
                    ("GET", QUIZ_DETAIL_PATH),
                    ("GET", SUMMARY_PATH),
                ],
            )
            results[name] = {"error": NOT_CURRENT_MESSAGE}
            continue
        if outcome == "unavailable":
            _assert_refusal_result(
                tc,
                result,
                label,
                REFUSE_START_UNAVAILABLE,
                code="refused",
                cookies=cookies,
                secrets=secrets,
                before=before,
                requests=[
                    ("GET", WHOAMI_PATH),
                    ("GET", QUIZ_DETAIL_PATH),
                    ("GET", SUMMARY_PATH),
                ],
            )
            results[name] = {"error": REFUSE_START_UNAVAILABLE}
            continue
        expect_exit(result, 1, label)
        doc = parse_json_document(result.stdout)
        allowed_seconds = {
            max(0, math.ceil(fixed_opens_at - second))
            for second in range(int(before_time), int(after_time) + 1)
        }
        expected_iso = "2030-05-06T07:08:09Z"
        if tc.is_native:
            if not isinstance(doc, dict) or set(doc) != {"ok", "error", "details"}:
                raise AssertionError(f"{label}: native envelope mismatch: {doc!r}")
            err = doc.get("error")
            details = doc.get("details")
            if (
                doc.get("ok") is not False
                or not isinstance(err, dict)
                or set(err) != {"code", "message"}
                or err.get("code") != "refused"
                or not isinstance(details, dict)
                or set(details) != {"opens_at", "seconds_until_open"}
            ):
                raise AssertionError(f"{label}: native envelope mismatch: {doc!r}")
            message_value = err.get("message")
            opens_at_value = details.get("opens_at")
            seconds = details.get("seconds_until_open")
        else:
            if not isinstance(doc, dict) or set(doc) != {
                "mode",
                "course_id",
                "quiz_id",
                "error",
                "opens_at",
                "seconds_until_open",
            }:
                raise AssertionError(f"{label}: reference envelope mismatch: {doc!r}")
            if (
                doc.get("mode") != "learner"
                or doc.get("course_id") != COURSE_ID
                or doc.get("quiz_id") != QUIZ_ID
            ):
                raise AssertionError(f"{label}: reference identity mismatch: {doc!r}")
            message_value = doc.get("error")
            opens_at_value = doc.get("opens_at")
            seconds = doc.get("seconds_until_open")
        if type(seconds) is not int or seconds not in allowed_seconds:
            raise AssertionError(
                f"{label}: seconds_until_open {seconds!r} not in {sorted(allowed_seconds)!r}"
            )
        if opens_at_value != expected_iso:
            raise AssertionError(f"{label}: opens_at mismatch: {opens_at_value!r}")
        expected_message = _not_open_message(fixed_opens_at, seconds, zone)
        if message_value != expected_message:
            raise AssertionError(
                f"{label}: message mismatch: {message_value!r} != {expected_message!r}"
            )
        if result.stderr != expected_message + "\n":
            raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            label,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{label}: unexpected non-GET request")
        if (tc.config / "learner-10-20.json").exists():
            raise AssertionError(f"{label}: learner cursor was created")
        after = _state_without_locks(tc.config)
        if after != before:
            raise AssertionError(
                f"{label}: config changed: {sorted(after)!r} != {sorted(before)!r}"
            )
        assert_no_secrets_in_result(result, secrets, label)
        results[name] = {"message": expected_message, "seconds_until_open": seconds}
    return {"countdown": results}


@case(
    "ATT-01-attempt-start-not-open-no-date",
    "learner attempt start before quiz opens reports no countdown without a server Date header",
    "ATT-01",
)
def att_01_attempt_start_not_open_no_date(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    zone = "Asia/Kolkata"
    opens_at = int(
        datetime(2030, 5, 6, 7, 8, 9, tzinfo=timezone.utc).timestamp()
    )
    summary = _summary_page(
        start="true",
        resume="false",
        button="Start Quiz!",
        disabled=True,
        countdown=f"\tStartCountdown({_countdown_ticks(opens_at)});",
    )
    install_routes(tc, _routes(summary))
    before = _state_without_locks(tc.config)
    with _without_date_header():
        result = tc.run(_start_argv(tc), extra_env={"TZ": zone})
    expect_exit(result, 1, "not-open-no-date")
    expected_iso = "2030-05-06T07:08:09Z"
    message = f"This quiz opens at {_local_text(opens_at, zone)}. Nothing was started."
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {
            "ok": False,
            "error": {"code": "refused", "message": message},
            "details": {"opens_at": expected_iso, "seconds_until_open": None},
        }
    else:
        expected = {
            "mode": "learner",
            "course_id": COURSE_ID,
            "quiz_id": QUIZ_ID,
            "error": message,
            "opens_at": expected_iso,
            "seconds_until_open": None,
        }
    if doc != expected:
        raise AssertionError(
            f"not-open-no-date: refusal document mismatch: {doc!r} != {expected!r}"
        )
    if result.stderr != message + "\n":
        raise AssertionError(
            f"not-open-no-date: stderr mismatch: {result.stderr!r}"
        )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "not-open-no-date",
        cookies=cookies,
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError("not-open-no-date: unexpected non-GET request")
    if (tc.config / "learner-10-20.json").exists():
        raise AssertionError("not-open-no-date: learner cursor was created")
    after = _state_without_locks(tc.config)
    if after != before:
        raise AssertionError(
            f"not-open-no-date: config changed: {sorted(after)!r} != {sorted(before)!r}"
        )
    assert_no_secrets_in_result(result, secrets, "not-open-no-date")
    return {"message": message, "seconds_until_open": None}
