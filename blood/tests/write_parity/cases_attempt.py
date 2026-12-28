"""Differential cases for learner quiz attempts (ATT-01 summary/dry-run)."""
from __future__ import annotations

import fcntl
import json
import os
import re
import time
from datetime import datetime, timezone
from html import escape
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE, Reply, parse_json_document
from auth_parity.store_helpers import (
    native_decrypt_artifact,
    reference_decrypt_artifact,
)
from read_parity.support import ORIGIN, expect_exit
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
REFUSE_START_TIMED = (
    "This quiz has an enforced time limit, which the CLI does not support yet. "
    "No attempt was started or resumed."
)
LEGACY_TIMER_GUARD_FIXTURE_SHA256 = (
    "67543612d72957428cf241d7958bf0b17ade70b2987fcb7e3f33085a9547cbcd"  # pragma: allowlist secret
)
SETTINGS_MESSAGE = "The quiz settings could not be read, so nothing was started."
NOT_CONTINUABLE_MESSAGE = (
    "The attempt the CLI was taking is no longer in progress, so no new attempt was started. "
    "Run attempt verify to check whether it was submitted, or attempt forget to drop the CLI's record of it."
)
START_NO_ID_MESSAGE = (
    "The last quiz start could not be verified, and its attempt ID is unknown. "
    "If Brightspace offers Continue, run attempt start. Otherwise check the quiz in Brightspace "
    "before using attempt forget to allow a new graded attempt."
)
OTHER_UNSETTLED_MESSAGE = (
    "A change by a different signed-in account to this quiz could not be verified. "
    "Sign in as that account and run attempt start to settle it."
)
OTHER_ATTEMPT_MESSAGE = (
    "Brightspace has a different attempt in progress than the one the CLI was taking, so the CLI did "
    "not take it over. Run attempt verify to check whether the CLI's attempt was submitted, "
    "or attempt forget to drop the CLI's record of it."
)
BUSY_LOCK_MESSAGE = "Another operation is using this quiz attempt."
NO_KEY_MESSAGE = (
    "No encryption key source is available. Set LH_SECRETS_PASSPHRASE or configure a system keyring backend."
)
STORE_ERROR_MESSAGE = "Local sign-in data could not be read or written."
CHECKPOINT_UNREADABLE_MESSAGE = (
    "The saved quiz attempt could not be read. No Brightspace request was sent. "
    "Keep the saved record and restore access to the original key before trying again."
)
CHECKPOINT_INVALID_MESSAGE = (
    "The saved quiz attempt record is invalid. No Brightspace request was sent. "
    "Keep the saved record and check the attempt in Brightspace before taking further action."
)
REFERENCE_GENERIC_ERROR = "Command failed."
NEW_PASSPHRASE = "auth-parity-passphrase-v2"
ASSERT_PARITY = "parity"
ASSERT_PARITY_MESSAGE_MAPPING = "parity-on-refusal-with-target-message-mapping"
ASSERT_INTENTIONAL_DIVERGENCE = "intentional-divergence-not-parity"
ASSERT_REFERENCE_BASELINE = "reference-baseline-contrast-not-parity"


def _assertion_label(tc: Any, label: str, classification: str) -> str:
    side = "native" if tc.is_native else "reference"
    return f"{label}[{classification}][{side}]"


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


def _start_routes(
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


START_OUTER = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l"
    "?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"
)
START_INNER = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l"
    "?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"
)
START_PROCESS = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l"
    "?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"
)
ATTEMPT_FRAME = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l"
    "?qi=20&ai=30&isprv=&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0"
    "&cft=&d2l_body_type=1&ou=10"
)
TIMER_ROUTE = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l"
    "?ou=10&isprv=&impcf=&qi=20&ai=30&dnb=0&cfql=0&fromQB=0&cft=&d2l_body_type=3"
)
PAGE_ROUTE = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
    "?ou=10&isprv=&impcf=&pg=1&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
    "&showIncorrectOnly=1&cft=&d2l_body_type=3"
)
POST_SUMMARY = f"{SUMMARY_ROUTE}?qi=20&ou=10&cfql=0&inProgress=false"
TAB_ID = "1234567890123"


def _process_page(
    *,
    attempt_id: int = 30,
    page: int = 1,
    tab_id: str | None = TAB_ID,
) -> bytes:
    tab_script = ""
    if tab_id is not None:
        tab_script = (
            "try {\r\n"
            f" sessionStorage.setItem( 'D2L_BROWSER_TAB_ID', '{tab_id}' );\r\n"
            "} catch( err ) {}\r\n"
        )
    return (
        f"<script>{tab_script}"
        f" parent.GoToAttemptQuizAuto( {attempt_id},{page},0 );\r\n"
        "</script>"
    ).encode()


def _timer_header(
    *,
    attempt_id: int = 30,
    enforced: bool = False,
    started_seconds: int | None = None,
) -> bytes:
    start = 1_791_000_000 if started_seconds is None else started_seconds
    ticks = 621_355_968_000_000_000 + start * 10**7
    enforce = "true" if enforced else "false"
    return (
        "<script>function OnTimeUp() {\n"
        "      timeExceeded = true;\n"
        "}\n"
        'function Limit() { return typeof timeLimit == "undefined" ? 30000 : timeLimit; }</script>'
        "<script>\n"
        "\t\tvar quizId = 20;\n"
        "\t\tvar isPreview = false;\n"
        f"\t\tvar timeStartedTicks = {ticks};\n"
        "\t\tvar attemptTimeLoggingQuizId = 20;\n"
        f"\t\tvar attemptTimeLoggingAttemptId = {attempt_id};\n"
        "\t\tvar timeLimit = 240;\n"
        f"\t\tvar enforceTimeLimit = {enforce};\n"
        "\t\tvar timeExceeded = false;\n"
        "\t\tvar hasAutoSubmit = true;\n"
        "\t\tvar isPreviewFromQB = '0';\n"
        "</script>"
        "<script>var QuizAttemptViewState = {};\r\n"
        "QuizAttemptViewState.showIncorrectOnly = true;</script>"
    ).encode()


def _learner_page(
    *,
    page: int = 1,
    attempt_id: int = 30,
    question_id: int = 101,
    ordinal: int = 1,
) -> bytes:
    hidden = {
        "ou": "10",
        "qi": "20",
        "ai": str(attempt_id),
        "pg": str(page),
        "isprv": "",
        "d2l_referrer": "SESSION_SENTINEL",
        "d2l_controlMap": json.dumps([{"hdn_resp_101": ["z_r1"]}, {}]),
        "z_r1": "0",
    }
    metadata = {
        "object-id": str(question_id),
        "autosave-question-num": str(ordinal),
        "autosave-page": str(page),
        "autosave-tid": "201",
        "autosave-tvid": "300",
        "autosave-is-saved": "False",
    }
    meta_html = "".join(
        f'<div class="d2l-quiz-question-{key}"><input type="hidden" value="{value}"></div>'
        for key, value in metadata.items()
    )
    rows = "".join(
        f'<tr><td><input type="radio" name="tAtom201_300" id="tAtom201_300_{value}_id" '
        f'value="{value}"></td><td><d2l-html-block html="&lt;p&gt;Answer {value}&lt;/p&gt;">'
        "</d2l-html-block></td></tr>"
        for value in ("o1", "o2")
    )
    question = (
        '<div class="d2l-quiz-question-autosave-container">'
        f"{meta_html}"
        '<div><d2l-html-block html="Pick the right answer."></d2l-html-block></div>'
        "<fieldset><legend>Question 1 options:</legend><table>"
        f"{rows}</table></fieldset></div>"
    )
    fields = "".join(
        f'<input name="{key}" type="hidden" value="{escape(value, quote=True)}">'
        for key, value in hidden.items()
    )
    return f"<form>{fields}{question}</form>".encode()


def _multipart_fields(request: Any) -> list[tuple[str, str]]:
    content_type = request.headers.get("content-type", "")
    match = re.fullmatch(r"multipart/form-data; boundary=([0-9a-f]{32})", content_type)
    if match is None:
        raise AssertionError(f"fresh: unexpected multipart Content-Type {content_type!r}")
    boundary = match.group(1).encode("ascii")
    delimiter = b"--" + boundary
    body = request.body
    if not body.startswith(delimiter + b"\r\n"):
        raise AssertionError("fresh: multipart body lacks its opening boundary")
    pos = len(delimiter)
    fields: list[tuple[str, str]] = []
    while True:
        if body[pos : pos + 2] == b"--":
            if body[pos:] != b"--\r\n":
                raise AssertionError("fresh: malformed multipart closing boundary")
            break
        if body[pos : pos + 2] != b"\r\n":
            raise AssertionError("fresh: malformed multipart boundary terminator")
        pos += 2
        head_end = body.find(b"\r\n\r\n", pos)
        if head_end < 0:
            raise AssertionError("fresh: unterminated multipart part headers")
        head = body[pos:head_end].decode("utf-8")
        disposition = re.fullmatch(
            r'Content-Disposition: form-data; name="([A-Za-z0-9_]+)"', head
        )
        if disposition is None:
            raise AssertionError(f"fresh: unexpected multipart part headers {head!r}")
        value_start = head_end + 4
        marker = b"\r\n" + delimiter
        next_at = body.find(marker, value_start)
        if next_at < 0:
            raise AssertionError("fresh: multipart part lacks its next boundary")
        value = body[value_start:next_at].decode("utf-8")
        fields.append((disposition.group(1), value))
        pos = next_at + 2 + len(delimiter)
    return fields


def _attempt_frame_route(page: int, attempt_id: int) -> str:
    return (
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l"
        f"?qi=20&ai={attempt_id}&isprv=&dnb=0&drc=&pg={page}&cfql=0&rldbsv=1&fromQB=0"
        "&cft=&d2l_body_type=1&ou=10"
    )


def _timer_route(attempt_id: int = 30) -> str:
    return (
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l"
        f"?ou=10&isprv=&impcf=&qi=20&ai={attempt_id}&dnb=0&cfql=0&fromQB=0&cft=&d2l_body_type=3"
    )


def _page_route(page: int, attempt_id: int = 30) -> str:
    return (
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
        f"?ou=10&isprv=&impcf=&pg={page}&qi=20&ai={attempt_id}&dnb=0&cfql=0&fromQB=0"
        "&showIncorrectOnly=1&cft=&d2l_body_type=3"
    )


def _install_attempt_flow(
    tc: Any,
    summary: bytes,
    *,
    page: int = 1,
    attempt_id: int = 30,
    resume: bool = False,
    process_tab_id: str | None = TAB_ID,
    settings: dict[str, Any] | None = None,
    timer_header: bytes | None = None,
    timer_reply: Any = None,
) -> dict[str, str]:
    query = f"ou=10&qi=20&isprv=&fromQB=0&inProgress={1 if resume else 0}"
    outer = f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"
    inner = f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"
    process = f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"
    frame = _attempt_frame_route(page, attempt_id)
    timer = _timer_route(attempt_id)
    learner_page = _page_route(page, attempt_id)
    routes = _start_routes(summary, settings=settings)
    routes[("POST", SUMMARY_ROUTE)] = Reply(status=302, headers={"Location": outer})
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        f'<iframe src="{escape(inner, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = text_reply(
        f'<iframe name="hiddenFrame" src="{escape(process, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = text_reply(
        _process_page(attempt_id=attempt_id, page=page, tab_id=process_tab_id).decode(),
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(learner_page, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = (
        timer_reply
        if timer_reply is not None
        else text_reply(
            (
                _timer_header(attempt_id=attempt_id)
                if timer_header is None
                else timer_header
            ).decode(),
            content_type="text/html; charset=utf-8",
        )
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l")] = text_reply(
        _learner_page(
            page=page,
            attempt_id=attempt_id,
            question_id=101 if page == 1 else 101 + page,
            ordinal=page,
        ).decode(),
        content_type="text/html; charset=utf-8",
    )
    install_routes(tc, routes)
    return {
        "post": f"{SUMMARY_ROUTE}?qi=20&ou=10&cfql=0&inProgress={'true' if resume else 'false'}",
        "outer": outer,
        "inner": inner,
        "process": process,
        "frame": frame,
        "timer": timer,
        "learner_page": learner_page,
    }


def _expected_start_data(
    *, page: int, question_id: int, number: int, resumed: bool
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "questions": [
            {
                "question_id": question_id,
                "number": number,
                "text": "Pick the right answer.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Answer o1"},
                    {"choice_id": "o2", "text": "Answer o2"},
                ],
                "selected_choice_ids": [],
                "blanks": [],
                "images": [],
                "saved": False,
            }
        ],
        "has_next_control": False,
        "has_previous_control": False,
        "resumed": resumed,
        "quiz": {
            "name": "Week 3",
            "forward_only": False,
            "attempts_allowed": 2,
            "time_limit_minutes": None,
        },
        "timer": None,
    }


def _decrypt_cursor(
    tc: Any, path: Any, *, passphrase: str = DEFAULT_PASSPHRASE
) -> dict[str, Any]:
    if tc.is_native:
        envelope, state = native_decrypt_artifact(path, passphrase)
        if envelope.get("purpose") != "learner_attempt" or envelope.get("origin") != ORIGIN:
            raise AssertionError(f"cursor: native envelope mismatch: {envelope!r}")
    else:
        metadata, state = reference_decrypt_artifact(path, passphrase)
        if metadata != {}:
            raise AssertionError(f"cursor: reference metadata is not empty: {metadata!r}")
    if not isinstance(state, dict):
        raise AssertionError(f"cursor: decrypted state is not an object: {state!r}")
    return state


def _assert_start_error(
    tc: Any,
    result: Any,
    label: str,
    *,
    classification: str,
    native_code: str,
    native_message: str,
    reference_message: str,
) -> None:
    tagged = _assertion_label(tc, label, classification)
    expect_exit(result, 1, tagged)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {"ok": False, "error": {"code": native_code, "message": native_message}}
        if doc != expected:
            raise AssertionError(f"{tagged}: native error mismatch: {doc!r} != {expected!r}")
        stderr_message = native_message
    else:
        expected = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": reference_message,
        }
        if doc != expected:
            raise AssertionError(f"{tagged}: reference error mismatch: {doc!r} != {expected!r}")
        stderr_message = reference_message
    if stderr_error_line(result) != stderr_message:
        raise AssertionError(f"{tagged}: stderr mismatch: {result.stderr!r}")


def _assert_refusal(tc: Any, result: Any, label: str, message: str) -> None:
    expect_exit(result, 1, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if (
            not isinstance(doc, dict)
            or doc.get("ok") is not False
            or not isinstance(doc.get("error"), dict)
            or doc["error"].get("code") != "refused"
            or doc["error"].get("message") != message
        ):
            raise AssertionError(f"{label}: native refusal mismatch: {doc!r}")
    elif doc != {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "error": message,
    }:
        raise AssertionError(f"{label}: reference refusal mismatch: {doc!r}")
    if stderr_error_line(result) != message:
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")


def _create_uncertain_start_cursor(tc: Any) -> Any:
    routes = _start_routes(_summary_page())
    routes[("POST", SUMMARY_ROUTE)] = Reply(status=302, headers={"Location": START_OUTER})
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        "<html>no start frame</html>", content_type="text/html; charset=utf-8"
    )
    install_routes(tc, routes)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(result, 1, "uncertain-setup")
    path = tc.config / "learner-10-20.json"
    if not path.is_file():
        raise AssertionError("uncertain-setup: learner cursor was not written")
    state = _decrypt_cursor(tc, path)
    expected = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "uncertain",
        "operation": "start",
        "attempt_id": None,
        "page": None,
        "timer": None,
        "forward_only": False,
    }
    if state != expected:
        raise AssertionError(f"uncertain-setup: cursor state mismatch: {state!r} != {expected!r}")
    return path


def _check_fresh_cursor(
    tc: Any, cookies: dict[str, str], _secrets: dict[str, str], *, tag: str = "fresh"
) -> None:
    path = tc.config / "learner-10-20.json"
    if not path.is_file():
        raise AssertionError(f"{tag}: learner cursor was not written")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: learner cursor mode is not 0600")
    raw = path.read_bytes()
    if b"4242" in raw or b"SESSION_SENTINEL" in raw:
        raise AssertionError(f"{tag}: cursor bytes contain plaintext identity data")
    for value in cookies.values():
        if value.encode() in raw:
            raise AssertionError(f"{tag}: cursor bytes contain a cookie value")
    expected = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": 1,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    if tc.is_native:
        envelope, state = native_decrypt_artifact(path, DEFAULT_PASSPHRASE)
        if envelope.get("purpose") != "learner_attempt" or envelope.get("origin") != ORIGIN:
            raise AssertionError(f"{tag}: native cursor envelope mismatch: {envelope!r}")
    else:
        metadata, state = reference_decrypt_artifact(path, DEFAULT_PASSPHRASE)
        if metadata != {}:
            raise AssertionError(f"{tag}: reference cursor metadata is not empty: {metadata!r}")
    if state != expected:
        raise AssertionError(f"{tag}: cursor state mismatch: {state!r} != {expected!r}")


@case(
    "ATT-01-attempt-start-fresh",
    "learner attempt start posts the summary form once and opens a fresh attempt",
    "ATT-01",
)
def att_01_attempt_start_fresh(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    summary = _summary_page()
    routes = _start_routes(summary)
    routes[("POST", SUMMARY_ROUTE)] = Reply(status=302, headers={"Location": START_OUTER})
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        f'<iframe src="{escape(START_INNER, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = text_reply(
        f'<iframe name="hiddenFrame" src="{escape(START_PROCESS, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = text_reply(
        _process_page().decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(TIMER_ROUTE, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(PAGE_ROUTE, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        _timer_header().decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l")] = text_reply(
        _learner_page().decode(), content_type="text/html; charset=utf-8"
    )
    install_routes(tc, routes)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(result, 0, "fresh")
    if result.stderr != "":
        raise AssertionError(f"fresh: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, "fresh")
    expected_data = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "questions": [
            {
                "question_id": 101,
                "number": 1,
                "text": "Pick the right answer.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Answer o1"},
                    {"choice_id": "o2", "text": "Answer o2"},
                ],
                "selected_choice_ids": [],
                "blanks": [],
                "images": [],
                "saved": False,
            }
        ],
        "has_next_control": False,
        "has_previous_control": False,
        "resumed": False,
        "quiz": {
            "name": "Week 3",
            "forward_only": False,
            "attempts_allowed": 2,
            "time_limit_minutes": None,
        },
        "timer": None,
    }
    if data != expected_data:
        raise AssertionError(f"fresh: success data mismatch: {data!r} != {expected_data!r}")
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", SUMMARY_PATH),
        ("POST", POST_SUMMARY),
        ("GET", START_OUTER),
        ("GET", START_INNER),
        ("GET", START_PROCESS),
        ("GET", ATTEMPT_FRAME),
        ("GET", TIMER_ROUTE),
        ("GET", PAGE_ROUTE),
    ]
    assert_requests(result, expected_requests, "fresh", cookies=cookies)
    post = result.requests[3]
    if post.headers.get("origin") != ORIGIN:
        raise AssertionError(f"fresh: POST Origin mismatch: {post.headers.get('origin')!r}")
    if post.headers.get("referer") != ORIGIN + SUMMARY_PATH:
        raise AssertionError(f"fresh: POST Referer mismatch: {post.headers.get('referer')!r}")
    if post.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError("fresh: POST lacks Upgrade-Insecure-Requests")
    if post.headers.get("cache-control") != "max-age=0":
        raise AssertionError("fresh: POST lacks Cache-Control max-age=0")
    if post.headers.get("x-csrf-token"):
        raise AssertionError("fresh: POST unexpectedly carried X-Csrf-Token")
    fields = _multipart_fields(post)
    expected_names = [
        "d2l_action",
        "d2l_actionparam",
        "d2l_hitCode",
        "d2l_rf",
        "d2l_controlMapPrev",
        "hps",
        "drc",
        "LockDownBrowserUrl",
        "LockDownBrowserLaunchTimeout",
        "d2l_controlMap",
        "d2l_state",
        "d2l_referrer",
        "d2l_multiedit",
        "d2l_stateScopes",
        "d2l_stateGroups",
        "d2l_statePageId",
    ]
    if [name for name, _ in fields] != expected_names:
        raise AssertionError(
            f"fresh: POST field order mismatch: {[name for name, _ in fields]!r}"
        )
    values = dict(fields)
    if not (
        values["d2l_hitCode"].startswith("1234567890")
        and values["d2l_hitCode"].endswith("2")
        and values["d2l_hitCode"][10:-1].isdigit()
    ):
        raise AssertionError(f"fresh: unexpected hit code {values['d2l_hitCode']!r}")
    expected_values = {
        "d2l_action": "Custom",
        "d2l_actionparam": "1",
        "d2l_rf": "",
        "d2l_controlMapPrev": '{"ID":{},"SID":{}}',
        "hps": "",
        "drc": "0",
        "LockDownBrowserUrl": "0",
        "LockDownBrowserLaunchTimeout": "0",
        "d2l_controlMap": "[{},{}]",
        "d2l_state": '[{"1":["pagenum"]},[]]',
        "d2l_referrer": "SESSION_SENTINEL",
        "d2l_multiedit": '{"Controls":[]}',
        "d2l_stateScopes": '{"1":["pagenum"]}',
        "d2l_stateGroups": "",
        "d2l_statePageId": "77",
    }
    for name, wanted in expected_values.items():
        if values[name] != wanted:
            raise AssertionError(
                f"fresh: POST field {name} mismatch: {values[name]!r} != {wanted!r}"
            )
    _check_fresh_cursor(tc, cookies, secrets)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "attempt_id": data["attempt_id"],
        "page": data["page"],
    }


@case(
    "ATT-01-attempt-start-continue",
    "learner attempt start continues the saved attempt on its current page without starting another",
    "ATT-01",
)
def att_01_attempt_start_continue(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(first, 0, "continue-fresh")
    first_data = parse_success(tc, first, "continue-fresh")
    if (
        first_data.get("attempt_id") != 30
        or first_data.get("page") != 1
        or first_data.get("resumed") is not False
    ):
        raise AssertionError(f"continue-fresh: unexpected first start: {first_data!r}")
    _check_fresh_cursor(tc, cookies, secrets)

    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_attempt_flow(
        tc,
        continue_summary,
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(result, 0, "continue")
    if result.stderr != "":
        raise AssertionError(f"continue: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, "continue")
    expected_data = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 2,
        "questions": [
            {
                "question_id": 103,
                "number": 2,
                "text": "Pick the right answer.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Answer o1"},
                    {"choice_id": "o2", "text": "Answer o2"},
                ],
                "selected_choice_ids": [],
                "blanks": [],
                "images": [],
                "saved": False,
            }
        ],
        "has_next_control": False,
        "has_previous_control": False,
        "resumed": True,
        "quiz": {
            "name": "Week 3",
            "forward_only": False,
            "attempts_allowed": 2,
            "time_limit_minutes": None,
        },
        "timer": None,
    }
    if data != expected_data:
        raise AssertionError(f"continue: success data mismatch: {data!r} != {expected_data!r}")
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", SUMMARY_PATH),
        ("POST", paths["post"]),
        ("GET", paths["outer"]),
        ("GET", paths["inner"]),
        ("GET", paths["process"]),
        ("GET", paths["frame"]),
        ("GET", paths["timer"]),
        ("GET", paths["learner_page"]),
    ]
    assert_requests(result, expected_requests, "continue", cookies=cookies)
    post = result.requests[3]
    if post.headers.get("origin") != ORIGIN:
        raise AssertionError(f"continue: POST Origin mismatch: {post.headers.get('origin')!r}")
    if post.headers.get("referer") != ORIGIN + SUMMARY_PATH:
        raise AssertionError(f"continue: POST Referer mismatch: {post.headers.get('referer')!r}")
    fields = dict(_multipart_fields(post))
    if (
        fields.get("d2l_action") != "Custom"
        or fields.get("d2l_actionparam") != "1"
        or fields.get("d2l_referrer") != "SESSION_SENTINEL"
    ):
        raise AssertionError(f"continue: POST fields mismatch: {fields!r}")
    expected_cursor = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": 2,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 2,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    cursor_path = tc.config / "learner-10-20.json"
    state = _decrypt_cursor(tc, cursor_path)
    if state != expected_cursor:
        raise AssertionError(f"continue: cursor state mismatch: {state!r} != {expected_cursor!r}")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "attempt_id": data["attempt_id"],
        "page": data["page"],
        "resumed": data["resumed"],
        "tab_id": state["tab_id"],
    }


@case(
    "ATT-01-attempt-start-fresh-human",
    "learner attempt start prints the fresh attempt result as pretty JSON in human mode",
    "ATT-01",
)
def att_01_attempt_start_fresh_human(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=False, allow_real_native=True))
    expect_exit(result, 0, "fresh-human")
    if result.stderr != "":
        raise AssertionError(f"fresh-human: unexpected stderr: {result.stderr[:500]!r}")
    expected = _expected_start_data(page=1, question_id=101, number=1, resumed=False)
    expected_stdout = json.dumps(expected, indent=2, ensure_ascii=False) + "\n"
    if result.stdout != expected_stdout:
        raise AssertionError(
            f"fresh-human: stdout mismatch: {result.stdout[:2000]!r}"
        )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", POST_SUMMARY),
            ("GET", START_OUTER),
            ("GET", START_INNER),
            ("GET", START_PROCESS),
            ("GET", ATTEMPT_FRAME),
            ("GET", TIMER_ROUTE),
            ("GET", PAGE_ROUTE),
        ],
        "fresh-human",
        cookies=cookies,
    )
    _check_fresh_cursor(tc, cookies, secrets, tag="fresh-human")
    return {"attempt_id": 30, "page": 1, "stdout_bytes": len(result.stdout)}


@case(
    "ATT-01-attempt-start-continue-human",
    "learner attempt start prints the continued attempt result as pretty JSON in human mode",
    "ATT-01",
)
def att_01_attempt_start_continue_human(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(first, 0, "continue-human-setup")
    _check_fresh_cursor(tc, cookies, secrets, tag="continue-human-setup")
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_attempt_flow(
        tc,
        continue_summary,
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=False, allow_real_native=True))
    expect_exit(result, 0, "continue-human")
    if result.stderr != "":
        raise AssertionError(f"continue-human: unexpected stderr: {result.stderr[:500]!r}")
    expected = _expected_start_data(page=2, question_id=103, number=2, resumed=True)
    expected_stdout = json.dumps(expected, indent=2, ensure_ascii=False) + "\n"
    if result.stdout != expected_stdout:
        raise AssertionError(
            f"continue-human: stdout mismatch: {result.stdout[:2000]!r}"
        )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        "continue-human",
        cookies=cookies,
    )
    expected_cursor = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": 2,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 2,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    state = _decrypt_cursor(tc, tc.config / "learner-10-20.json")
    if state != expected_cursor:
        raise AssertionError(
            f"continue-human: cursor state mismatch: {state!r} != {expected_cursor!r}"
        )
    return {"attempt_id": 30, "page": 2, "stdout_bytes": len(result.stdout)}


@case(
    "ATT-01-attempt-start-enforced-timer-guard",
    "learner attempt start blocks enforced timer settings before dispatch in native (temporary non-parity guard; reference starts the timed attempt)",
    "ATT-01",
    native_fixture_sha256=LEGACY_TIMER_GUARD_FIXTURE_SHA256,
)
def att_01_attempt_start_enforced_timer_guard(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    cursor_path = tc.config / "learner-10-20.json"

    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    setup = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(setup, 0, "enforced-guard-setup")
    setup_data = parse_success(tc, setup, "enforced-guard-setup")
    if setup_data.get("attempt_id") != 30 or setup_data.get("page") != 1:
        raise AssertionError(
            f"enforced-guard-setup: unexpected start data: {setup_data!r}"
        )
    before_bytes = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    config_before = _state_without_locks(tc.config)

    def _expected_ends_at(started_seconds: int) -> str:
        return (
            datetime.fromtimestamp(started_seconds + 240, timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

    def _assert_timer(
        label: str,
        timer: Any,
        started_seconds: int,
    ) -> None:
        expected_keys = {"limit_seconds", "seconds_left", "ends_at", "auto_submit"}
        if not isinstance(timer, dict) or set(timer) != expected_keys:
            raise AssertionError(f"{label}: timer shape mismatch: {timer!r}")
        seconds_left = timer.get("seconds_left")
        if (
            timer.get("limit_seconds") != 240
            or timer.get("auto_submit") is not True
            or timer.get("ends_at") != _expected_ends_at(started_seconds)
            or type(seconds_left) is not int
            or not 0 <= seconds_left <= 240
        ):
            raise AssertionError(f"{label}: timer values mismatch: {timer!r}")

    started_seconds = int(time.time()) - 5
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_attempt_flow(
        tc,
        continue_summary,
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
        settings=enforced_settings,
        timer_header=_timer_header(
            attempt_id=30,
            enforced=True,
            started_seconds=started_seconds,
        ),
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    if tc.is_native:
        tag = _assertion_label(tc, "enforced-timer-continue", ASSERT_INTENTIONAL_DIVERGENCE)
        expect_exit(result, 1, tag)
        doc = parse_json_document(result.stdout)
        expected_error = {
            "ok": False,
            "error": {"code": "refused", "message": REFUSE_START_TIMED},
        }
        if doc != expected_error:
            raise AssertionError(
                f"{tag}: refusal document mismatch: {doc!r} != {expected_error!r}"
            )
        if stderr_error_line(result) != REFUSE_START_TIMED:
            raise AssertionError(f"{tag}: stderr mismatch: {result.stderr!r}")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", QUIZ_DETAIL_PATH)],
            tag,
            cookies=cookies,
        )
        if cursor_path.read_bytes() != before_bytes:
            raise AssertionError(f"{tag}: native changed the existing cursor")
        if _decrypt_cursor(tc, cursor_path) != before_state:
            raise AssertionError(f"{tag}: native altered the existing cursor state")
        if _state_without_locks(tc.config) != config_before:
            raise AssertionError(f"{tag}: native changed config storage")
        native_continue_requests = [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ]
    else:
        tag = _assertion_label(tc, "enforced-timer-continue", ASSERT_REFERENCE_BASELINE)
        expect_exit(result, 0, tag)
        if result.stderr != "":
            raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
        data = parse_success(tc, result, tag)
        _assert_timer(tag, data.get("timer"), started_seconds)
        if (
            data.get("attempt_id") != 30
            or data.get("page") != 2
            or data.get("resumed") is not True
            or data.get("quiz", {}).get("time_limit_minutes") != 4
        ):
            raise AssertionError(f"{tag}: unexpected timed continue data: {data!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
                ("POST", paths["post"]),
                ("GET", paths["outer"]),
                ("GET", paths["inner"]),
                ("GET", paths["process"]),
                ("GET", paths["frame"]),
                ("GET", paths["timer"]),
                ("GET", paths["learner_page"]),
            ],
            tag,
            cookies=cookies,
        )
        state = _decrypt_cursor(tc, cursor_path)
        stored_timer = state.get("timer")
        if (
            state.get("status") != "active"
            or state.get("attempt_id") != 30
            or state.get("page") != 2
            or not isinstance(stored_timer, dict)
            or stored_timer.get("limit_seconds") != 240
            or stored_timer.get("ends_at") != float(started_seconds + 240)
            or stored_timer.get("auto_submit") is not True
            or type(stored_timer.get("clock_offset")) not in (int, float)
            or not 0 <= stored_timer.get("clock_offset") <= 5
        ):
            raise AssertionError(f"{tag}: unexpected timed cursor: {state!r}")
        reference_continue_timer = data["timer"]

    invalid_settings = {
        **enforced_settings,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 0},
    }
    install_routes(tc, _start_routes(_summary_page(), settings=invalid_settings))
    invalid_before = cursor_path.read_bytes()
    invalid_config_before = _state_without_locks(tc.config)
    invalid = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    invalid_tag = _assertion_label(tc, "enforced-guard-invalid-settings", ASSERT_PARITY)
    expect_exit(invalid, 1, invalid_tag)
    invalid_doc = parse_json_document(invalid.stdout)
    expected_invalid = (
        {"ok": False, "error": {"code": "validation", "message": SETTINGS_MESSAGE}}
        if tc.is_native
        else {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": SETTINGS_MESSAGE,
        }
    )
    if invalid_doc != expected_invalid:
        raise AssertionError(
            f"{invalid_tag}: invalid time settings document mismatch: "
            f"{invalid_doc!r} != {expected_invalid!r}"
        )
    if invalid.stderr != SETTINGS_MESSAGE + "\n":
        raise AssertionError(f"{invalid_tag}: stderr mismatch: {invalid.stderr!r}")
    assert_requests(
        invalid,
        [("GET", WHOAMI_PATH), ("GET", QUIZ_DETAIL_PATH)],
        invalid_tag,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != invalid_before:
        raise AssertionError(f"{invalid_tag}: changed the existing cursor")
    if _state_without_locks(tc.config) != invalid_config_before:
        raise AssertionError(f"{invalid_tag}: changed config storage")

    cursor_path.unlink(missing_ok=True)
    fresh_config_before = _state_without_locks(tc.config)
    fresh_started = int(time.time()) - 5
    fresh_paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=31,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_header(
            attempt_id=31,
            enforced=True,
            started_seconds=fresh_started,
        ),
    )
    fresh = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    if tc.is_native:
        tag = _assertion_label(tc, "enforced-timer-fresh", ASSERT_INTENTIONAL_DIVERGENCE)
        expect_exit(fresh, 1, tag)
        doc = parse_json_document(fresh.stdout)
        expected_error = {
            "ok": False,
            "error": {"code": "refused", "message": REFUSE_START_TIMED},
        }
        if doc != expected_error:
            raise AssertionError(
                f"{tag}: refusal document mismatch: {doc!r} != {expected_error!r}"
            )
        if stderr_error_line(fresh) != REFUSE_START_TIMED:
            raise AssertionError(f"{tag}: stderr mismatch: {fresh.stderr!r}")
        assert_requests(
            fresh,
            [("GET", WHOAMI_PATH), ("GET", QUIZ_DETAIL_PATH)],
            tag,
            cookies=cookies,
        )
        if cursor_path.exists():
            raise AssertionError(f"{tag}: native created a learner cursor")
        if _state_without_locks(tc.config) != fresh_config_before:
            raise AssertionError(f"{tag}: native changed config storage")
        return {
            "assertion_classification": ASSERT_INTENTIONAL_DIVERGENCE,
            "parity": False,
            "temporary_guard": True,
            "att16_parity": False,
            "target_role": "native-pre-dispatch-safety-guard",
            "divergence": (
                "native refuses enforced time limit settings before summary GET, cursor "
                "mutation, start POST or process GET; reference starts or continues the "
                "timed attempt and records the timer"
            ),
            "native_outcome": "refused-before-dispatch",
            "continue_requests": native_continue_requests,
            "continue_cursor_preserved": True,
            "invalid_settings_cursor_preserved": True,
            "fresh_requests": [
                f"{request.method} {request.path}"
                + (f"?{request.query}" if request.query else "")
                for request in fresh.requests
            ],
            "fresh_cursor_created": False,
        }

    tag = _assertion_label(tc, "enforced-timer-fresh", ASSERT_REFERENCE_BASELINE)
    expect_exit(fresh, 0, tag)
    if fresh.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {fresh.stderr[:500]!r}")
    fresh_data = parse_success(tc, fresh, tag)
    _assert_timer(tag, fresh_data.get("timer"), fresh_started)
    if (
        fresh_data.get("attempt_id") != 31
        or fresh_data.get("page") != 1
        or fresh_data.get("resumed") is not False
        or fresh_data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(f"{tag}: unexpected timed fresh data: {fresh_data!r}")
    assert_requests(
        fresh,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", fresh_paths["post"]),
            ("GET", fresh_paths["outer"]),
            ("GET", fresh_paths["inner"]),
            ("GET", fresh_paths["process"]),
            ("GET", fresh_paths["frame"]),
            ("GET", fresh_paths["timer"]),
            ("GET", fresh_paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    fresh_state = _decrypt_cursor(tc, cursor_path)
    if (
        fresh_state.get("status") != "active"
        or fresh_state.get("attempt_id") != 31
        or fresh_state.get("page") != 1
        or not isinstance(fresh_state.get("timer"), dict)
    ):
        raise AssertionError(f"{tag}: unexpected timed fresh cursor: {fresh_state!r}")
    return {
        "assertion_classification": ASSERT_REFERENCE_BASELINE,
        "parity": False,
        "temporary_guard": True,
        "att16_parity": False,
        "target_role": "reference-timed-start-baseline",
        "divergence": (
            "reference continues an existing timed attempt and starts a fresh timed attempt "
            "with timer data; native temporarily refuses both before dispatch"
        ),
        "reference_outcome": "timed-start-success",
        "continue_timer": reference_continue_timer,
        "continue_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "invalid_settings_cursor_preserved": True,
        "fresh_timer": fresh_data["timer"],
        "fresh_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in fresh.requests
        ],
    }



@case(
    "ATT-16-attempt-start-enforced-timer-settings",
    "learner attempt start continues and starts REST-enforced timed attempts with the deadline in the cursor",
    "ATT-16",
)
def att_16_attempt_start_enforced_timer_settings(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    cursor_path = tc.config / "learner-10-20.json"

    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    setup = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    setup_tag = _assertion_label(tc, "enforced-timer-setup", ASSERT_PARITY)
    expect_exit(setup, 0, setup_tag)
    setup_data = parse_success(tc, setup, setup_tag)
    if setup_data.get("attempt_id") != 30 or setup_data.get("page") != 1:
        raise AssertionError(
            f"{setup_tag}: unexpected start data: {setup_data!r}"
        )

    def _expected_ends_at(started_seconds: int) -> str:
        return (
            datetime.fromtimestamp(started_seconds + 240, timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

    def _assert_timer(
        label: str,
        timer: Any,
        started_seconds: int,
    ) -> None:
        expected_keys = {"limit_seconds", "seconds_left", "ends_at", "auto_submit"}
        if not isinstance(timer, dict) or set(timer) != expected_keys:
            raise AssertionError(f"{label}: timer shape mismatch: {timer!r}")
        seconds_left = timer.get("seconds_left")
        if (
            timer.get("limit_seconds") != 240
            or timer.get("auto_submit") is not True
            or timer.get("ends_at") != _expected_ends_at(started_seconds)
            or type(seconds_left) is not int
            or not 0 <= seconds_left <= 240
        ):
            raise AssertionError(f"{label}: timer values mismatch: {timer!r}")

    started_seconds = int(time.time()) - 5
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_attempt_flow(
        tc,
        continue_summary,
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
        settings=enforced_settings,
        timer_header=_timer_header(
            attempt_id=30,
            enforced=True,
            started_seconds=started_seconds,
        ),
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tag = _assertion_label(tc, "enforced-timer-continue", ASSERT_PARITY)
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, tag)
    _assert_timer(tag, data.get("timer"), started_seconds)
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 2
        or data.get("resumed") is not True
        or data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(f"{tag}: unexpected timed continue data: {data!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    state = _decrypt_cursor(tc, cursor_path)
    stored_timer = state.get("timer")
    if (
        state.get("status") != "active"
        or state.get("attempt_id") != 30
        or state.get("page") != 2
        or not isinstance(stored_timer, dict)
        or stored_timer.get("limit_seconds") != 240
        or stored_timer.get("ends_at") != float(started_seconds + 240)
        or stored_timer.get("auto_submit") is not True
        or type(stored_timer.get("clock_offset")) not in (int, float)
        or not 0 <= stored_timer.get("clock_offset") <= 5
    ):
        raise AssertionError(f"{tag}: unexpected timed cursor: {state!r}")
    continue_timer = data["timer"]

    invalid_settings = {
        **enforced_settings,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 0},
    }
    install_routes(tc, _start_routes(_summary_page(), settings=invalid_settings))
    invalid_before = cursor_path.read_bytes()
    invalid_config_before = _state_without_locks(tc.config)
    invalid = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    invalid_tag = _assertion_label(tc, "enforced-timer-invalid-settings", ASSERT_PARITY)
    expect_exit(invalid, 1, invalid_tag)
    invalid_doc = parse_json_document(invalid.stdout)
    expected_invalid = (
        {"ok": False, "error": {"code": "validation", "message": SETTINGS_MESSAGE}}
        if tc.is_native
        else {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": SETTINGS_MESSAGE,
        }
    )
    if invalid_doc != expected_invalid:
        raise AssertionError(
            f"{invalid_tag}: invalid time settings document mismatch: "
            f"{invalid_doc!r} != {expected_invalid!r}"
        )
    if invalid.stderr != SETTINGS_MESSAGE + "\n":
        raise AssertionError(f"{invalid_tag}: stderr mismatch: {invalid.stderr!r}")
    assert_requests(
        invalid,
        [("GET", WHOAMI_PATH), ("GET", QUIZ_DETAIL_PATH)],
        invalid_tag,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != invalid_before:
        raise AssertionError(f"{invalid_tag}: changed the existing cursor")
    if _state_without_locks(tc.config) != invalid_config_before:
        raise AssertionError(f"{invalid_tag}: changed config storage")

    cursor_path.unlink(missing_ok=True)
    fresh_started = int(time.time()) - 5
    fresh_paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=31,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_header(
            attempt_id=31,
            enforced=True,
            started_seconds=fresh_started,
        ),
    )
    fresh = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tag = _assertion_label(tc, "enforced-timer-fresh", ASSERT_PARITY)
    expect_exit(fresh, 0, tag)
    if fresh.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {fresh.stderr[:500]!r}")
    fresh_data = parse_success(tc, fresh, tag)
    _assert_timer(tag, fresh_data.get("timer"), fresh_started)
    if (
        fresh_data.get("attempt_id") != 31
        or fresh_data.get("page") != 1
        or fresh_data.get("resumed") is not False
        or fresh_data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(f"{tag}: unexpected timed fresh data: {fresh_data!r}")
    assert_requests(
        fresh,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", fresh_paths["post"]),
            ("GET", fresh_paths["outer"]),
            ("GET", fresh_paths["inner"]),
            ("GET", fresh_paths["process"]),
            ("GET", fresh_paths["frame"]),
            ("GET", fresh_paths["timer"]),
            ("GET", fresh_paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    fresh_state = _decrypt_cursor(tc, cursor_path)
    fresh_timer = fresh_state.get("timer")
    if (
        fresh_state.get("status") != "active"
        or fresh_state.get("attempt_id") != 31
        or fresh_state.get("page") != 1
        or not isinstance(fresh_timer, dict)
        or fresh_timer.get("limit_seconds") != 240
        or fresh_timer.get("ends_at") != float(fresh_started + 240)
        or fresh_timer.get("auto_submit") is not True
        or type(fresh_timer.get("clock_offset")) not in (int, float)
        or not 0 <= fresh_timer.get("clock_offset") <= 5
    ):
        raise AssertionError(f"{tag}: unexpected timed fresh cursor: {fresh_state!r}")
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "continue_timer": continue_timer,
        "continue_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "invalid_settings_cursor_preserved": True,
        "fresh_timer": fresh_data["timer"],
        "fresh_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in fresh.requests
        ],
    }


@case(
    "ATT-01-attempt-start-kept-not-continuable",
    "learner attempt start refuses instead of starting a new attempt when the saved one cannot continue",
    "ATT-01",
)
def att_01_attempt_start_kept_not_continuable(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(first, 0, "kept-fresh")
    first_data = parse_success(tc, first, "kept-fresh")
    if first_data.get("attempt_id") != 30 or first_data.get("page") != 1:
        raise AssertionError(f"kept-fresh: unexpected first start: {first_data!r}")
    cursor_path = tc.config / "learner-10-20.json"
    before = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    routes = _start_routes(
        _summary_page(can_take="false", start="false", resume="false", button=None)
    )
    install_routes(tc, routes)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, result, "kept-not-continuable", NOT_CONTINUABLE_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "kept-not-continuable",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before:
        raise AssertionError("kept-not-continuable: learner cursor bytes changed")
    if _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError("kept-not-continuable: learner cursor state changed")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "refusal": NOT_CONTINUABLE_MESSAGE,
    }


@case(
    "ATT-01-attempt-start-pending-state",
    "learner attempt start refuses a new attempt for an unknown start and does not touch another account's pending state",
    "ATT-01",
)
def att_01_attempt_start_pending_state(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()

    install_routes(tc, _start_routes(_summary_page()))
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, result, "pending-start-no-id", START_NO_ID_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "pending-start-no-id",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before:
        raise AssertionError("pending-start-no-id: learner cursor bytes changed")

    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": 9999}),
        },
    )
    result_other = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, result_other, "pending-other-account", OTHER_UNSETTLED_MESSAGE)
    assert_requests(
        result_other,
        [("GET", WHOAMI_PATH)],
        "pending-other-account",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before:
        raise AssertionError("pending-other-account: learner cursor bytes changed")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "other_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result_other.requests
        ],
        "refusals": [START_NO_ID_MESSAGE, OTHER_UNSETTLED_MESSAGE],
    }


@case(
    "ATT-01-attempt-start-different-attempt",
    "learner attempt start refuses to take over a different attempt when continuing the saved one",
    "ATT-01",
)
def att_01_attempt_start_different_attempt(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(first, 0, "different-fresh")
    first_data = parse_success(tc, first, "different-fresh")
    if first_data.get("attempt_id") != 30 or first_data.get("page") != 1:
        raise AssertionError(f"different-fresh: unexpected first start: {first_data!r}")
    cursor_path = tc.config / "learner-10-20.json"
    _check_fresh_cursor(tc, cookies, _secrets)
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_attempt_flow(
        tc,
        continue_summary,
        page=2,
        attempt_id=31,
        resume=True,
        process_tab_id=None,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, result, "different-attempt", OTHER_ATTEMPT_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        "different-attempt",
        cookies=cookies,
    )
    expected_cursor = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "uncertain",
        "operation": "start",
        "attempt_id": 30,
        "page": 1,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    state = _decrypt_cursor(tc, cursor_path)
    if state != expected_cursor:
        raise AssertionError(
            f"different-attempt: cursor state mismatch: {state!r} != {expected_cursor!r}"
        )
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "refusal": OTHER_ATTEMPT_MESSAGE,
        "kept_attempt_id": state["attempt_id"],
    }


@case(
    "ATT-01-attempt-start-corrupt-cursor-replaced",
    "learner attempt start replaces a corrupt saved cursor with a verified fresh attempt",
    "ATT-01",
)
def att_01_attempt_start_corrupt_cursor_replaced(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    cursor_path = tc.config / "learner-10-20.json"
    cursor_path.write_text("not a sealed checkpoint", encoding="utf-8")
    cursor_path.chmod(0o600)
    before = cursor_path.read_bytes()
    if tc.is_native:
        tag = _assertion_label(tc, "corrupt-cursor", ASSERT_INTENTIONAL_DIVERGENCE)
        _install_attempt_flow(
            tc,
            _summary_page(),
            page=1,
            attempt_id=30,
            resume=False,
            process_tab_id=TAB_ID,
        )
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        _assert_start_error(
            tc,
            result,
            "corrupt-cursor",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="storage",
            native_message=CHECKPOINT_UNREADABLE_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(f"{tag}: native contacted the fixture: {len(result.requests)}")
        if cursor_path.read_bytes() != before:
            raise AssertionError(f"{tag}: native changed the unreadable cursor")
        if (cursor_path.stat().st_mode & 0o777) != 0o600:
            raise AssertionError(f"{tag}: native changed the unreadable cursor mode")
        return {
            "assertion_classification": ASSERT_INTENTIONAL_DIVERGENCE,
            "parity": False,
            "target_role": "native-protective-behavior",
            "divergence": (
                "native refuses unreadable ciphertext before network and preserves its bytes; "
                "the reference replaces it with a verified fresh attempt"
            ),
            "native_outcome": "storage-refusal",
            "requests": [],
            "cursor_preserved": True,
        }
    tag = _assertion_label(tc, "corrupt-cursor", ASSERT_REFERENCE_BASELINE)
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, tag)
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not False
    ):
        raise AssertionError(f"{tag}: unexpected data: {data!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    _check_fresh_cursor(tc, cookies, secrets, tag=tag)
    return {
        "assertion_classification": ASSERT_REFERENCE_BASELINE,
        "parity": False,
        "replaced_attempt_id": data["attempt_id"],
        "replaced_page": data["page"],
    }


@case(
    "ATT-01-attempt-start-locked-cursor",
    "learner attempt start refuses a cursor its current key cannot open (intentional divergence from reference duplicate-start, not parity)",
    "ATT-01",
)
def att_01_attempt_start_locked_cursor(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    seed_cookies(tc, cookies, passphrase=NEW_PASSPHRASE)
    if cursor_path.read_bytes() != before:
        raise AssertionError("locked-cursor: resealing the session changed the cursor")
    config_before = _state_without_locks(tc.config)
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=31,
        resume=False,
        process_tab_id=TAB_ID,
    )
    result = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        passphrase=NEW_PASSPHRASE,
    )
    if tc.is_native:
        tag = _assertion_label(tc, "locked-cursor", ASSERT_INTENTIONAL_DIVERGENCE)
        _assert_start_error(
            tc,
            result,
            "locked-cursor",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="storage",
            native_message=CHECKPOINT_UNREADABLE_MESSAGE,
            reference_message=REFERENCE_GENERIC_ERROR,
        )
        if result.requests:
            raise AssertionError(
                f"{tag}: native contacted the fixture: {len(result.requests)}"
            )
        if cursor_path.read_bytes() != before:
            raise AssertionError(f"{tag}: native changed the locked cursor")
        if _decrypt_cursor(tc, cursor_path) != old_state:
            raise AssertionError(f"{tag}: native altered the old sealed state")
        if _state_without_locks(tc.config) != config_before:
            raise AssertionError(f"{tag}: native changed config storage")
        return {
            "assertion_classification": ASSERT_INTENTIONAL_DIVERGENCE,
            "parity": False,
            "target_role": "native-protective-behavior",
            "divergence": (
                "native refuses storage before network and preserves the sealed cursor; "
                "the reference treats the locked cursor as absent, overwrites it, and "
                "posts a second graded start"
            ),
            "native_outcome": "storage-refusal",
            "requests": [],
            "cursor_preserved": True,
        }
    tag = _assertion_label(tc, "locked-cursor-reference", ASSERT_REFERENCE_BASELINE)
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(
            f"{tag}: unexpected stderr: {result.stderr[:500]!r}"
        )
    data = parse_success(tc, result, tag)
    if (
        data.get("attempt_id") != 31
        or data.get("page") != 1
        or data.get("resumed") is not False
    ):
        raise AssertionError(f"{tag}: unexpected data: {data!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    if cursor_path.read_bytes() == before:
        raise AssertionError(f"{tag}: cursor was not replaced")
    new_state = _decrypt_cursor(tc, cursor_path, passphrase=NEW_PASSPHRASE)
    if (
        new_state.get("status") != "active"
        or new_state.get("attempt_id") != 31
        or new_state.get("page") != 1
    ):
        raise AssertionError(
            f"{tag}: unexpected replacement cursor: {new_state!r}"
        )
    return {
        "assertion_classification": ASSERT_REFERENCE_BASELINE,
        "parity": False,
        "target_role": "reference-hazard-baseline",
        "divergence": (
            "reference treats the locked cursor as absent, overwrites it, and posts "
            "attempt 31 (duplicate graded start); native intentionally refuses instead"
        ),
        "reference_outcome": "replaced-locked-cursor-and-posted",
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "replacement_attempt_id": new_state["attempt_id"],
    }


@case(
    "ATT-01-attempt-start-cursor-without-key",
    "learner attempt start refuses before reading a cursor when no storage key source is available (parity on refusal, target-specific message)",
    "ATT-01",
)
def att_01_attempt_start_cursor_without_key(tc: Any) -> dict[str, Any]:
    _cookies, _secrets = seed_cookies(tc)
    tag = _assertion_label(tc, "no-key-cursor", ASSERT_PARITY_MESSAGE_MAPPING)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    install_routes(tc, _start_routes(_summary_page()))
    config_before = _state_without_locks(tc.config)
    result = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        passphrase=None,
    )
    _assert_start_error(
        tc,
        result,
        "no-key-cursor",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="storage",
        native_message=NO_KEY_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    if result.requests:
        raise AssertionError(
            f"{tag}: contacted the fixture without a key: {len(result.requests)}"
        )
    if cursor_path.read_bytes() != before:
        raise AssertionError(f"{tag}: cursor bytes changed")
    if _decrypt_cursor(tc, cursor_path) != old_state:
        raise AssertionError(f"{tag}: sealed cursor state changed")
    if _state_without_locks(tc.config) != config_before:
        raise AssertionError(f"{tag}: config tree changed")
    return {
        "assertion_classification": ASSERT_PARITY_MESSAGE_MAPPING,
        "parity": True,
        "outcome": "storage-refusal-before-network",
        "target_message_mapping": (
            "native reports the missing key source; reference sanitizes to Command failed."
        ),
        "requests": [],
        "cursor_preserved": True,
    }


@case(
    "ATT-01-attempt-start-unsafe-cursor-path",
    "learner attempt start refuses an unsafe cursor path before network (intentional stricter divergence, not parity)",
    "ATT-01",
)
def att_01_attempt_start_unsafe_cursor_path(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    tag = _assertion_label(tc, "unsafe-cursor", classification)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    outside = tc.root / "outside-cursor.json"
    outside.write_bytes(before)
    outside.chmod(0o600)
    cursor_path.unlink()
    cursor_path.symlink_to(outside)
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=31,
        resume=False,
        process_tab_id=TAB_ID,
    )
    config_before = _state_without_locks(tc.config)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_start_error(
        tc,
        result,
        "unsafe-cursor",
        classification=classification,
        native_code="storage",
        native_message=STORE_ERROR_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    if tc.is_native:
        if result.requests:
            raise AssertionError(
                f"{tag}: native contacted the fixture: {len(result.requests)}"
            )
    else:
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", QUIZ_DETAIL_PATH),
                ("GET", SUMMARY_PATH),
            ],
            tag,
            cookies=cookies,
        )
    if not cursor_path.is_symlink() or os.readlink(cursor_path) != str(outside):
        raise AssertionError(f"{tag}: cursor symlink was replaced")
    if cursor_path.read_bytes() != before or outside.read_bytes() != before:
        raise AssertionError(f"{tag}: linked cursor bytes changed")
    if _decrypt_cursor(tc, outside) != old_state:
        raise AssertionError(f"{tag}: linked cursor state changed")
    if _state_without_locks(tc.config) != config_before:
        raise AssertionError(f"{tag}: config tree changed")
    return {
        "assertion_classification": classification,
        "parity": False,
        "target_role": (
            "native-protective-behavior" if tc.is_native else "reference-hazard-baseline"
        ),
        "divergence": (
            "native refuses storage before any network request; reference performs "
            "whoami, quiz and summary GETs before failing prior to POST; both preserve "
            "the symlink and sealed bytes"
        ),
        "outcome": "storage-refusal" if tc.is_native else "reference-failed-before-post",
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "symlink_preserved": True,
    }


@case(
    "ATT-01-attempt-start-busy-lock",
    "learner attempt start refuses while another process holds the quiz attempt lock",
    "ATT-01",
)
def att_01_attempt_start_busy_lock(tc: Any) -> dict[str, Any]:
    _cookies, _secrets = seed_cookies(tc)
    tag = _assertion_label(tc, "busy-lock", ASSERT_PARITY)
    cursor_path = _create_uncertain_start_cursor(tc)
    before = cursor_path.read_bytes()
    old_state = _decrypt_cursor(tc, cursor_path)
    install_routes(tc, _start_routes(_summary_page()))
    config_before = _state_without_locks(tc.config)
    lock_path = tc.config / "learner-10-20.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    _assert_start_error(
        tc,
        result,
        "busy-lock",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=BUSY_LOCK_MESSAGE,
        reference_message=BUSY_LOCK_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: contacted the fixture: {len(result.requests)}")
    if cursor_path.read_bytes() != before:
        raise AssertionError(f"{tag}: cursor bytes changed")
    if _decrypt_cursor(tc, cursor_path) != old_state:
        raise AssertionError(f"{tag}: cursor state changed")
    if _state_without_locks(tc.config) != config_before:
        raise AssertionError(f"{tag}: config tree changed")
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "outcome": "refused-while-locked",
        "requests": [],
        "cursor_preserved": True,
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
