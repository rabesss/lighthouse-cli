"""Differential safety cases for learner quiz attempt start (ATT-02)."""
from __future__ import annotations

import fcntl
import os
import signal
import stat
import subprocess
import time
from html import escape
from pathlib import Path
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    NOT_CONTINUABLE_MESSAGE,
    OTHER_UNSETTLED_MESSAGE,
    POST_SUMMARY,
    QUIZ_DETAIL_PATH,
    START_NO_ID_MESSAGE,
    SUMMARY_PATH,
    SUMMARY_ROUTE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_refusal,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _check_fresh_cursor,
    _decrypt_cursor,
    _hidden_inputs,
    _learner_page,
    _page_route,
    _process_page,
    _start_routes,
    _summary_page,
    _timer_header,
    _timer_route,
    start_argv,
)
from write_parity.support import (
    DropConnection,
    Reply,
    Result,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    mute_fixture_errors,
    parse_success,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()

CURSOR_NAME = "learner-10-20.json"
LOCK_NAME = "learner-10-20.lock"
START_UNKNOWN_MESSAGE = "Quiz start could not be verified. Read the quiz state before starting again."
REFUSE_START_LEARNER_FORM = (
    "This quiz page is not one the CLI can send as a browser would, so nothing was sent. "
    "Answer it in Brightspace in a browser."
)
NOT_CURRENT_MESSAGE = (
    "Brightspace did not return a supported current page of this attempt. "
    "If the attempt changed elsewhere, run attempt start to continue it where Brightspace has it."
)
FRESH_INTENT = {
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
IDENTITY_SEALED_NO_VIEW = {
    **FRESH_INTENT,
    "attempt_id": 30,
    "page": 1,
    "tab_id": TAB_ID,
    "frame_page": 1,
}
KEPT_INTENT = {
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
CONTINUE_ACTIVE_CURSOR = {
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


def _install_flow(
    tc: Any,
    summary: bytes,
    *,
    post: Any = None,
    page: int = 1,
    attempt_id: int = 30,
    resume: bool = False,
    process_tab_id: str | None = TAB_ID,
    on_frame: Any = None,
    overrides: dict[str, Any] | None = None,
) -> dict[str, str]:
    query = f"ou=10&qi=20&isprv=&fromQB=0&inProgress={1 if resume else 0}"
    outer = f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"
    inner = f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"
    process = f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"
    frame = _attempt_frame_route(page, attempt_id)
    timer = _timer_route(attempt_id)
    learner_page = _page_route(page, attempt_id)
    routes = _start_routes(summary)
    override = overrides or {}
    routes[("POST", SUMMARY_ROUTE)] = (
        post if post is not None else Reply(status=302, headers={"Location": outer})
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = override.get(
        "outer",
        text_reply(
            f'<iframe src="{escape(inner, quote=True)}"></iframe>',
            content_type="text/html; charset=utf-8",
        ),
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = override.get(
        "inner",
        text_reply(
            f'<iframe name="hiddenFrame" src="{escape(process, quote=True)}"></iframe>',
            content_type="text/html; charset=utf-8",
        ),
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = override.get(
        "process",
        text_reply(
            _process_page(attempt_id=attempt_id, page=page, tab_id=process_tab_id).decode(),
            content_type="text/html; charset=utf-8",
        ),
    )

    def _frame_route(_request: Any) -> Reply:
        if on_frame is not None:
            on_frame(_request)
        return text_reply(
            f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
            f'<iframe name="pageFrame" src="{escape(learner_page, quote=True)}"></iframe>',
            content_type="text/html; charset=utf-8",
        )

    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = override.get(
        "frame", _frame_route
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = override.get(
        "timer",
        text_reply(
            _timer_header(attempt_id=attempt_id).decode(), content_type="text/html; charset=utf-8"
        ),
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l")] = override.get(
        "learner_page",
        text_reply(
            _learner_page(
                page=page,
                attempt_id=attempt_id,
                question_id=101 if page == 1 else 101 + page,
                ordinal=page,
            ).decode(),
            content_type="text/html; charset=utf-8",
        ),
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


def _lock_state(lock_path: Path) -> dict[str, Any]:
    if not lock_path.exists():
        return {"exists": False}
    info: dict[str, Any] = {
        "exists": True,
        "regular": stat.S_ISREG(lock_path.lstat().st_mode),
        "mode": stat.S_IMODE(lock_path.lstat().st_mode),
    }
    if not info["regular"]:
        return info
    descriptor = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            info["busy"] = True
        else:
            info["busy"] = False
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)
    return info


def _observe_at_post(
    tc: Any,
    observed: dict[str, Any],
) -> None:
    cursor_path = tc.config / CURSOR_NAME
    lock_path = tc.config / LOCK_NAME
    cursor: dict[str, Any] = {"exists": cursor_path.exists()}
    if cursor_path.exists():
        cursor["regular"] = stat.S_ISREG(cursor_path.lstat().st_mode)
        cursor["mode"] = stat.S_IMODE(cursor_path.lstat().st_mode)
        if cursor["regular"]:
            raw = cursor_path.read_bytes()
            cursor["raw"] = raw
            cursor["state"] = _decrypt_cursor(tc, cursor_path)
    observed["cursor"] = cursor
    observed["lock"] = _lock_state(lock_path)


def _assert_cursor_sealed(
    cursor: dict[str, Any],
    expected_state: dict[str, Any],
    cookies: dict[str, str],
    label: str,
) -> None:
    if not cursor.get("exists"):
        raise AssertionError(f"{label}: learner cursor does not exist")
    if not cursor.get("regular"):
        raise AssertionError(f"{label}: learner cursor is not a regular file")
    if cursor.get("mode") != 0o600:
        raise AssertionError(f"{label}: learner cursor mode is {cursor.get('mode'):o}, not 0600")
    raw = cursor.get("raw")
    if not isinstance(raw, bytes):
        raise AssertionError(f"{label}: learner cursor bytes were not observed")
    for marker in (
        b'"actor_id"',
        b'"status"',
        b'"operation"',
        b'"attempt_id"',
        b"SESSION_SENTINEL",
    ):
        if marker in raw:
            raise AssertionError(f"{label}: learner cursor leaks plaintext marker {marker!r}")
    for value in cookies.values():
        if value.encode() in raw:
            raise AssertionError(f"{label}: learner cursor contains a plaintext cookie value")
    state = cursor.get("state")
    if state != expected_state:
        raise AssertionError(
            f"{label}: sealed learner intent mismatch: {state!r} != {expected_state!r}"
        )


def _assert_lock_busy(lock: dict[str, Any], label: str) -> None:
    if not lock.get("exists"):
        raise AssertionError(f"{label}: learner lock file does not exist during POST")
    if not lock.get("regular"):
        raise AssertionError(f"{label}: learner lock file is not a regular file")
    if lock.get("mode") != 0o600:
        raise AssertionError(f"{label}: learner lock mode is {lock.get('mode'):o}, not 0600")
    if lock.get("busy") is not True:
        raise AssertionError(f"{label}: learner lock was not held exclusively during POST")


def _assert_lock_free(tc: Any, label: str) -> dict[str, Any]:
    lock = _lock_state(tc.config / LOCK_NAME)
    if lock.get("exists") is not True:
        raise AssertionError(f"{label}: learner lock file does not exist after exit")
    if lock.get("regular") is not True:
        raise AssertionError(f"{label}: learner lock file is not a regular file")
    if lock.get("mode") != 0o600:
        raise AssertionError(f"{label}: learner lock mode is {lock.get('mode'):o}, not 0600")
    if lock.get("busy") is not False:
        raise AssertionError(f"{label}: learner lock was not released after exit: {lock!r}")
    return lock


def _assert_cursor_file(
    tc: Any,
    cookies: dict[str, str],
    expected_state: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    path = tc.config / CURSOR_NAME
    cursor: dict[str, Any] = {"exists": path.exists()}
    if path.exists():
        cursor["regular"] = stat.S_ISREG(path.lstat().st_mode)
        cursor["mode"] = stat.S_IMODE(path.lstat().st_mode)
        if cursor["regular"]:
            cursor["raw"] = path.read_bytes()
            cursor["state"] = _decrypt_cursor(tc, path)
    _assert_cursor_sealed(cursor, expected_state, cookies, label)
    return {"exists": True, "mode": cursor["mode"], "state": cursor["state"], "raw": cursor["raw"]}


@case(
    "ATT-02-attempt-start-intent-lock-fresh",
    "fresh attempt start holds the exclusive learner lock and a sealed actor-bound uncertain intent before POST",
    "ATT-02",
)
def att_02_attempt_start_intent_lock_fresh(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    summary = _summary_page()
    observed: dict[str, Any] = {}
    holder: dict[str, str] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        return Reply(status=302, headers={"Location": holder["outer"]})

    paths = _install_flow(tc, summary, post=_post)
    holder.update(paths)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "fresh-intent-lock", ASSERT_PARITY)
    expect_exit(result, 0, tagged)
    data = parse_success(tc, result, tagged)
    if data.get("attempt_id") != 30 or data.get("page") != 1:
        raise AssertionError(f"{tagged}: unexpected success data: {data!r}")
    _assert_cursor_sealed(observed.get("cursor", {}), FRESH_INTENT, cookies, tagged)
    _assert_lock_busy(observed.get("lock", {}), tagged)

    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10"),
        ("POST", paths["post"]),
        ("GET", paths["outer"]),
        ("GET", paths["inner"]),
        ("GET", paths["process"]),
        ("GET", paths["frame"]),
        ("GET", paths["timer"]),
        ("GET", paths["learner_page"]),
    ]
    assert_requests(result, expected_requests, tagged, cookies=cookies)
    _check_fresh_cursor(tc, cookies, secrets, tag=tagged)
    lock_after = _lock_state(tc.config / LOCK_NAME)
    if lock_after.get("exists") is not True or lock_after.get("busy") is not False:
        raise AssertionError(f"{tagged}: learner lock was not free after exit: {lock_after!r}")
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed["cursor"]["state"],
        "lock_at_post": observed["lock"],
        "lock_after": lock_after,
        "attempt_id": data["attempt_id"],
    }


@case(
    "ATT-02-attempt-start-intent-lock-continue",
    "continue attempt start holds the exclusive learner lock and seals kept-attempt uncertain intent before POST",
    "ATT-02",
)
def att_02_attempt_start_intent_lock_continue(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_flow(tc, _summary_page(), page=1, attempt_id=30, resume=False)
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(first, 0, "continue-setup")
    _check_fresh_cursor(tc, cookies, secrets, tag="continue-setup")

    summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    observed: dict[str, Any] = {}
    holder: dict[str, str] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        return Reply(status=302, headers={"Location": holder["outer"]})

    paths = _install_flow(
        tc,
        summary,
        post=_post,
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
    )
    holder.update(paths)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "continue-intent-lock", ASSERT_PARITY)
    expect_exit(result, 0, tagged)
    data = parse_success(tc, result, tagged)
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 2
        or data.get("resumed") is not True
    ):
        raise AssertionError(f"{tagged}: unexpected continue data: {data!r}")
    _assert_cursor_sealed(observed.get("cursor", {}), KEPT_INTENT, cookies, tagged)
    _assert_lock_busy(observed.get("lock", {}), tagged)

    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10"),
        ("POST", paths["post"]),
        ("GET", paths["outer"]),
        ("GET", paths["inner"]),
        ("GET", paths["process"]),
        ("GET", paths["frame"]),
        ("GET", paths["timer"]),
        ("GET", paths["learner_page"]),
    ]
    assert_requests(result, expected_requests, tagged, cookies=cookies)
    cursor_path = tc.config / CURSOR_NAME
    final_state = _decrypt_cursor(tc, cursor_path)
    if final_state != CONTINUE_ACTIVE_CURSOR:
        raise AssertionError(
            f"{tagged}: final active cursor mismatch: {final_state!r} != {CONTINUE_ACTIVE_CURSOR!r}"
        )
    lock_after = _lock_state(tc.config / LOCK_NAME)
    if lock_after.get("exists") is not True or lock_after.get("busy") is not False:
        raise AssertionError(f"{tagged}: learner lock was not free after exit: {lock_after!r}")
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed["cursor"]["state"],
        "lock_at_post": observed["lock"],
        "lock_after": lock_after,
        "final_cursor": final_state,
    }


@case(
    "ATT-02-attempt-start-lost-response",
    "lost start POST response keeps the durable sealed uncertain intent, releases the lock, and does not replay",
    "ATT-02",
)
def att_02_attempt_start_lost_response(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed: dict[str, Any] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        raise DropConnection("synthetic dropped start POST")

    _install_flow(tc, _summary_page(), post=_post)
    with mute_fixture_errors(tc.fixture):
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_start_error(
        tc,
        result,
        "lost-response",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", POST_SUMMARY),
        ],
        "lost-response",
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError("lost-response: start POST was replayed")
    _assert_cursor_sealed(
        observed.get("cursor", {}), FRESH_INTENT, cookies, "lost-response"
    )
    _assert_lock_busy(observed.get("lock", {}), "lost-response")
    after = _assert_cursor_file(
        tc, cookies, FRESH_INTENT, "lost-response-after"
    )
    if after["raw"] != observed["cursor"]["raw"]:
        raise AssertionError("lost-response: learner cursor bytes changed after dropped POST")
    if after["mode"] != 0o600:
        raise AssertionError(f"lost-response: learner cursor mode is {after['mode']:o}")
    lock_after = _assert_lock_free(tc, "lost-response")
    assert_no_secrets_in_result(result, secrets, "lost-response")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": FRESH_INTENT,
        "cursor_bytes_unchanged": True,
        "lock_at_post": observed["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


def _uncertain_from_lost_post(tc: Any, cookies: dict[str, str], label: str) -> tuple[Path, bytes]:
    observed: dict[str, Any] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        raise DropConnection("synthetic dropped start POST")

    _install_flow(tc, _summary_page(), post=_post)
    with mute_fixture_errors(tc.fixture):
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_start_error(
        tc,
        result,
        label,
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
    )
    _assert_cursor_sealed(observed.get("cursor", {}), FRESH_INTENT, cookies, label)
    _assert_lock_busy(observed.get("lock", {}), label)
    after = _assert_cursor_file(tc, cookies, FRESH_INTENT, f"{label}-after")
    if after["raw"] != observed["cursor"]["raw"]:
        raise AssertionError(f"{label}: learner cursor bytes changed after dropped POST")
    _assert_lock_free(tc, label)
    return tc.config / CURSOR_NAME, after["raw"]


@case(
    "ATT-02-attempt-start-uncertain-protection",
    "an uncertain start refuses a second fresh start, protects another account's pending state, then continues once",
    "ATT-02",
)
def att_02_attempt_start_uncertain_protection(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    cursor_path, pending_bytes = _uncertain_from_lost_post(tc, cookies, "uncertain-setup")

    # Same actor: summary offers Start Quiz!, not Continue. The unknown start
    # must refuse without starting a second attempt or POSTing anything.
    install_routes(tc, _start_routes(_summary_page()))
    no_start = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, no_start, "uncertain-no-continue", START_NO_ID_MESSAGE)
    assert_requests(
        no_start,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        "uncertain-no-continue",
        cookies=cookies,
    )
    if any(request.method == "POST" for request in no_start.requests):
        raise AssertionError("uncertain-no-continue: a second start POST was sent")
    if cursor_path.read_bytes() != pending_bytes:
        raise AssertionError("uncertain-no-continue: pending learner cursor was overwritten")
    if _decrypt_cursor(tc, cursor_path) != FRESH_INTENT:
        raise AssertionError("uncertain-no-continue: pending learner intent changed")
    _assert_lock_free(tc, "uncertain-no-continue")

    # Different signed-in account must not overwrite the pending uncertain state.
    install_routes(tc, {("GET", WHOAMI_PATH): json_reply({"Identifier": 9999})})
    other = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, other, "uncertain-other-account", OTHER_UNSETTLED_MESSAGE)
    assert_requests(
        other,
        [("GET", WHOAMI_PATH)],
        "uncertain-other-account",
        cookies=cookies,
    )
    if any(request.method == "POST" for request in other.requests):
        raise AssertionError("uncertain-other-account: POST was sent for another account")
    if cursor_path.read_bytes() != pending_bytes:
        raise AssertionError("uncertain-other-account: pending learner cursor was overwritten")
    if _decrypt_cursor(tc, cursor_path) != FRESH_INTENT:
        raise AssertionError("uncertain-other-account: pending learner intent changed")
    _assert_lock_free(tc, "uncertain-other-account")

    # Original actor can settle the unknown start only by continuing, posting
    # one inProgress=true request, never a fresh inProgress=false start.
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_flow(
        tc,
        continue_summary,
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
    )
    recovered = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(recovered, 0, "uncertain-recovery")
    data = parse_success(tc, recovered, "uncertain-recovery")
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not True
    ):
        raise AssertionError(f"uncertain-recovery: unexpected data: {data!r}")
    assert_requests(
        recovered,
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
        "uncertain-recovery",
        cookies=cookies,
    )
    if sum(1 for request in recovered.requests if request.method == "POST") != 1:
        raise AssertionError("uncertain-recovery: expected exactly one continue POST")
    if "inProgress=true" not in paths["post"]:
        raise AssertionError(f"uncertain-recovery: wrong POST target {paths['post']!r}")
    final_state = _decrypt_cursor(tc, cursor_path)
    _check_fresh_cursor(tc, cookies, secrets, tag="uncertain-recovery")
    _assert_lock_free(tc, "uncertain-recovery")
    assert_no_secrets_in_result(no_start, secrets, "uncertain-no-continue")
    assert_no_secrets_in_result(other, secrets, "uncertain-other-account")
    assert_no_secrets_in_result(recovered, secrets, "uncertain-recovery")
    return {
        "no_continue_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in no_start.requests
        ],
        "other_account_requests": [
            f"{request.method} {request.path}"
            for request in other.requests
        ],
        "recovery_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in recovered.requests
        ],
        "pending_intent": FRESH_INTENT,
        "final_cursor": final_state,
    }


@case(
    "ATT-02-attempt-start-recovery-continue-no-id",
    "an uncertain start without an attempt ID recovers only through Continue with one POST and a sealed identity before frame reads",
    "ATT-02",
)
def att_02_attempt_start_recovery_continue_no_id(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    cursor_path, pending_bytes = _uncertain_from_lost_post(tc, cookies, "recovery-setup")
    if cursor_path.read_bytes() != pending_bytes:
        raise AssertionError("recovery-setup: pending learner cursor bytes changed")
    if _decrypt_cursor(tc, cursor_path) != FRESH_INTENT:
        raise AssertionError("recovery-setup: pending learner intent changed")

    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    observed_post: dict[str, Any] = {}
    observed_frame: dict[str, Any] = {}
    holder: dict[str, str] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed_post)
        return Reply(status=302, headers={"Location": holder["outer"]})

    paths = _install_flow(
        tc,
        continue_summary,
        post=_post,
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
        on_frame=lambda _request: _observe_at_post(tc, observed_frame),
    )
    holder.update(paths)
    recovered = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "recovery-continue-no-id", ASSERT_PARITY)
    expect_exit(recovered, 0, tagged)
    data = parse_success(tc, recovered, tagged)
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not True
    ):
        raise AssertionError(f"{tagged}: unexpected recovery data: {data!r}")
    assert_requests(
        recovered,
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
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in recovered.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: expected exactly one continue POST")
    if "inProgress=true" not in paths["post"]:
        raise AssertionError(f"{tagged}: recovery POST did not use inProgress=true: {paths['post']!r}")
    _assert_cursor_sealed(
        observed_post.get("cursor", {}), FRESH_INTENT, cookies, f"{tagged}-post"
    )
    _assert_lock_busy(observed_post.get("lock", {}), f"{tagged}-post")
    _assert_cursor_sealed(
        observed_frame.get("cursor", {}),
        IDENTITY_SEALED_NO_VIEW,
        cookies,
        f"{tagged}-frame",
    )
    _assert_lock_busy(observed_frame.get("lock", {}), f"{tagged}-frame")
    _check_fresh_cursor(tc, cookies, secrets, tag=tagged)
    final_state = _decrypt_cursor(tc, cursor_path)
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(recovered, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in recovered.requests
        ],
        "intent_at_post": observed_post["cursor"]["state"],
        "intent_at_frame": observed_frame["cursor"]["state"],
        "final_cursor": final_state,
        "lock_at_post": observed_post["lock"],
        "lock_at_frame": observed_frame["lock"],
        "lock_after": lock_after,
    }


@case(
    "ATT-02-attempt-start-session-expired-after-identity",
    "session expiry after the attempt identity is sealed leaves the uncertain identity cursor and does not replay the POST",
    "ATT-02",
)
def att_02_attempt_start_session_expired_after_identity(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed_frame: dict[str, Any] = {}

    def _frame(_request: Any) -> Reply:
        _observe_at_post(tc, observed_frame)
        return Reply(
            status=401,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"<html><body>sign in</body></html>",
        )

    paths = _install_flow(tc, _summary_page(), overrides={"frame": _frame})
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(
        tc, "session-expired-after-identity", ASSERT_PARITY_MESSAGE_MAPPING
    )
    _assert_start_error(
        tc,
        result,
        "session-expired-after-identity",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="session_expired",
        native_message="Session expired. Run: lh auth login",
        reference_message="Session expired. Run: lighthouse auth login",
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
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: start POST was replayed after session expiry")
    if "inProgress=false" not in paths["post"]:
        raise AssertionError(f"{tagged}: unexpected start POST target {paths['post']!r}")
    _assert_cursor_sealed(
        observed_frame.get("cursor", {}),
        IDENTITY_SEALED_NO_VIEW,
        cookies,
        f"{tagged}-frame",
    )
    _assert_lock_busy(observed_frame.get("lock", {}), f"{tagged}-frame")
    after = _assert_cursor_file(tc, cookies, IDENTITY_SEALED_NO_VIEW, f"{tagged}-after")
    if after["raw"] != observed_frame["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: identity cursor bytes changed after session expiry")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed_frame["cursor"]["state"],
        "cursor_bytes_unchanged": True,
        "lock_at_frame": observed_frame["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


def _run_pre_post_error(
    tc: Any,
    summary: bytes,
    label: str,
    *,
    native_code: str,
    native_message: str,
    reference_message: str,
    forbidden: str | None = None,
    seeded: tuple[dict[str, str], dict[str, str]] | None = None,
) -> dict[str, Any]:
    cookies, secrets = seeded if seeded is not None else seed_cookies(tc)
    routes = _start_routes(summary)
    install_routes(tc, routes)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, label, ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        label,
        classification=ASSERT_PARITY,
        native_code=native_code,
        native_message=native_message,
        reference_message=reference_message,
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        tagged,
        cookies=cookies,
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{tagged}: unexpected non-GET request")
    if (tc.config / CURSOR_NAME).exists():
        raise AssertionError(f"{tagged}: learner cursor was created")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    if forbidden is not None and (forbidden in result.stdout or forbidden in result.stderr):
        raise AssertionError(f"{tagged}: refusal leaked a protected form value")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "native_code": native_code,
        "error": native_message,
        "cursor_absent": True,
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


def _run_pre_post_refusal(
    tc: Any,
    summary: bytes,
    label: str,
    message: str,
    *,
    forbidden: str | None = None,
) -> dict[str, Any]:
    return _run_pre_post_error(
        tc,
        summary,
        label,
        native_code="refused",
        native_message=message,
        reference_message=message,
        forbidden=forbidden,
    )


@case(
    "ATT-02-attempt-start-browser-hps",
    "a summary carrying a browser handoff token refuses before POST without touching the cursor",
    "ATT-02",
)
def att_02_attempt_start_browser_hps(tc: Any) -> dict[str, Any]:
    token = "browser-handoff-token-sentinel"
    return _run_pre_post_refusal(
        tc,
        _summary_page(fields={"hps": token}),
        "browser-hps",
        "This quiz needs a browser step (such as LockDown Browser) that the CLI cannot do.",
        forbidden=token,
    )


@case(
    "ATT-02-attempt-start-browser-lockdown",
    "a summary requiring LockDown Browser refuses before POST without touching the cursor",
    "ATT-02",
)
def att_02_attempt_start_browser_lockdown(tc: Any) -> dict[str, Any]:
    target = "https://ldb.example.invalid/launch"
    return _run_pre_post_refusal(
        tc,
        _summary_page(fields={"LockDownBrowserUrl": target}),
        "browser-lockdown",
        "This quiz needs a browser step (such as LockDown Browser) that the CLI cannot do.",
        forbidden=target,
    )


@case(
    "ATT-02-attempt-start-protection-missing",
    "a summary without session form protection refuses before POST without touching the cursor",
    "ATT-02",
)
def att_02_attempt_start_protection_missing(tc: Any) -> dict[str, Any]:
    return _run_pre_post_refusal(
        tc,
        _summary_page(protected=False),
        "protection-missing",
        "Quiz form protection could not be verified. Nothing was started.",
    )


@case(
    "ATT-02-attempt-start-protection-mismatch",
    "a summary whose referrer token differs from session protection refuses before POST without touching the cursor",
    "ATT-02",
)
def att_02_attempt_start_protection_mismatch(tc: Any) -> dict[str, Any]:
    mismatch = "FORM_REFERRER_MISMATCH_SENTINEL"
    return _run_pre_post_refusal(
        tc,
        _summary_page(fields={"d2l_referrer": mismatch}),
        "protection-mismatch",
        "Quiz form protection could not be verified. Nothing was started.",
        forbidden=mismatch,
    )


@case(
    "ATT-02-attempt-start-summary-second-form",
    "a summary with two forms is rejected as an unsupported page before POST",
    "ATT-02",
)
def att_02_attempt_start_summary_second_form(tc: Any) -> dict[str, Any]:
    return _run_pre_post_error(
        tc,
        _summary_page() + b"<form></form>",
        "summary-second-form",
        native_code="validation",
        native_message=NOT_CURRENT_MESSAGE,
        reference_message=NOT_CURRENT_MESSAGE,
    )


@case(
    "ATT-02-attempt-start-summary-repeated-hidden",
    "a summary repeating a hidden field is rejected as an unsupported page before POST",
    "ATT-02",
)
def att_02_attempt_start_summary_repeated_hidden(tc: Any) -> dict[str, Any]:
    return _run_pre_post_error(
        tc,
        _summary_page(extra=_hidden_inputs([("d2l_state", "[]")])),
        "summary-repeated-hidden",
        native_code="validation",
        native_message=NOT_CURRENT_MESSAGE,
        reference_message=NOT_CURRENT_MESSAGE,
    )


@case(
    "ATT-02-attempt-start-malformed-learner-form",
    "summary forms the browser would post differently are refused before POST without touching the cursor",
    "ATT-02",
)
def att_02_attempt_start_malformed_learner_form(tc: Any) -> dict[str, Any]:
    seeded = seed_cookies(tc)
    missing_control = _summary_page().replace(
        b'name="d2l_controlMapPrev"', b'name="d2l_unknown_control"'
    )
    missing_page_id = _summary_page().replace(
        b'<script>D2L.Serialization.JsonDeserializerMin.Deserialize(["abababababababababababababababab",77,1,[]])</script>',
        b"",
    )
    scenarios: list[tuple[str, bytes]] = [
        ("missing-control-map-prev", missing_control),
        (
            "extra-checkbox",
            _summary_page(extra='<input type="checkbox" name="extra_check" value="on">'),
        ),
        (
            "invalid-state",
            _summary_page(fields={"d2l_state": "not-json"}),
        ),
        ("missing-page-id-script", missing_page_id),
        (
            "extra-state-scopes",
            _summary_page(
                extra=_hidden_inputs([("d2l_stateScopes", '{"1":["pagenum"]}')])
            ),
        ),
    ]
    results: dict[str, Any] = {}
    for name, summary in scenarios:
        result = _run_pre_post_error(
            tc,
            summary,
            f"malformed-form-{name}",
            native_code="refused",
            native_message=REFUSE_START_LEARNER_FORM,
            reference_message=REFUSE_START_LEARNER_FORM,
            seeded=seeded,
        )
        results[name] = {"error": result["error"], "requests": len(result["requests"])}
        if len(result["requests"]) != 3 or result["cursor_absent"] is not True:
            raise AssertionError(f"malformed-form-{name}: unexpected pre-POST state")
    return {"scenarios": results}


@case(
    "ATT-02-attempt-start-malformed-process",
    "a malformed start process response leaves the sealed no-ID uncertain intent and does not replay the POST",
    "ATT-02",
)
def att_02_attempt_start_malformed_process(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed_process: dict[str, Any] = {}

    def _process(_request: Any) -> Reply:
        _observe_at_post(tc, observed_process)
        return text_reply(
            "<html><body>not a start process</body></html>",
            content_type="text/html; charset=utf-8",
        )

    paths = _install_flow(tc, _summary_page(), overrides={"process": _process})
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "malformed-process", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "malformed-process",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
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
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: start POST was replayed after malformed process")
    _assert_cursor_sealed(
        observed_process.get("cursor", {}), FRESH_INTENT, cookies, f"{tagged}-process"
    )
    _assert_lock_busy(observed_process.get("lock", {}), f"{tagged}-process")
    after = _assert_cursor_file(tc, cookies, FRESH_INTENT, f"{tagged}-after")
    if after["raw"] != observed_process["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after malformed process")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed_process["cursor"]["state"],
        "cursor_bytes_unchanged": True,
        "lock_at_process": observed_process["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


@case(
    "ATT-02-attempt-start-malformed-frame",
    "a malformed attempt frame leaves the sealed identity uncertain and does not replay the POST",
    "ATT-02",
)
def att_02_attempt_start_malformed_frame(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed_frame: dict[str, Any] = {}

    def _frame(_request: Any) -> Reply:
        _observe_at_post(tc, observed_frame)
        return text_reply(
            "<html><body>not an attempt frame</body></html>",
            content_type="text/html; charset=utf-8",
        )

    paths = _install_flow(tc, _summary_page(), overrides={"frame": _frame})
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "malformed-frame", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "malformed-frame",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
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
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: start POST was replayed after malformed frame")
    _assert_cursor_sealed(
        observed_frame.get("cursor", {}),
        IDENTITY_SEALED_NO_VIEW,
        cookies,
        f"{tagged}-frame",
    )
    _assert_lock_busy(observed_frame.get("lock", {}), f"{tagged}-frame")
    after = _assert_cursor_file(tc, cookies, IDENTITY_SEALED_NO_VIEW, f"{tagged}-after")
    if after["raw"] != observed_frame["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after malformed frame")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed_frame["cursor"]["state"],
        "cursor_bytes_unchanged": True,
        "lock_at_frame": observed_frame["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


@case(
    "ATT-02-attempt-start-malformed-page",
    "a malformed attempt page leaves the sealed identity uncertain and does not replay the POST",
    "ATT-02",
)
def att_02_attempt_start_malformed_page(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed_page: dict[str, Any] = {}

    def _page(_request: Any) -> Reply:
        _observe_at_post(tc, observed_page)
        return text_reply(
            "<html><body>not a learner page</body></html>",
            content_type="text/html; charset=utf-8",
        )

    paths = _install_flow(tc, _summary_page(), overrides={"learner_page": _page})
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "malformed-page", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "malformed-page",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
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
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: start POST was replayed after malformed page")
    _assert_cursor_sealed(
        observed_page.get("cursor", {}),
        IDENTITY_SEALED_NO_VIEW,
        cookies,
        f"{tagged}-page",
    )
    _assert_lock_busy(observed_page.get("lock", {}), f"{tagged}-page")
    after = _assert_cursor_file(tc, cookies, IDENTITY_SEALED_NO_VIEW, f"{tagged}-after")
    if after["raw"] != observed_page["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after malformed page")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed_page["cursor"]["state"],
        "cursor_bytes_unchanged": True,
        "lock_at_page": observed_page["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


def _wait_for(predicate: Any, timeout: float, label: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"{label}: timed out waiting for condition")


@case(
    "ATT-02-attempt-start-interrupt",
    "interrupting an in-flight start POST keeps the durable uncertain intent and releases the lock without replay",
    "ATT-02",
)
def att_02_attempt_start_interrupt(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed: dict[str, Any] = {}
    flags = {"posted": False, "killed": False, "done": False}
    holder: dict[str, str] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        flags["posted"] = True
        deadline = time.monotonic() + 5.0
        while not flags["killed"] and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.25)
        flags["done"] = True
        return Reply(status=302, headers={"Location": holder["outer"]})

    paths = _install_flow(tc, _summary_page(), post=_post)
    holder.update(paths)
    env = tc.build_env()
    argv = tc.command(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    mark = tc.fixture.state.snapshot()
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(tc.cwd),
        env=env,
    )
    stdout_b = b""
    stderr_b = b""
    try:
        with mute_fixture_errors(tc.fixture):
            _wait_for(lambda: flags["posted"], 5.0, "interrupt")
            if proc.poll() is not None:
                raise AssertionError(
                    f"interrupt: CLI exited before SIGINT with code {proc.returncode}"
                )
            os.kill(proc.pid, signal.SIGINT)
            flags["killed"] = True
            try:
                stdout_b, stderr_b = proc.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout_b, stderr_b = proc.communicate()
                raise AssertionError("interrupt: CLI did not exit after SIGINT") from None
            _wait_for(lambda: flags["done"], 2.0, "interrupt-handler")
    finally:
        flags["killed"] = True
        if proc.poll() is None:
            proc.kill()
            try:
                proc.communicate(timeout=2.0)
            except Exception:
                pass
    requests = tc.fixture.state.since(mark)
    result = Result(
        target=tc.kind,
        exit_code=proc.returncode if proc.returncode is not None else -999,
        stdout=stdout_b.decode("utf-8", errors="replace"),
        stderr=stderr_b.decode("utf-8", errors="replace"),
        duration=0.0,
        requests=requests,
        argv=argv,
    )
    tagged = _assertion_label(tc, "interrupt", ASSERT_PARITY)
    if result.exit_code == 0:
        raise AssertionError(f"{tagged}: CLI exited 0 after SIGINT")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", POST_SUMMARY),
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: interrupted start POST was replayed")
    _assert_cursor_sealed(observed.get("cursor", {}), FRESH_INTENT, cookies, tagged)
    _assert_lock_busy(observed.get("lock", {}), tagged)
    after = _assert_cursor_file(tc, cookies, FRESH_INTENT, f"{tagged}-after")
    if after["raw"] != observed["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after interrupt")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)
    return {
        "exit_code": result.exit_code,
        "stdout_length": len(result.stdout),
        "stderr_length": len(result.stderr),
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": FRESH_INTENT,
        "cursor_bytes_unchanged": True,
        "lock_at_post": observed["lock"],
        "lock_after": lock_after,
    }


def _rewrite_sealed_cursor(tc: Any, path: Path, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


@case(
    "ATT-02-attempt-start-recovery-fails-midway",
    "a recovery start that fails after its POST still names the CLI's attempt and refuses a fresh attempt",
    "ATT-02",
)
def att_02_attempt_start_recovery_fails_midway(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_flow(tc, _summary_page(), page=1, attempt_id=30, resume=False)
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    first_tag = _assertion_label(tc, "recovery-fails-setup", ASSERT_PARITY)
    expect_exit(first, 0, first_tag)
    cursor_path = tc.config / CURSOR_NAME
    if _decrypt_cursor(tc, cursor_path) != {**KEPT_INTENT, "status": "active", "operation": None}:
        raise AssertionError(f"{first_tag}: unexpected active cursor")

    observed: dict[str, Any] = {}

    def _post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        raise DropConnection("synthetic dropped recovery POST")

    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_flow(
        tc,
        continue_summary,
        post=_post,
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
    )
    with mute_fixture_errors(tc.fixture):
        failed = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "recovery-fails-midway", ASSERT_PARITY)
    _assert_start_error(
        tc,
        failed,
        "recovery-fails-midway",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
    )
    assert_requests(
        failed,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in failed.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: recovery POST was replayed")
    if "inProgress=true" not in paths["post"]:
        raise AssertionError(f"{tagged}: recovery POST did not continue: {paths['post']!r}")
    _assert_cursor_sealed(
        observed.get("cursor", {}), KEPT_INTENT, cookies, f"{tagged}-post"
    )
    _assert_lock_busy(observed.get("lock", {}), f"{tagged}-post")
    after = _assert_cursor_file(tc, cookies, KEPT_INTENT, f"{tagged}-after")
    if after["raw"] != observed["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after dropped recovery POST")
    _assert_lock_free(tc, tagged)

    install_routes(
        tc,
        _start_routes(
            _summary_page(can_take="false", start="false", resume="false", button=None)
        ),
    )
    refused = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    refused_tag = _assertion_label(tc, "recovery-fails-midway-not-continuable", ASSERT_PARITY)
    _assert_refusal(tc, refused, refused_tag, NOT_CONTINUABLE_MESSAGE)
    assert_requests(
        refused,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        refused_tag,
        cookies=cookies,
    )
    if any(request.method == "POST" for request in refused.requests):
        raise AssertionError(f"{refused_tag}: a fresh start POST was sent")
    after_refusal = _assert_cursor_file(tc, cookies, KEPT_INTENT, refused_tag)
    if after_refusal["raw"] != after["raw"]:
        raise AssertionError(f"{refused_tag}: learner cursor bytes changed after refusal")
    assert_no_secrets_in_result(failed, secrets, tagged)
    assert_no_secrets_in_result(refused, secrets, refused_tag)
    return {
        "recovery_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in failed.requests
        ],
        "intent": KEPT_INTENT,
        "not_continuable_refusal": NOT_CONTINUABLE_MESSAGE,
        "cursor_bytes_unchanged": True,
    }


@case(
    "ATT-02-attempt-start-other-account-pending-operation",
    "another signed-in account's unverified pending change is refused without a request beyond whoami or cursor replacement",
    "ATT-02",
)
def att_02_attempt_start_other_account_pending_operation(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    _install_flow(tc, _summary_page(), page=1, attempt_id=30, resume=False)
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    first_tag = _assertion_label(tc, "other-account-pending-setup", ASSERT_PARITY)
    expect_exit(first, 0, first_tag)
    cursor_path = tc.config / CURSOR_NAME

    def _mark_pending(state: dict[str, Any]) -> None:
        state.update(status="uncertain", operation="next")

    _rewrite_sealed_cursor(tc, cursor_path, _mark_pending)
    pending_bytes = cursor_path.read_bytes()
    expected_pending = {
        **KEPT_INTENT,
        "status": "uncertain",
        "operation": "next",
    }
    if _decrypt_cursor(tc, cursor_path) != expected_pending:
        raise AssertionError("other-account-pending-setup: unexpected pending cursor")

    install_routes(tc, {("GET", WHOAMI_PATH): json_reply({"Identifier": 9999})})
    other = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tagged = _assertion_label(tc, "other-account-pending", ASSERT_PARITY)
    _assert_refusal(tc, other, tagged, OTHER_UNSETTLED_MESSAGE)
    assert_requests(
        other,
        [("GET", WHOAMI_PATH)],
        tagged,
        cookies=cookies,
    )
    if any(request.method == "POST" for request in other.requests):
        raise AssertionError(f"{tagged}: POST was sent for another account's pending change")
    if cursor_path.read_bytes() != pending_bytes:
        raise AssertionError(f"{tagged}: pending learner cursor was replaced")
    if _decrypt_cursor(tc, cursor_path) != expected_pending:
        raise AssertionError(f"{tagged}: pending learner intent changed")
    _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(other, secrets, tagged)
    return {
        "requests": [
            f"{request.method} {request.path}" for request in other.requests
        ],
        "refusal": OTHER_UNSETTLED_MESSAGE,
        "pending_intent": expected_pending,
        "cursor_bytes_unchanged": True,
    }
