"""Focused ATT-17 recovery comparisons for learner attempts.

These cases exercise partial answer settlement and resend, durable write intent
before dispatch, verify settlement of unsettled submit/start cursors, and start
recovery from an unsettled page change.
"""
from __future__ import annotations

import fcntl
import os
import signal
import subprocess
import time
from collections import deque
from typing import Any

from auth_parity.harness import Reply, Result
from read_parity.support import ORIGIN, expect_exit, install_routes
from write_parity.attempt_command_support import (
    ADVANCE_UNKNOWN_MESSAGE,
    AUTOSAVE_POST,
    CONFIRM_GET,
    CONFIRM_PATH,
    FINISHED,
    FINISH_POST,
    LEARNER_BUTTONS,
    LISTING_GET,
    LISTING_PATH,
    NEXT,
    NEXT_POST,
    NOT_SUBMITTED_MESSAGE,
    PREVIOUS,
    PREVIOUS_POST,
    RECEIPT,
    RECEIPT_GET,
    REOPEN_MESSAGE,
    RPC_POST,
    RPC_PATH,
    SAVE_PATH,
    SAVE_UNKNOWN_MESSAGE,
    WHOAMI_PATH,
    answer_argv,
    assert_learner_failure,
    assert_no_secrets_in_result,
    assert_page_headers,
    assert_requests,
    assert_save_fields,
    body,
    confirmation,
    goself,
    listing,
    page_argv,
    page_output,
    parse_success,
    question_data,
    questions,
    receipt_output,
    reload_reply,
    reply,
    saved_reply,
    start_active_attempt,
    start_routes,
    status_argv,
    status_output,
    verify_argv,
    workflow_routes,
    write_argv,
)
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_REFERENCE_BASELINE,
    BUSY_LOCK_MESSAGE,
    NOT_CONTINUABLE_MESSAGE,
    OTHER_ATTEMPT_MESSAGE,
    QUIZ_DETAIL_PATH,
    REFERENCE_GENERIC_ERROR,
    STORE_ERROR_MESSAGE,
    SUMMARY_PATH,
    SUMMARY_ROUTE,
    WHOAMI_PATH as START_WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _page_route,
    _start_routes,
    _summary_page,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_forget import forget_argv
from write_parity.cases_attempt_page import PAGE_PATH
from write_parity.cases_attempt_safety import (
    CURSOR_NAME,
    IDENTITY_SEALED_NO_VIEW,
    START_UNKNOWN_MESSAGE,
    _assert_cursor_file,
    _assert_cursor_sealed,
    _assert_lock_busy,
    _assert_lock_free,
    _install_flow,
    _observe_at_post,
    _rewrite_sealed_cursor,
    _wait_for,
)
from write_parity.cases_attempt_timed import TIME_UP_MESSAGE
from write_parity.support import (
    DropConnection,
    case_registry,
    mute_fixture_errors,
    seed_cookies,
)

CASES, case = case_registry()

SUBMIT_UNKNOWN_MESSAGE = (
    "Quiz submission could not be verified. Check the quiz's submissions before retrying."
)
SUBMIT_UNVERIFIED_MESSAGE = (
    "The last submission could not be verified. Run attempt verify to check it, "
    "or attempt start to continue the attempt if it is still open."
)


def _assert_active(tc: Any, label: str, *, page: int, operation: str | None = None) -> None:
    state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if (
        state.get("status") != "active"
        or state.get("operation") != operation
        or state.get("attempt_id") != 30
        or state.get("page") != page
    ):
        raise AssertionError(f"{label}: unexpected cursor state: {state!r}")


def _assert_uncertain(
    tc: Any, label: str, *, page: int, operation: str
) -> dict[str, Any]:
    state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if (
        state.get("status") != "uncertain"
        or state.get("operation") != operation
        or state.get("attempt_id") != 30
        or state.get("page") != page
    ):
        raise AssertionError(f"{label}: unexpected cursor state: {state!r}")
    return state


def _saved_page(*, page: int = 1, extra: str = LEARNER_BUTTONS) -> bytes:
    return body(
        questions(
            page=page,
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        ),
        page=page,
        extra=extra,
    )


def _page_one_with_next() -> bytes:
    return body(
        questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
    )


def _page_two_with_previous() -> bytes:
    return body(
        questions(page=2, fb=("four", "six"), saved=("False", "False", "True"), only="3"),
        page=2,
        extra=LEARNER_BUTTONS + PREVIOUS,
        flags={101: "1", 102: "1"},
    )


def _observe_handler(
    tc: Any, replies: list[bytes], observed: list[dict[str, Any]]
) -> Any:
    queue = deque(replies)

    def handler(_request: Any) -> Reply:
        snapshot: dict[str, Any] = {}
        _observe_at_post(tc, snapshot)
        observed.append(snapshot)
        if not queue:
            return Reply.json(500, {"Message": "unexpected extra request"})
        return Reply(body=queue.popleft())

    return handler


def _observe_rpc_handler(tc: Any, observed: list[dict[str, Any]]) -> Any:
    def handler(_request: Any) -> Reply:
        snapshot: dict[str, Any] = {}
        _observe_at_post(tc, snapshot)
        observed.append(snapshot)
        return Reply(
            status=200,
            headers={"Content-Type": "application/json"},
            body=reply(),
        )

    return handler


def _assert_intent_at_post(
    tc: Any,
    observed: list[dict[str, Any]],
    initial_state: dict[str, Any],
    cookies: dict[str, str],
    label: str,
    *,
    operation: str,
) -> None:
    if len(observed) != 1:
        raise AssertionError(f"{label}: expected one observed POST, got {len(observed)}")
    snapshot = observed[0]
    expected = {**initial_state, "status": "uncertain", "operation": operation}
    _assert_cursor_sealed(snapshot.get("cursor", {}), expected, cookies, label)
    _assert_lock_busy(snapshot.get("lock", {}), label)


def _start_recovery(tc: Any, page: int, page_body: bytes, label: str) -> Any:
    start_routes(tc, page_body, page=page, attempt_id=30, resume=True)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    data = parse_success(tc, result, label)
    if (
        data.get("attempt_id") != 30
        or data.get("page") != page
        or data.get("resumed") is not True
    ):
        raise AssertionError(f"{label}: unexpected recovery start data: {data!r}")
    return result


@case(
    "ATT-17-answer-partial-save-settles-resend",
    "an answer save that fails after an earlier save leaves the saved answer, settles by page readback, and resends only the remaining answer",
    "ATT-17",
)
def att_17_answer_partial_save_settles_resend(tc: Any) -> dict[str, Any]:
    unsaved = body(questions())
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    after_102 = body(questions(sc=("o2",), ms=("o11",), saved=("True", "True", "False")))
    cookies, secrets = start_active_attempt(tc, unsaved)
    label = "answer-partial-save-settles-resend"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)

    posted: list[Any] = []

    def save_post(request: Any) -> Reply:
        posted.append(request)
        if len(posted) == 1:
            return Reply(body=saved_reply("101"))
        return Reply(
            status=500,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"server error",
        )

    workflow_routes(
        tc,
        pages=[unsaved, after_101],
        extra={("POST", SAVE_PATH): save_post},
    )
    result = tc.run(answer_argv(tc, {"101": "o2", "102": ["o11"]}))
    assert_learner_failure(tc, result, label, SAVE_UNKNOWN_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
        ],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-page", referer=frame, reload=True)
    assert_page_headers(result.requests[3], f"{label}-readback", referer=frame, reload=True)
    assert_save_fields(
        result.requests[2],
        f"{label}-101",
        actionparam="3,1,201,300,1",
        values={"tAtom201_300": "o2", "tAtom203_300_601": "", "tAtom203_300_602": ""},
        absent=("tAtom202_300_o11", "tAtom202_300_o12", "tAtom202_300_o13"),
        referer=page_path,
        flags={"z_c": "0", "z_r101": "0", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    assert_save_fields(
        result.requests[4],
        f"{label}-102",
        actionparam="3,1,202,300,2",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom203_300_601": "",
            "tAtom203_300_602": "",
        },
        absent=("tAtom202_300_o12", "tAtom202_300_o13"),
        referer=page_path,
        flags={"z_c": "1", "z_r101": "1", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    if sum(1 for request in result.requests if request.method == "POST") != 2:
        raise AssertionError(f"{label}: failed save was replayed")
    assert_no_secrets_in_result(result, secrets, label)
    _assert_uncertain(tc, label, page=1, operation="answer")

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="answer"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc, pages=[after_101])
    settled = tc.run(page_argv(tc))
    settled_data = parse_success(tc, settled, f"{label}-settle")
    expected_partial = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, saved=False),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if settled_data != expected_partial:
        raise AssertionError(f"{label}: settled page mismatch: {settled_data!r}")
    assert_requests(
        settled,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        f"{label}-settle",
        cookies=cookies,
    )
    assert_page_headers(settled.requests[1], f"{label}-settle-page", referer=frame, reload=True)
    if any(request.method == "POST" for request in settled.requests):
        raise AssertionError(f"{label}: page settlement sent a write")
    _assert_active(tc, f"{label}-settle", page=1)

    workflow_routes(
        tc,
        pages=[after_101, after_102],
        posts=[saved_reply("102")],
    )
    resend = tc.run(answer_argv(tc, {"101": "o2", "102": ["o11"]}))
    resend_label = f"{label}-resend"
    resend_data = parse_success(tc, resend, resend_label)
    expected_full = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, selected=("o11",), saved=True),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if resend_data != expected_full:
        raise AssertionError(f"{resend_label}: output mismatch: {resend_data!r}")
    if resend.stderr != "":
        raise AssertionError(f"{resend_label}: unexpected stderr: {resend.stderr[:300]!r}")
    assert_requests(
        resend,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        resend_label,
        cookies=cookies,
    )
    assert_page_headers(resend.requests[1], f"{resend_label}-page", referer=frame, reload=True)
    assert_page_headers(resend.requests[3], f"{resend_label}-readback", referer=frame, reload=True)
    assert_save_fields(
        resend.requests[2],
        f"{resend_label}-102",
        actionparam="3,1,202,300,2",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom203_300_601": "",
            "tAtom203_300_602": "",
        },
        absent=("tAtom202_300_o12", "tAtom202_300_o13"),
        referer=page_path,
        flags={"z_c": "1", "z_r101": "1", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    if sum(1 for request in resend.requests if request.method == "POST") != 1:
        raise AssertionError(f"{resend_label}: resend posted more than the remaining answer")
    assert_no_secrets_in_result(resend, secrets, resend_label)
    _assert_active(tc, resend_label, page=1)
    return {
        "posts_before_settle": 2,
        "posts_after_settle": 1,
        "settled_by_page": True,
        "saved_first_answer": True,
    }


@case(
    "ATT-17-answer-intent-before-dispatch",
    "attempt answer seals an actor-bound uncertain answer intent and holds the exclusive lock before its save POST",
    "ATT-17",
)
def att_17_answer_intent_before_dispatch(tc: Any) -> dict[str, Any]:
    unsaved = body(questions())
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    cookies, _secrets = start_active_attempt(tc, unsaved)
    label = "answer-intent-before-dispatch"
    initial_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    observed: list[dict[str, Any]] = []
    saved_page = saved_reply("101")
    workflow_routes(
        tc,
        pages=[unsaved, after_101],
        extra={
            ("POST", SAVE_PATH): _observe_handler(
                tc, [saved_page], observed
            )
        },
    )
    result = tc.run(answer_argv(tc, {"101": "o2"}))
    parse_success(tc, result, label)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_POST),
            ("GET", _page_route(1, 30)),
        ],
        label,
        cookies=cookies,
    )
    _assert_intent_at_post(tc, observed, initial_state, cookies, label, operation="answer")
    _assert_lock_free(tc, label)
    _assert_active(tc, label, page=1)
    return {"operation": "answer", "lock_at_post": observed[0]["lock"]}


@case(
    "ATT-17-next-intent-before-dispatch",
    "attempt next seals an actor-bound uncertain next intent and holds the exclusive lock before its page-change POST",
    "ATT-17",
)
def att_17_next_intent_before_dispatch(tc: Any) -> dict[str, Any]:
    page1 = _page_one_with_next()
    page2 = _page_two_with_previous()
    cookies, _secrets = start_active_attempt(tc, page1)
    label = "next-intent-before-dispatch"
    initial_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    observed: list[dict[str, Any]] = []
    workflow_routes(
        tc,
        pages=[page1, page2],
        extra={
            ("POST", SAVE_PATH): _observe_handler(
                tc, [reload_reply(2)], observed
            )
        },
    )
    result = tc.run(write_argv(tc, "next"))
    data = parse_success(tc, result, label)
    if data.get("page") != 2:
        raise AssertionError(f"{label}: next did not land on page 2: {data!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST),
            ("GET", goself(2, "0")),
        ],
        label,
        cookies=cookies,
    )
    _assert_intent_at_post(tc, observed, initial_state, cookies, label, operation="next")
    _assert_lock_free(tc, label)
    _assert_active(tc, label, page=2)
    return {"operation": "next", "page": 2, "lock_at_post": observed[0]["lock"]}


@case(
    "ATT-17-previous-intent-before-dispatch",
    "attempt previous seals an actor-bound uncertain previous intent and holds the exclusive lock before its page-change POST",
    "ATT-17",
)
def att_17_previous_intent_before_dispatch(tc: Any) -> dict[str, Any]:
    page1 = _page_one_with_next()
    page2 = _page_two_with_previous()
    cookies, _secrets = start_active_attempt(tc, page1)
    workflow_routes(tc, pages=[page1, page2], posts=[reload_reply(2)])
    setup = tc.run(write_argv(tc, "next"))
    setup_data = parse_success(tc, setup, "previous-intent-setup")
    if setup_data.get("page") != 2:
        raise AssertionError(f"previous-intent-setup: next did not land on page 2: {setup_data!r}")
    label = "previous-intent-before-dispatch"
    initial_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    observed: list[dict[str, Any]] = []
    workflow_routes(
        tc,
        pages=[page2, page1],
        extra={
            ("POST", SAVE_PATH): _observe_handler(
                tc, [reload_reply(1)], observed
            )
        },
    )
    result = tc.run(write_argv(tc, "previous"))
    data = parse_success(tc, result, label)
    if data.get("page") != 1:
        raise AssertionError(f"{label}: previous did not land on page 1: {data!r}")
    required = [
        ("GET", WHOAMI_PATH),
        ("POST", PREVIOUS_POST),
    ]
    if len(result.requests) != 4:
        raise AssertionError(
            f"{label}: expected four requests, got {[(r.method, r.path) for r in result.requests]!r}"
        )
    if result.requests[0].method != "GET" or result.requests[0].path != required[0][1]:
        raise AssertionError(f"{label}: first request was not whoami")
    if result.requests[2].method != "POST" or result.requests[2].path + "?" + result.requests[2].query != PREVIOUS_POST:
        raise AssertionError(f"{label}: third request was not the previous POST")
    _assert_intent_at_post(tc, observed, initial_state, cookies, label, operation="previous")
    _assert_lock_free(tc, label)
    _assert_active(tc, label, page=1)
    return {"operation": "previous", "page": 1, "lock_at_post": observed[0]["lock"]}


@case(
    "ATT-17-submit-intent-before-dispatch",
    "attempt submit seals an actor-bound uncertain submit intent before its finish POST and keeps it through the final RPC request",
    "ATT-17",
)
def att_17_submit_intent_before_dispatch(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, _secrets = start_active_attempt(tc, page)
    label = "submit-intent-before-dispatch"
    initial_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    finish_observed: list[dict[str, Any]] = []
    rpc_observed: list[dict[str, Any]] = []
    workflow_routes(
        tc,
        pages=[page],
        confirmation_body=confirmation(),
        listing_body=listing(),
        receipt_body=RECEIPT,
        extra={
            ("POST", SAVE_PATH): _observe_handler(tc, [FINISHED], finish_observed),
            ("POST", RPC_PATH): _observe_rpc_handler(tc, rpc_observed),
        },
    )
    result = tc.run(write_argv(tc, "submit"))
    data = parse_success(tc, result, label)
    if data != receipt_output():
        raise AssertionError(f"{label}: receipt mismatch: {data!r}")
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", _page_route(1, 30)),
        ("POST", FINISH_POST),
        ("GET", CONFIRM_GET),
        ("POST", RPC_POST),
        ("GET", LISTING_GET),
        ("GET", RECEIPT_GET),
    ]
    assert_requests(result, expected_requests, label, cookies=cookies)
    _assert_intent_at_post(tc, finish_observed, initial_state, cookies, f"{label}-finish", operation="submit")
    if len(rpc_observed) != 1:
        raise AssertionError(f"{label}: expected one observed RPC POST, got {len(rpc_observed)}")
    _assert_cursor_sealed(
        rpc_observed[0].get("cursor", {}),
        {**initial_state, "status": "uncertain", "operation": "submit"},
        cookies,
        f"{label}-rpc",
    )
    _assert_lock_busy(rpc_observed[0].get("lock", {}), f"{label}-rpc")
    _assert_lock_free(tc, label)
    final_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if (
        final_state.get("status") != "submitted"
        or final_state.get("operation") is not None
        or final_state.get("attempt_id") != 30
    ):
        raise AssertionError(f"{label}: final cursor mismatch: {final_state!r}")
    return {"operation": "submit", "lock_at_finish": finish_observed[0]["lock"]}


@case(
    "ATT-17-verify-settles-uncertain-submit",
    "verify leaves an unsettled submission uncertain on in-progress or failed checks and settles it only after the listing and receipt confirm submission",
    "ATT-17",
)
def att_17_verify_settles_uncertain_submit(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    label = "verify-settles-uncertain-submit"
    page_path = _page_route(1, 30)

    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(in_progress=True),
    )
    submit = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(
        tc, submit, f"{label}-submit", SUBMIT_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        submit,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
        ],
        f"{label}-submit",
        cookies=cookies,
    )
    state_before = _assert_uncertain(tc, f"{label}-submit", page=1, operation="submit")
    before_raw = (tc.config / CURSOR_NAME).read_bytes()

    workflow_routes(tc, listing_body=listing(in_progress=True))
    in_progress = tc.run(verify_argv(tc))
    assert_learner_failure(
        tc, in_progress, f"{label}-in-progress", NOT_SUBMITTED_MESSAGE
    )
    assert_requests(
        in_progress,
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET)],
        f"{label}-in-progress",
        cookies=cookies,
    )
    assert_page_headers(
        in_progress.requests[1], f"{label}-in-progress-listing", referer=None, reload=True
    )
    if any(request.method != "GET" for request in in_progress.requests):
        raise AssertionError(f"{label}-in-progress: verify sent a non-GET request")
    if (tc.config / CURSOR_NAME).read_bytes() != before_raw:
        raise AssertionError(f"{label}-in-progress: cursor changed")
    _assert_uncertain(tc, f"{label}-in-progress", page=1, operation="submit")

    workflow_routes(
        tc,
        extra={("GET", LISTING_PATH): Reply.json(500, {"Message": "boom"})},
    )
    failed = tc.run(verify_argv(tc))
    assert_learner_failure(
        tc, failed, f"{label}-unknown", SUBMIT_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        failed,
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET)],
        f"{label}-unknown",
        cookies=cookies,
    )
    if (tc.config / CURSOR_NAME).read_bytes() != before_raw:
        raise AssertionError(f"{label}-unknown: cursor changed")
    _assert_uncertain(tc, f"{label}-unknown", page=1, operation="submit")

    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, listing_body=listing(), receipt_body=RECEIPT)
    settled = tc.run(verify_argv(tc))
    data = parse_success(tc, settled, f"{label}-settled")
    if data != receipt_output():
        raise AssertionError(f"{label}-settled: receipt mismatch: {data!r}")
    assert_requests(
        settled,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        f"{label}-settled",
        cookies=cookies,
    )
    assert_page_headers(
        settled.requests[1], f"{label}-settled-listing", referer=None, reload=True
    )
    assert_page_headers(
        settled.requests[2], f"{label}-settled-receipt", referer=frame, reload=True
    )
    if any(request.method != "GET" for request in settled.requests):
        raise AssertionError(f"{label}-settled: verify sent a non-GET request")
    expected_state = {**state_before, "status": "submitted", "operation": None}
    after_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if after_state != expected_state:
        raise AssertionError(
            f"{label}-settled: cursor mismatch: {after_state!r} != {expected_state!r}"
        )
    if ((tc.config / CURSOR_NAME).stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{label}-settled: cursor mode changed")
    assert_no_secrets_in_result(submit, secrets, f"{label}-submit")
    assert_no_secrets_in_result(settled, secrets, f"{label}-settled")

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="submitted", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {"settled_by_receipt": True, "in_progress_kept_uncertain": True, "unknown_kept_uncertain": True}


@case(
    "ATT-17-verify-settles-unknown-start-identity",
    "verify leaves an identity-bearing unknown start uncertain while the attempt is in progress and settles it when the receipt confirms it was submitted elsewhere",
    "ATT-17",
)
def att_17_verify_settles_unknown_start_identity(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    label = "verify-unknown-start-identity"
    _install_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        overrides={
            "frame": Reply(
                status=401,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=b"<html><body>sign in</body></html>",
            )
        },
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    expect_exit(started, 1, f"{label}-setup")
    cursor_path = tc.config / CURSOR_NAME
    cursor_before = _assert_cursor_file(
        tc, cookies, IDENTITY_SEALED_NO_VIEW, f"{label}-setup"
    )
    before_raw = cursor_path.read_bytes()
    if cursor_before["raw"] != before_raw:
        raise AssertionError(f"{label}-setup: cursor bytes mismatch")
    assert_no_secrets_in_result(started, secrets, f"{label}-setup")

    workflow_routes(tc, listing_body=listing(in_progress=True))
    in_progress = tc.run(verify_argv(tc))
    assert_learner_failure(
        tc, in_progress, f"{label}-in-progress", NOT_SUBMITTED_MESSAGE
    )
    assert_requests(
        in_progress,
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET)],
        f"{label}-in-progress",
        cookies=cookies,
    )
    assert_page_headers(
        in_progress.requests[1], f"{label}-in-progress-listing", referer=None, reload=True
    )
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError(f"{label}-in-progress: cursor changed")
    _assert_cursor_file(tc, cookies, IDENTITY_SEALED_NO_VIEW, f"{label}-in-progress")

    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, listing_body=listing(), receipt_body=RECEIPT)
    settled = tc.run(verify_argv(tc))
    data = parse_success(tc, settled, f"{label}-settled")
    if data != receipt_output():
        raise AssertionError(f"{label}-settled: receipt mismatch: {data!r}")
    assert_requests(
        settled,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        f"{label}-settled",
        cookies=cookies,
    )
    assert_page_headers(
        settled.requests[1], f"{label}-settled-listing", referer=None, reload=True
    )
    assert_page_headers(
        settled.requests[2], f"{label}-settled-receipt", referer=frame, reload=True
    )
    expected_state = {**IDENTITY_SEALED_NO_VIEW, "status": "submitted", "operation": None}
    after_state = _decrypt_cursor(tc, cursor_path)
    if after_state != expected_state:
        raise AssertionError(
            f"{label}-settled: cursor mismatch: {after_state!r} != {expected_state!r}"
        )
    if (cursor_path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{label}-settled: cursor mode changed")
    assert_no_secrets_in_result(settled, secrets, f"{label}-settled")

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="submitted", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {
        "identity_preserved": True,
        "in_progress_kept_uncertain": True,
        "settled_by_receipt": True,
    }


def _start_routes_expected(page: int) -> list[tuple[str, str]]:
    query = "ou=10&qi=20&isprv=&fromQB=0&inProgress=1"
    return [
        ("GET", START_WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", SUMMARY_PATH),
        ("POST", f"{SUMMARY_ROUTE}?qi=20&ou=10&cfql=0&inProgress=true"),
        ("GET", f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"),
        ("GET", f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"),
        ("GET", f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"),
        ("GET", _attempt_frame_route(page, 30)),
        ("GET", _timer_route(30)),
        ("GET", _page_route(page, 30)),
    ]


@case(
    "ATT-17-unknown-page-change-start-reopens",
    "start recovers an unknown next or previous at the page Brightspace holds and clears the uncertain operation",
    "ATT-17",
)
def att_17_unknown_page_change_start_reopens(tc: Any) -> dict[str, Any]:
    page1 = _page_one_with_next()
    page2 = _page_two_with_previous()
    cookies, secrets = start_active_attempt(tc, page1)
    label = "unknown-next-start-reopens"
    workflow_routes(tc, pages=[page1], posts=[reload_reply(3)])
    failed_next = tc.run(write_argv(tc, "next"))
    assert_learner_failure(
        tc, failed_next, label, ADVANCE_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        failed_next,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST),
        ],
        label,
        cookies=cookies,
    )
    _assert_uncertain(tc, label, page=1, operation="next")
    assert_no_secrets_in_result(failed_next, secrets, label)

    recovered_next = _start_recovery(tc, 2, page2, f"{label}-start")
    assert_requests(
        recovered_next,
        _start_routes_expected(2),
        f"{label}-start",
        cookies=cookies,
    )
    _assert_active(tc, f"{label}-start", page=2)
    assert_no_secrets_in_result(recovered_next, secrets, f"{label}-start")

    label_previous = "unknown-previous-start-reopens"
    workflow_routes(tc, pages=[page2], posts=[reload_reply(3)])
    failed_previous = tc.run(write_argv(tc, "previous"))
    assert_learner_failure(
        tc, failed_previous, label_previous, ADVANCE_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    if len(failed_previous.requests) != 3:
        raise AssertionError(
            f"{label_previous}: expected three requests, got "
            f"{[(r.method, r.path) for r in failed_previous.requests]!r}"
        )
    if (
        failed_previous.requests[0].method != "GET"
        or failed_previous.requests[0].path != WHOAMI_PATH
        or failed_previous.requests[1].method != "GET"
        or failed_previous.requests[2].method != "POST"
        or failed_previous.requests[2].path + "?" + failed_previous.requests[2].query
        != PREVIOUS_POST
    ):
        raise AssertionError(f"{label_previous}: unexpected requests")
    _assert_uncertain(tc, label_previous, page=2, operation="previous")
    assert_no_secrets_in_result(failed_previous, secrets, label_previous)

    workflow_routes(tc)
    blocked = tc.run(page_argv(tc))
    assert_learner_failure(tc, blocked, f"{label_previous}-page", REOPEN_MESSAGE)
    assert_requests(
        blocked,
        [("GET", WHOAMI_PATH)],
        f"{label_previous}-page",
        cookies=cookies,
    )
    if any("quiz_attempt_page_auto" in request.path for request in blocked.requests):
        raise AssertionError(f"{label_previous}-page: page read despite unsettled page change")

    recovered_previous = _start_recovery(tc, 1, page1, f"{label_previous}-start")
    assert_requests(
        recovered_previous,
        _start_routes_expected(1),
        f"{label_previous}-start",
        cookies=cookies,
    )
    _assert_active(tc, f"{label_previous}-start", page=1)
    assert_no_secrets_in_result(recovered_previous, secrets, f"{label_previous}-start")
    return {
        "next_reopened": True,
        "previous_reopened": True,
        "page_read_refused_before_start": True,
    }


def _set_near_deadline_timer(tc: Any, *, seconds_left: float = 5.0) -> dict[str, Any]:
    path = tc.config / CURSOR_NAME
    timer = {
        "limit_seconds": 240,
        "ends_at": round(time.time() + seconds_left, 3),
        "clock_offset": 0.0,
        "auto_submit": True,
    }

    def mutate(state: dict[str, Any]) -> None:
        state["timer"] = dict(timer)

    _rewrite_sealed_cursor(tc, path, mutate)
    if _decrypt_cursor(tc, path).get("timer") != timer:
        raise AssertionError(f"timer setup failed: {_decrypt_cursor(tc, path).get('timer')!r}")
    return timer


def _sleep_past_deadline(deadline: float) -> None:
    delay = deadline - time.time() + 0.5
    if delay > 0:
        time.sleep(delay)


def _assert_active_timed(
    tc: Any, label: str, *, timer: dict[str, Any], page: int = 1
) -> dict[str, Any]:
    state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if (
        state.get("status") != "active"
        or state.get("operation") is not None
        or state.get("attempt_id") != 30
        or state.get("page") != page
        or state.get("timer") != timer
    ):
        raise AssertionError(f"{label}: unexpected active cursor: {state!r}")
    return state


@case(
    "ATT-17-answer-next-time-up-preserves-saved-answers",
    "when an answer save outlasts the timer, answer --next keeps the verified saved answer and stops before the Next POST",
    "ATT-17",
)
def att_17_answer_next_time_up_preserves_saved_answers(tc: Any) -> dict[str, Any]:
    initial = body(
        questions(
            sc=("o1",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
            only="1-2",
        ),
        extra=LEARNER_BUTTONS + NEXT,
    )
    after_save = body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
            only="1-2",
        ),
        extra=LEARNER_BUTTONS + NEXT,
    )
    page2 = _page_two_with_previous()
    cookies, secrets = start_active_attempt(tc, initial)
    label = "answer-next-time-up-preserves-saved"
    page_path = _page_route(1, 30)
    timer = _set_near_deadline_timer(tc, seconds_left=5.0)

    posted: list[Any] = []

    def save_post(request: Any) -> Reply:
        posted.append(request)
        if len(posted) == 1:
            _sleep_past_deadline(timer["ends_at"])
            return Reply(body=saved_reply("101"))
        return Reply(body=reload_reply(2))

    workflow_routes(tc, pages=[initial, after_save, page2], extra={("POST", SAVE_PATH): save_post})
    result = tc.run(answer_argv(tc, {"101": "o2"}, advance=True))
    assert_learner_failure(tc, result, label, TIME_UP_MESSAGE, native_codes="validation")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        label,
        cookies=cookies,
    )
    if len(posted) != 1:
        raise AssertionError(f"{label}: expected one autosave POST, got {len(posted)}")
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label}: a page-change POST was sent after time ran out")
    assert_no_secrets_in_result(result, secrets, label)
    _assert_active_timed(tc, label, timer=timer)
    _assert_lock_free(tc, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data.get("status") != "active" or status_data.get("operation") is not None:
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status_data.get("timer") is None or status_data["timer"].get("seconds_left") != 0:
        raise AssertionError(f"{label}: timer status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {
        "save_posts": 1,
        "next_posts": 0,
        "readback_preserved": True,
        "operation": None,
    }


@case(
    "ATT-17-answer-time-up-between-answers-stops-second",
    "when the timer expires after the first verified answer save, attempt answer stops before the second POST and keeps the cursor active",
    "ATT-17",
)
def att_17_answer_time_up_between_answers_stops_second(tc: Any) -> dict[str, Any]:
    initial = body(questions())
    after_first = body(questions(sc=("o2",), saved=("True", "False", "False")))
    cookies, secrets = start_active_attempt(tc, initial)
    label = "answer-time-up-between-answers"
    page_path = _page_route(1, 30)
    timer = _set_near_deadline_timer(tc, seconds_left=5.0)

    posted: list[Any] = []

    def save_post(request: Any) -> Reply:
        posted.append(request)
        if len(posted) == 1:
            _sleep_past_deadline(timer["ends_at"])
            return Reply(body=saved_reply("101"))
        return Reply(body=saved_reply("102"))

    workflow_routes(tc, pages=[initial, after_first], extra={("POST", SAVE_PATH): save_post})
    result = tc.run(answer_argv(tc, {"101": "o2", "102": ["o11"]}))
    assert_learner_failure(tc, result, label, TIME_UP_MESSAGE, native_codes="validation")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        label,
        cookies=cookies,
    )
    if len(posted) != 1:
        raise AssertionError(f"{label}: expected one autosave POST, got {len(posted)}")
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label}: the second answer save was posted after time ran out")
    assert_no_secrets_in_result(result, secrets, label)
    _assert_active_timed(tc, label, timer=timer)
    _assert_lock_free(tc, label)
    return {"first_saved": True, "second_posts": 0, "operation": None}


def _create_uncertain_submit(
    tc: Any, label: str
) -> tuple[dict[str, str], dict[str, str], dict[str, Any], bytes]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    page_path = _page_route(1, 30)
    workflow_routes(
        tc,
        pages=[page],
        extra={
            ("POST", SAVE_PATH): Reply(
                status=500,
                headers={"Content-Type": "text/html; charset=utf-8"},
                body=b"server error",
            )
        },
    )
    result = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(
        tc, result, label, SUBMIT_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
        ],
        label,
        cookies=cookies,
    )
    state = _assert_uncertain(tc, label, page=1, operation="submit")
    raw = (tc.config / CURSOR_NAME).read_bytes()
    assert_no_secrets_in_result(result, secrets, label)
    return cookies, secrets, state, raw


@case(
    "ATT-17-uncertain-submit-recovery-start-names-attempt",
    "after an uncertain submit, a recovery start that drops after POST leaves an uncertain start naming the attempt, non-continuable start refuses, and verify settles that attempt",
    "ATT-17",
)
def att_17_uncertain_submit_recovery_start_names_attempt(tc: Any) -> dict[str, Any]:
    cookies, secrets, state_before, _before_raw = _create_uncertain_submit(
        tc, "recovery-submit-setup"
    )
    label = "recovery-start-names-attempt"
    expected_intent = {**state_before, "status": "uncertain", "operation": "start"}

    observed: dict[str, Any] = {}

    def drop_post(_request: Any) -> Reply:
        _observe_at_post(tc, observed)
        raise DropConnection("synthetic dropped recovery start POST")

    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    paths = _install_flow(
        tc,
        continue_summary,
        post=drop_post,
        page=1,
        attempt_id=30,
        resume=True,
    )
    with mute_fixture_errors(tc.fixture):
        failed = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    assert_learner_failure(
        tc, failed, label, START_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        failed,
        [
            ("GET", START_WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
        ],
        label,
        cookies=cookies,
    )
    if sum(1 for request in failed.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label}: recovery POST was replayed")
    if "inProgress=true" not in paths["post"]:
        raise AssertionError(f"{label}: recovery POST did not continue: {paths['post']!r}")
    _assert_cursor_sealed(
        observed.get("cursor", {}), expected_intent, cookies, f"{label}-post"
    )
    _assert_lock_busy(observed.get("lock", {}), f"{label}-post")
    after = _assert_cursor_file(tc, cookies, expected_intent, f"{label}-after")
    if after["raw"] != observed["cursor"]["raw"]:
        raise AssertionError(f"{label}: cursor bytes changed after dropped recovery POST")
    _assert_lock_free(tc, label)
    assert_no_secrets_in_result(failed, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="start"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")

    install_routes(
        tc,
        _start_routes(
            _summary_page(can_take="false", start="false", resume="false", button=None)
        ),
    )
    refused = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    refused_label = f"{label}-not-continuable"
    assert_learner_failure(
        tc, refused, refused_label, NOT_CONTINUABLE_MESSAGE, native_codes="refused"
    )
    assert_requests(
        refused,
        [
            ("GET", START_WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        refused_label,
        cookies=cookies,
    )
    if any(request.method == "POST" for request in refused.requests):
        raise AssertionError(f"{refused_label}: a fresh start POST was sent")
    after_refusal = _assert_cursor_file(tc, cookies, expected_intent, refused_label)
    if after_refusal["raw"] != after["raw"]:
        raise AssertionError(f"{refused_label}: cursor bytes changed after refusal")
    _assert_lock_free(tc, refused_label)
    assert_no_secrets_in_result(refused, secrets, refused_label)

    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, listing_body=listing(), receipt_body=RECEIPT)
    settled = tc.run(verify_argv(tc))
    settled_label = f"{label}-verify"
    data = parse_success(tc, settled, settled_label)
    if data != receipt_output():
        raise AssertionError(f"{settled_label}: receipt mismatch: {data!r}")
    assert_requests(
        settled,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        settled_label,
        cookies=cookies,
    )
    assert_page_headers(
        settled.requests[1], f"{settled_label}-listing", referer=None, reload=True
    )
    assert_page_headers(
        settled.requests[2], f"{settled_label}-receipt", referer=frame, reload=True
    )
    expected_final = {**expected_intent, "status": "submitted", "operation": None}
    after_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    if after_state != expected_final:
        raise AssertionError(
            f"{settled_label}: cursor mismatch: {after_state!r} != {expected_final!r}"
        )
    if ((tc.config / CURSOR_NAME).stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{settled_label}: cursor mode changed")
    _assert_lock_free(tc, settled_label)
    assert_no_secrets_in_result(settled, secrets, settled_label)
    return {
        "recovery_attempt_id": 30,
        "not_continuable_refused": True,
        "verify_settled": True,
        "operation": None,
    }


@case(
    "ATT-17-different-attempt-in-progress-not-taken-over",
    "an uncertain submit is not taken over when start finds a different attempt in progress; forget then allows start to continue that attempt",
    "ATT-17",
)
def att_17_different_attempt_in_progress_not_taken_over(tc: Any) -> dict[str, Any]:
    cookies, secrets, state_before, _before_raw = _create_uncertain_submit(
        tc, "different-attempt-setup"
    )
    label = "different-attempt-in-progress"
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
        attempt_id=31,
        resume=True,
    )
    expected_requests = [
        ("GET", START_WHOAMI_PATH),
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
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    assert_learner_failure(
        tc, result, label, OTHER_ATTEMPT_MESSAGE, native_codes="refused"
    )
    assert_requests(result, expected_requests, label, cookies=cookies)
    expected_uncertain = {**state_before, "status": "uncertain", "operation": "start"}
    after = _assert_cursor_file(tc, cookies, expected_uncertain, label)
    _assert_lock_free(tc, label)
    assert_no_secrets_in_result(result, secrets, label)

    workflow_routes(tc)
    page_result = tc.run(page_argv(tc))
    page_label = f"{label}-page"
    assert_learner_failure(tc, page_result, page_label, REOPEN_MESSAGE)
    assert_requests(page_result, [("GET", WHOAMI_PATH)], page_label, cookies=cookies)
    if any("quiz_attempt_page_auto" in request.path for request in page_result.requests):
        raise AssertionError(f"{page_label}: page read despite unsettled start")
    after_page = _assert_cursor_file(tc, cookies, expected_uncertain, page_label)
    if after_page["raw"] != after["raw"]:
        raise AssertionError(f"{page_label}: cursor changed on page refusal")
    _assert_lock_free(tc, page_label)
    assert_no_secrets_in_result(page_result, secrets, page_label)

    forget = tc.run(forget_argv(tc, yes=True, json_output=True))
    forget_label = f"{label}-forget"
    forget_data = parse_success(tc, forget, forget_label)
    expected_forget = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "forgotten": True,
    }
    if forget_data != expected_forget:
        raise AssertionError(f"{forget_label}: forget mismatch: {forget_data!r}")
    if forget.requests:
        raise AssertionError(f"{forget_label}: forget contacted the fixture")
    if forget.stderr != "":
        raise AssertionError(f"{forget_label}: unexpected stderr: {forget.stderr[:300]!r}")
    cursor_path = tc.config / CURSOR_NAME
    if cursor_path.exists() or cursor_path.is_symlink():
        raise AssertionError(f"{forget_label}: cursor was not deleted")
    _assert_lock_free(tc, forget_label)
    assert_no_secrets_in_result(forget, secrets, forget_label)

    paths_after = _install_flow(
        tc,
        continue_summary,
        page=1,
        attempt_id=31,
        resume=True,
    )
    continued = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    continued_label = f"{label}-start-31"
    continued_data = parse_success(tc, continued, continued_label)
    if (
        continued_data.get("attempt_id") != 31
        or continued_data.get("page") != 1
        or continued_data.get("resumed") is not True
    ):
        raise AssertionError(f"{continued_label}: unexpected start: {continued_data!r}")
    assert_requests(
        continued,
        [
            ("GET", START_WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths_after["post"]),
            ("GET", paths_after["outer"]),
            ("GET", paths_after["inner"]),
            ("GET", paths_after["process"]),
            ("GET", paths_after["frame"]),
            ("GET", paths_after["timer"]),
            ("GET", paths_after["learner_page"]),
        ],
        continued_label,
        cookies=cookies,
    )
    continued_state = _decrypt_cursor(tc, cursor_path)
    if (
        continued_state.get("status") != "active"
        or continued_state.get("operation") is not None
        or continued_state.get("attempt_id") != 31
        or continued_state.get("page") != 1
    ):
        raise AssertionError(f"{continued_label}: unexpected cursor: {continued_state!r}")
    _assert_lock_free(tc, continued_label)
    assert_no_secrets_in_result(continued, secrets, continued_label)
    return {
        "kept_attempt": 30,
        "refused_attempt": 31,
        "forgot_then_continued": 31,
    }


@case(
    "ATT-17-operation-lock-rejects-concurrent-actions",
    "the learner operation lock rejects page, next, previous, submit and verify before any request or cursor change, then releases cleanly",
    "ATT-17",
)
def att_17_operation_lock_rejects_concurrent_actions(tc: Any) -> dict[str, Any]:
    cookies, secrets = start_active_attempt(tc, _saved_page())
    label = "operation-lock-rejects-concurrent"
    path = tc.config / CURSOR_NAME
    baseline_raw = path.read_bytes()
    baseline_state = _decrypt_cursor(tc, path)
    lock_path = tc.config / "learner-10-20.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    actions = [
        ("page", page_argv(tc)),
        ("next", write_argv(tc, "next")),
        ("previous", write_argv(tc, "previous")),
        ("submit", write_argv(tc, "submit")),
        ("verify", verify_argv(tc)),
    ]
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name, argv in actions:
            tag = f"{label}-{name}"
            result = tc.run(argv)
            assert_learner_failure(tc, result, tag, BUSY_LOCK_MESSAGE, native_codes="refused")
            if result.requests:
                raise AssertionError(
                    f"{tag}: busy lock contacted the fixture: "
                    f"{[(request.method, request.path) for request in result.requests]!r}"
                )
            if path.read_bytes() != baseline_raw or _decrypt_cursor(tc, path) != baseline_state:
                raise AssertionError(f"{tag}: busy lock changed the cursor")
            assert_no_secrets_in_result(result, secrets, tag)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    _assert_lock_free(tc, label)
    return {
        "actions": [name for name, _ in actions],
        "requests": 0,
        "cursor_unchanged": True,
    }


@case(
    "ATT-17-submit-interrupted-before-final-request",
    "interrupting submit while fetching the confirmation keeps the sealed uncertain submit intent before the final RPC, releases the lock, and leaves verify available",
    "ATT-17",
)
def att_17_submit_interrupted_before_final_request(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    label = "submit-interrupted-before-final"
    page_path = _page_route(1, 30)
    initial_state = _decrypt_cursor(tc, tc.config / CURSOR_NAME)
    expected_intent = {**initial_state, "status": "uncertain", "operation": "submit"}
    finish_observed: dict[str, Any] = {}
    confirm_observed: dict[str, Any] = {}
    flags = {"posted": False, "killed": False, "done": False}

    def finish_post(_request: Any) -> Reply:
        _observe_at_post(tc, finish_observed)
        return Reply(body=FINISHED)

    def confirm_get(_request: Any) -> Reply:
        _observe_at_post(tc, confirm_observed)
        flags["posted"] = True
        deadline = time.monotonic() + 5.0
        while not flags["killed"] and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(0.25)
        flags["done"] = True
        return Reply(body=confirmation())

    workflow_routes(
        tc,
        pages=[page],
        rpc_body=reply(),
        extra={
            ("POST", SAVE_PATH): finish_post,
            ("GET", CONFIRM_PATH): confirm_get,
        },
    )
    env = tc.build_env()
    argv = tc.command(write_argv(tc, "submit"))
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
            _wait_for(lambda: flags["posted"], 5.0, label)
            if proc.poll() is not None:
                raise AssertionError(
                    f"{label}: CLI exited before SIGINT with code {proc.returncode}"
                )
            os.kill(proc.pid, signal.SIGINT)
            flags["killed"] = True
            try:
                stdout_b, stderr_b = proc.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout_b, stderr_b = proc.communicate()
                raise AssertionError(f"{label}: CLI did not exit after SIGINT") from None
            _wait_for(lambda: flags["done"], 2.0, f"{label}-handler")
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
    tagged = _assertion_label(tc, label, ASSERT_PARITY)
    if result.exit_code == 0:
        raise AssertionError(f"{tagged}: CLI exited 0 after SIGINT")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: interrupted submit POST was replayed")
    if any(request.path == RPC_PATH for request in result.requests):
        raise AssertionError(f"{tagged}: interrupted submit sent the final RPC request")
    _assert_cursor_sealed(finish_observed.get("cursor", {}), expected_intent, cookies, f"{tagged}-finish")
    _assert_cursor_sealed(confirm_observed.get("cursor", {}), expected_intent, cookies, f"{tagged}-confirm")
    _assert_lock_busy(finish_observed.get("lock", {}), f"{tagged}-finish")
    _assert_lock_busy(confirm_observed.get("lock", {}), f"{tagged}-confirm")
    after = _assert_cursor_file(tc, cookies, expected_intent, f"{tagged}-after")
    if after["raw"] != confirm_observed["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: learner cursor bytes changed after interrupt")
    lock_after = _assert_lock_free(tc, tagged)
    assert_no_secrets_in_result(result, secrets, tagged)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="submit"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc)
    refused = tc.run(write_argv(tc, "submit"))
    refused_label = f"{label}-resubmit"
    assert_learner_failure(
        tc, refused, refused_label, SUBMIT_UNVERIFIED_MESSAGE, native_codes="refused"
    )
    assert_requests(refused, [("GET", WHOAMI_PATH)], refused_label, cookies=cookies)
    after_refusal = _assert_cursor_file(tc, cookies, expected_intent, refused_label)
    if after_refusal["raw"] != after["raw"]:
        raise AssertionError(f"{refused_label}: cursor bytes changed after refusal")
    _assert_lock_free(tc, refused_label)
    assert_no_secrets_in_result(refused, secrets, refused_label)

    workflow_routes(tc, listing_body=listing(in_progress=True))
    progress = tc.run(verify_argv(tc))
    progress_label = f"{label}-verify-in-progress"
    assert_learner_failure(tc, progress, progress_label, NOT_SUBMITTED_MESSAGE)
    assert_requests(
        progress,
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET)],
        progress_label,
        cookies=cookies,
    )
    assert_page_headers(
        progress.requests[1], f"{progress_label}-listing", referer=None, reload=True
    )
    if any(request.method != "GET" for request in progress.requests):
        raise AssertionError(f"{progress_label}: verify sent a non-GET request")
    after_progress = _assert_cursor_file(tc, cookies, expected_intent, progress_label)
    if after_progress["raw"] != after["raw"]:
        raise AssertionError(f"{progress_label}: cursor changed")
    _assert_lock_free(tc, progress_label)
    assert_no_secrets_in_result(progress, secrets, progress_label)

    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, listing_body=listing(), receipt_body=RECEIPT)
    settled = tc.run(verify_argv(tc))
    settled_label = f"{label}-verify-settled"
    data = parse_success(tc, settled, settled_label)
    if data != receipt_output():
        raise AssertionError(f"{settled_label}: receipt mismatch: {data!r}")
    assert_requests(
        settled,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        settled_label,
        cookies=cookies,
    )
    assert_page_headers(
        settled.requests[1], f"{settled_label}-listing", referer=None, reload=True
    )
    assert_page_headers(
        settled.requests[2], f"{settled_label}-receipt", referer=frame, reload=True
    )
    if any(request.method != "GET" for request in settled.requests):
        raise AssertionError(f"{settled_label}: verify sent a non-GET request")
    expected_final = {**expected_intent, "status": "submitted", "operation": None}
    _assert_cursor_file(tc, cookies, expected_final, settled_label)
    _assert_lock_free(tc, settled_label)
    assert_no_secrets_in_result(settled, secrets, settled_label)
    return {
        "exit_code": result.exit_code,
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "interrupted_at": "confirmation-before-final-rpc",
        "final_request_sent": False,
        "intent_operation": "submit",
        "cursor_bytes_unchanged": True,
        "lock_at_finish": finish_observed["lock"],
        "lock_at_confirmation": confirm_observed["lock"],
        "lock_after": lock_after,
        "resubmit_refused_without_request": True,
        "verify_in_progress_kept_uncertain": True,
        "verify_settled": True,
    }


@case(
    "ATT-17-answer-persistence-failure-leaves-uncertain-saved",
    "a local cursor persistence failure after a verified answer save fails the command, keeps the sealed uncertain answer cursor, and a later page readback settles the saved answer without replay",
    "ATT-17",
)
def att_17_answer_persistence_failure_leaves_uncertain_saved(tc: Any) -> dict[str, Any]:
    unsaved = body(questions())
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    cookies, secrets = start_active_attempt(tc, unsaved)
    label = "answer-persistence-failure"
    page_path = _page_route(1, 30)
    config_dir = tc.config
    moved_dir = config_dir.with_name(f"{config_dir.name}-persistence-failure-real")
    if moved_dir.exists() or config_dir.is_symlink():
        raise AssertionError(f"{label}: unexpected pre-existing config layout")
    pages = deque([unsaved, after_101])
    swapped = {"done": False}
    held: dict[str, Any] = {}

    def page_get(_request: Any) -> Reply:
        if not pages:
            return Reply.json(500, {"Message": "unexpected extra page request"})
        page = pages.popleft()
        if not pages and not swapped["done"]:
            held["intent_raw"] = (config_dir / CURSOR_NAME).read_bytes()
            os.rename(config_dir, moved_dir)
            os.symlink(moved_dir.name, config_dir)
            swapped["done"] = True
        return Reply(body=page)

    save_observed: dict[str, Any] = {}

    def save_post(_request: Any) -> Reply:
        _observe_at_post(tc, save_observed)
        return Reply(body=saved_reply("101"))

    workflow_routes(
        tc,
        extra={
            ("GET", PAGE_PATH): page_get,
            ("POST", SAVE_PATH): save_post,
        },
    )
    try:
        result = tc.run(answer_argv(tc, {"101": "o2"}))
    finally:
        if config_dir.is_symlink():
            config_dir.unlink()
        if moved_dir.exists() and not config_dir.exists():
            os.rename(moved_dir, config_dir)
    if not swapped["done"]:
        raise AssertionError(f"{label}: the readback did not exercise the persistence swap")
    classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    tagged = _assertion_label(tc, label, classification)
    _assert_start_error(
        tc,
        result,
        label,
        classification=classification,
        native_code="storage",
        native_message=STORE_ERROR_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tagged}: verified save was replayed after persistence failure")
    assert_no_secrets_in_result(result, secrets, tagged)
    state_before = _assert_uncertain(tc, f"{tagged}-uncertain", page=1, operation="answer")
    _assert_cursor_sealed(save_observed.get("cursor", {}), state_before, cookies, f"{tagged}-save")
    _assert_lock_busy(save_observed.get("lock", {}), f"{tagged}-save")
    after = _assert_cursor_file(tc, cookies, state_before, f"{tagged}-after")
    if after["raw"] != held.get("intent_raw") or after["raw"] != save_observed["cursor"]["raw"]:
        raise AssertionError(f"{tagged}: uncertain cursor bytes were not preserved")
    lock_after = _assert_lock_free(tc, tagged)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="answer"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")

    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, pages=[after_101])
    settled = tc.run(page_argv(tc))
    settled_label = f"{label}-settle"
    settled_data = parse_success(tc, settled, settled_label)
    expected_partial = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, saved=False),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if settled_data != expected_partial:
        raise AssertionError(f"{settled_label}: settled page mismatch: {settled_data!r}")
    assert_requests(
        settled,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        settled_label,
        cookies=cookies,
    )
    assert_page_headers(settled.requests[1], f"{settled_label}-page", referer=frame, reload=True)
    if any(request.method == "POST" for request in settled.requests):
        raise AssertionError(f"{settled_label}: page settlement sent a write")
    _assert_active(tc, settled_label, page=1)
    _assert_lock_free(tc, settled_label)
    assert_no_secrets_in_result(settled, secrets, settled_label)
    return {
        "assertion_classification": classification,
        "parity": False,
        "target_error": STORE_ERROR_MESSAGE if tc.is_native else REFERENCE_GENERIC_ERROR,
        "outcome": "local-persistence-failure-after-verified-save",
        "requests": 4,
        "cursor_bytes_unchanged": True,
        "saved_answer_readback": True,
        "settled_by_page_without_replay": True,
        "lock_after": lock_after,
    }


@case(
    "ATT-17-answer-record-failure-after-two-saves-preserves-both",
    "a local cursor record failure after two verified answer saves keeps both saved answers, leaves the sealed uncertain answer cursor unchanged, and settles active by page readback without replay",
    "ATT-17",
)
def att_17_answer_record_failure_after_two_saves_preserves_both(tc: Any) -> dict[str, Any]:
    unsaved = body(questions())
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    after_102 = body(questions(sc=("o2",), ms=("o11",), saved=("True", "True", "False")))
    cookies, secrets = start_active_attempt(tc, unsaved)
    label = "answer-record-failure-two-saves"
    page_path = _page_route(1, 30)
    config_dir = tc.config
    moved_dir = config_dir.with_name(f"{config_dir.name}-record-failure-real")
    if moved_dir.exists() or config_dir.is_symlink():
        raise AssertionError(f"{label}: unexpected pre-existing config layout")
    pages = deque([unsaved, after_101, after_102])
    swapped = {"done": False}
    held: dict[str, Any] = {}

    def page_get(_request: Any) -> Reply:
        if not pages:
            return Reply.json(500, {"Message": "unexpected extra page request"})
        page = pages.popleft()
        if not pages and not swapped["done"]:
            held["intent_raw"] = (config_dir / CURSOR_NAME).read_bytes()
            os.rename(config_dir, moved_dir)
            os.symlink(moved_dir.name, config_dir)
            swapped["done"] = True
        return Reply(body=page)

    saves: list[str] = []
    save_observed: list[dict[str, Any]] = []

    def save_post(_request: Any) -> Reply:
        snapshot: dict[str, Any] = {}
        _observe_at_post(tc, snapshot)
        save_observed.append(snapshot)
        saved = "101" if not saves else "102"
        saves.append(saved)
        return Reply(body=saved_reply(saved))

    workflow_routes(
        tc,
        extra={
            ("GET", PAGE_PATH): page_get,
            ("POST", SAVE_PATH): save_post,
        },
    )
    try:
        result = tc.run(answer_argv(tc, {"101": "o2", "102": ["o11"]}))
    finally:
        if config_dir.is_symlink():
            config_dir.unlink()
        if moved_dir.exists() and not config_dir.exists():
            os.rename(moved_dir, config_dir)
    if not swapped["done"] or saves != ["101", "102"]:
        raise AssertionError(
            f"{label}: expected two verified saves before local failure, got saves={saves!r}"
        )
    classification = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    tagged = _assertion_label(tc, label, classification)
    _assert_start_error(
        tc,
        result,
        label,
        classification=classification,
        native_code="storage",
        native_message=STORE_ERROR_MESSAGE,
        reference_message=REFERENCE_GENERIC_ERROR,
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        tagged,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 2:
        raise AssertionError(f"{tagged}: verified saves were replayed after persistence failure")
    assert_no_secrets_in_result(result, secrets, tagged)
    state = _assert_uncertain(tc, f"{tagged}-uncertain", page=1, operation="answer")
    for index, snapshot in enumerate(save_observed, start=1):
        _assert_cursor_sealed(
            snapshot.get("cursor", {}), state, cookies, f"{tagged}-save-{index}"
        )
        _assert_lock_busy(snapshot.get("lock", {}), f"{tagged}-save-{index}")
    after = _assert_cursor_file(tc, cookies, state, f"{tagged}-after")
    if after["raw"] != held.get("intent_raw"):
        raise AssertionError(f"{tagged}: uncertain cursor bytes changed after local write failure")
    if any(after["raw"] != snapshot["cursor"]["raw"] for snapshot in save_observed):
        raise AssertionError(f"{tagged}: cursor bytes changed between saves and failure")
    lock_after = _assert_lock_free(tc, tagged)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="answer"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc, pages=[after_102])
    settled = tc.run(page_argv(tc))
    settled_label = f"{label}-settle"
    settled_data = parse_success(tc, settled, settled_label)
    expected_saved = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, selected=("o11",), saved=True),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if settled_data != expected_saved:
        raise AssertionError(f"{settled_label}: settled page mismatch: {settled_data!r}")
    assert_requests(
        settled,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        settled_label,
        cookies=cookies,
    )
    if any(request.method == "POST" for request in settled.requests):
        raise AssertionError(f"{settled_label}: page settlement replayed a write")
    _assert_active(tc, settled_label, page=1)
    _assert_lock_free(tc, settled_label)
    assert_no_secrets_in_result(settled, secrets, settled_label)
    return {
        "assertion_classification": classification,
        "parity": False,
        "target_error": STORE_ERROR_MESSAGE if tc.is_native else REFERENCE_GENERIC_ERROR,
        "outcome": "local-record-failure-after-two-verified-saves",
        "posts": 2,
        "saved_answers": [101, 102],
        "cursor_bytes_unchanged": True,
        "settled_by_page_without_replay": True,
        "lock_after": lock_after,
    }


@case(
    "ATT-17-answer-second-readback-mismatch-preserves-first",
    "when the readback after the second answer save omits it, answer fails without replay, keeps the first saved answer and sealed uncertain cursor, and page settles active",
    "ATT-17",
)
def att_17_answer_second_readback_mismatch_preserves_first(tc: Any) -> dict[str, Any]:
    unsaved = body(questions())
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    cookies, secrets = start_active_attempt(tc, unsaved)
    label = "answer-second-readback-mismatch"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)

    workflow_routes(
        tc,
        pages=[unsaved, after_101, after_101],
        posts=[saved_reply("101"), saved_reply("102")],
    )
    result = tc.run(answer_argv(tc, {"101": "o2", "102": ["o11"]}))
    assert_learner_failure(
        tc, result, label, SAVE_UNKNOWN_MESSAGE, native_codes="unknown_outcome"
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        label,
        cookies=cookies,
    )
    expected_posts = (
        "3,1,201,300,1",
        "3,1,202,300,2",
    )
    post_requests = [request for request in result.requests if request.method == "POST"]
    if len(post_requests) != 2:
        raise AssertionError(f"{label}: expected two answer POSTs, got {len(post_requests)}")
    assert_save_fields(
        post_requests[0],
        f"{label}-101",
        actionparam=expected_posts[0],
        values={"tAtom201_300": "o2"},
        absent=("tAtom202_300_o11", "tAtom202_300_o12", "tAtom202_300_o13"),
        referer=page_path,
        flags={"z_c": "0", "z_r101": "0", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    assert_save_fields(
        post_requests[1],
        f"{label}-102",
        actionparam=expected_posts[1],
        values={"tAtom201_300": "o2", "tAtom202_300_o11": "1"},
        absent=("tAtom202_300_o12", "tAtom202_300_o13"),
        referer=page_path,
        flags={"z_c": "1", "z_r101": "1", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    assert_page_headers(result.requests[1], f"{label}-page", referer=frame, reload=True)
    assert_page_headers(result.requests[3], f"{label}-readback-one", referer=frame, reload=True)
    assert_page_headers(result.requests[5], f"{label}-readback-two", referer=frame, reload=True)
    state = _assert_uncertain(tc, label, page=1, operation="answer")
    _assert_cursor_file(tc, cookies, state, f"{label}-cursor")
    lock_after = _assert_lock_free(tc, label)
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="answer"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc, pages=[after_101])
    settled = tc.run(page_argv(tc))
    settled_label = f"{label}-settle"
    settled_data = parse_success(tc, settled, settled_label)
    expected_partial = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, saved=False),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if settled_data != expected_partial:
        raise AssertionError(f"{settled_label}: settled page mismatch: {settled_data!r}")
    assert_requests(
        settled,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        settled_label,
        cookies=cookies,
    )
    assert_page_headers(settled.requests[1], f"{settled_label}-page", referer=frame, reload=True)
    if any(request.method == "POST" for request in settled.requests):
        raise AssertionError(f"{settled_label}: page settlement replayed a write")
    _assert_active(tc, settled_label, page=1)
    _assert_lock_free(tc, settled_label)
    assert_no_secrets_in_result(settled, secrets, settled_label)
    return {
        "parity": True,
        "outcome": "second-readback-mismatch-after-successful-save-replies",
        "posts_before_failure": 2,
        "first_answer_preserved": True,
        "second_answer_omitted_by_fixture": True,
        "settled_by_page_without_replay": True,
        "lock_after": lock_after,
    }
