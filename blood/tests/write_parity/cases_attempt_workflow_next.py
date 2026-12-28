"""Focused learner attempt next-page comparisons: turn, readback and recovery."""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    ADVANCE_UNKNOWN_MESSAGE,
    LEARNER_BUTTONS,
    NEXT,
    NEXT_POST,
    PREVIOUS,
    REOPEN_MESSAGE,
    WHOAMI_PATH,
    assert_learner_failure,
    assert_no_secrets_in_result,
    assert_page_headers,
    assert_requests,
    assert_save_fields,
    body,
    goself,
    page_output,
    parse_success,
    question_data,
    questions,
    reload_reply,
    start_active_attempt,
    status_argv,
    status_output,
    workflow_routes,
    write_argv,
)
from write_parity.cases_attempt import _attempt_frame_route, _page_route
from write_parity.cases_attempt_page import PAGE_PATH
from write_parity.support import case_registry

CASES, case = case_registry()


def _page_one() -> bytes:
    return body(
        questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
    )


def _page_two_empty() -> bytes:
    return body(
        questions(page=2, only="3"),
        page=2,
        extra=LEARNER_BUTTONS + PREVIOUS,
        flags={101: "1", 102: "1"},
    )


@case(
    "ATT-20-next-page-turn",
    "attempt next posts the page change once and returns the read-back next page",
    "ATT-20",
)
def att_20_next_page_turn(tc: Any) -> dict[str, Any]:
    page1 = _page_one()
    page2 = _page_two_empty()
    cookies, secrets = start_active_attempt(tc, page1)
    label = "next-page-turn"
    page1_path = _page_route(1, 30)
    frame1 = _attempt_frame_route(1, 30)
    workflow_routes(tc, pages=[page1, page2], posts=[reload_reply(2)])
    result = tc.run(write_argv(tc, "next"))
    data = parse_success(tc, result, label)
    expected = page_output(
        [question_data(103, saved=False)],
        page=2,
        has_next=False,
        has_previous=True,
    )
    if data != expected:
        raise AssertionError(f"{label}: next output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", NEXT_POST),
            ("GET", goself(2, "0")),
        ],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-read", referer=frame1, reload=True)
    assert_save_fields(
        result.requests[2],
        f"{label}-change",
        actionparam="2,2,1",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
        },
        absent=("tAtom202_300_o12",),
        referer=page1_path,
        flags={"z_c": "2", "z_r101": "1", "z_r102": "1", "z_r103": "0", "z_r104": "0"},
    )
    assert_page_headers(
        result.requests[3],
        f"{label}-target",
        referer=page1_path,
        reload=False,
    )
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="active", page=2, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {"page": 2, "requests": 4, "posts": 1}


@case(
    "ATT-17-next-unknown-no-replay",
    "attempt next keeps an unverified page change uncertain without replay until start reopens it",
    "ATT-17",
)
def att_17_next_unknown_no_replay(tc: Any) -> dict[str, Any]:
    page1 = _page_one()
    cookies, secrets = start_active_attempt(tc, page1)
    label = "next-unknown"
    page1_path = _page_route(1, 30)
    workflow_routes(tc, pages=[page1], posts=[reload_reply(3)])
    result = tc.run(write_argv(tc, "next"))
    assert_learner_failure(tc, result, label, ADVANCE_UNKNOWN_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", NEXT_POST),
        ],
        label,
        cookies=cookies,
    )
    assert_save_fields(
        result.requests[2],
        f"{label}-change",
        actionparam="2,2,1",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
        },
        absent=("tAtom202_300_o12",),
        referer=page1_path,
        flags={"z_c": "2", "z_r101": "1", "z_r102": "1", "z_r103": "0", "z_r104": "0"},
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label}: the page change was replayed")
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="next"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")

    workflow_routes(tc)
    retry = tc.run(write_argv(tc, "next"))
    assert_learner_failure(tc, retry, f"{label}-retry", REOPEN_MESSAGE)
    assert_requests(retry, [("GET", WHOAMI_PATH)], f"{label}-retry", cookies=cookies)

    page_read = tc.run(["student", "attempt", "page", "10", "20", "--json"])
    assert_learner_failure(tc, page_read, f"{label}-page", REOPEN_MESSAGE)
    assert_requests(
        page_read,
        [("GET", WHOAMI_PATH)],
        f"{label}-page",
        cookies=cookies,
    )
    if any(PAGE_PATH in request.path for request in page_read.requests):
        raise AssertionError(f"{label}: page read despite an unsettled page change")
    return {"posts": 1, "no_replay": True, "reopen_required": True}
