"""Focused learner attempt previous-page comparisons: turn back and first-page refusal."""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    LEARNER_BUTTONS,
    NEXT,
    PREVIOUS,
    PREVIOUS_POST,
    REFUSE_LEARNER_FIRST_PAGE,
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
from write_parity.support import case_registry

CASES, case = case_registry()


def _page_one(flags: dict[int, str] | None = None) -> bytes:
    return body(
        questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
        flags=flags,
    )


def _page_two_saved() -> bytes:
    return body(
        questions(page=2, fb=("four", "six"), saved=("False", "False", "True"), only="3"),
        page=2,
        extra=LEARNER_BUTTONS + PREVIOUS,
        flags={101: "1", 102: "1"},
    )


@case(
    "ATT-20-previous-page-turn",
    "attempt previous posts the page change once and returns the read-back previous page",
    "ATT-20",
)
def att_20_previous_page_turn(tc: Any) -> dict[str, Any]:
    page1 = _page_one()
    page1_after = _page_one(flags={103: "1"})
    page2 = _page_two_saved()
    cookies, secrets = start_active_attempt(tc, page1)
    label = "previous-page-turn"
    page1_path = _page_route(1, 30)
    workflow_routes(tc, pages=[page1, page2], posts=[reload_reply(2)])
    setup = tc.run(write_argv(tc, "next"))
    setup_data = parse_success(tc, setup, f"{label}-setup-next")
    if setup_data.get("page") != 2:
        raise AssertionError(f"{label}: setup next did not land on page 2: {setup_data!r}")

    page2_path = goself(2, "0")
    workflow_routes(tc, pages=[page2, page1_after], posts=[reload_reply(1)])
    result = tc.run(write_argv(tc, "previous"))
    data = parse_success(tc, result, label)
    expected = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, selected=("o11", "o13"), saved=True),
        ],
        page=1,
        has_next=True,
        has_previous=False,
    )
    if data != expected:
        raise AssertionError(f"{label}: previous output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", PREVIOUS_POST),
            ("GET", goself(1, "1")),
        ],
        label,
        cookies=cookies,
    )
    assert_page_headers(
        result.requests[1],
        f"{label}-read",
        referer=page1_path,
        reload=True,
    )
    assert_save_fields(
        result.requests[2],
        f"{label}-change",
        actionparam="2,1,2",
        values={"tAtom203_300_601": "four", "tAtom203_300_602": "six"},
        referer=page2_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    assert_page_headers(
        result.requests[3],
        f"{label}-target",
        referer=page2_path,
        reload=False,
    )
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="active", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")
    return {"page": 1, "requests": 4, "posts": 1}


@case(
    "ATT-22-previous-first-page-refused",
    "attempt previous refuses on the first page before any write and keeps the cursor active",
    "ATT-22",
)
def att_22_previous_first_page_refused(tc: Any) -> dict[str, Any]:
    page1 = _page_one()
    cookies, secrets = start_active_attempt(tc, page1)
    label = "previous-first-page"
    page1_path = _page_route(1, 30)
    frame1 = _attempt_frame_route(1, 30)
    workflow_routes(tc, pages=[page1])
    result = tc.run(write_argv(tc, "previous"))
    assert_learner_failure(tc, result, label, REFUSE_LEARNER_FIRST_PAGE)
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", page1_path)],
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-read", referer=frame1, reload=True)
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: refusal sent a write request")
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="active", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    return {"posts": 0, "cursor_active": True}
