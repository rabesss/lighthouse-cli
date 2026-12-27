"""Focused learner attempt answer comparisons: save, readback, repeat, recovery."""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    AUTOSAVE_POST,
    SAVE_UNKNOWN_MESSAGE,
    WHOAMI_PATH,
    answer_argv,
    assert_learner_failure,
    assert_no_secrets_in_result,
    assert_page_headers,
    assert_requests,
    assert_save_fields,
    body,
    page_argv,
    page_output,
    parse_success,
    question_data,
    questions,
    saved_reply,
    start_active_attempt,
    status_argv,
    status_output,
    workflow_routes,
)
from write_parity.cases_attempt import _attempt_frame_route, _page_route
from write_parity.support import case_registry

CASES, case = case_registry()

ANSWER_ALL = {"101": "o2", "102": ["o11", "o13"], "103": ["four", "six"]}


def _unsaved() -> bytes:
    return body(questions())


def _after_101() -> bytes:
    return body(questions(sc=("o2",), saved=("True", "False", "False")))


def _after_102() -> bytes:
    return body(questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False")))


def _saved() -> bytes:
    return body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        )
    )


@case(
    "ATT-20-answer-save-readback-repeat",
    "attempt answer saves each changed question once, reads back, and repeats without posting",
    "ATT-20",
)
def att_20_answer_save_readback_repeat(tc: Any) -> dict[str, Any]:
    cookies, secrets = start_active_attempt(tc, _unsaved())
    label = "answer-save-readback-repeat"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)
    workflow_routes(
        tc,
        pages=[_unsaved(), _after_101(), _after_102(), _saved()],
        posts=[saved_reply("101"), saved_reply("102"), saved_reply("103")],
    )
    result = tc.run(answer_argv(tc, ANSWER_ALL))
    data = parse_success(tc, result, label)
    expected = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, selected=("o11", "o13"), saved=True),
            question_data(103, blanks=("four", "six"), saved=True),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if data != expected:
        raise AssertionError(f"{label}: answer output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page_path),
        ],
        label,
        cookies=cookies,
    )
    for index in (1, 3, 5, 7):
        assert_page_headers(
            result.requests[index],
            f"{label}-page-{index}",
            referer=frame,
            reload=True,
        )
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
            "tAtom202_300_o13": "1",
            "tAtom203_300_601": "",
            "tAtom203_300_602": "",
        },
        absent=("tAtom202_300_o12",),
        referer=page_path,
        flags={"z_c": "1", "z_r101": "1", "z_r102": "0", "z_r103": "0", "z_r104": "0"},
    )
    assert_save_fields(
        result.requests[6],
        f"{label}-103",
        actionparam="3,1,203,300,3",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
            "tAtom203_300_601": "four",
            "tAtom203_300_602": "six",
        },
        absent=("tAtom202_300_o12",),
        referer=page_path,
        flags={"z_c": "2", "z_r101": "1", "z_r102": "1", "z_r103": "0", "z_r104": "0"},
    )
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="active", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc, pages=[_saved()])
    repeat = tc.run(answer_argv(tc, ANSWER_ALL))
    repeat_data = parse_success(tc, repeat, f"{label}-repeat")
    if repeat_data != expected:
        raise AssertionError(
            f"{label}: repeated answer output mismatch: {repeat_data!r} != {expected!r}"
        )
    if repeat.stderr != "":
        raise AssertionError(f"{label}: repeat has unexpected stderr: {repeat.stderr[:500]!r}")
    assert_requests(
        repeat,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        f"{label}-repeat",
        cookies=cookies,
    )
    if any(request.method != "GET" for request in repeat.requests):
        raise AssertionError(f"{label}: repeated answer sent a non-GET request")
    assert_page_headers(
        repeat.requests[1],
        f"{label}-repeat-page",
        referer=frame,
        reload=True,
    )
    assert_no_secrets_in_result(repeat, secrets, f"{label}-repeat")
    return {
        "saved_same_answers": True,
        "posts": sum(1 for request in result.requests if request.method == "POST"),
        "repeat_requests": 2,
        "repeat_posts": 0,
    }


@case(
    "ATT-17-answer-partial-readback-no-replay",
    "attempt answer treats a mismatched readback as unverified, sends no replay, and settles on page",
    "ATT-17",
)
def att_17_answer_partial_readback_no_replay(tc: Any) -> dict[str, Any]:
    base = body(questions(sc=("o2",), saved=("True", "False", "False")))
    cookies, secrets = start_active_attempt(tc, base)
    label = "answer-partial-readback"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)
    workflow_routes(tc, pages=[base, base], posts=[saved_reply("102")])
    result = tc.run(answer_argv(tc, {"102": ["o11"]}))
    assert_learner_failure(tc, result, label, SAVE_UNKNOWN_MESSAGE)
    if result.stdout.strip() == "":
        raise AssertionError(f"{label}: failure produced no JSON document")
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
    assert_page_headers(result.requests[1], f"{label}-page", referer=frame, reload=True)
    assert_page_headers(result.requests[3], f"{label}-readback", referer=frame, reload=True)
    assert_save_fields(
        result.requests[2],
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
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{label}: the failed save was replayed")
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="uncertain", page=1, operation="answer"):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests != []:
        raise AssertionError(f"{label}: status contacted the fixture")

    workflow_routes(tc, pages=[base])
    settled = tc.run(page_argv(tc))
    settled_data = parse_success(tc, settled, f"{label}-settle")
    expected = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, saved=False),
            question_data(103, saved=False),
        ],
        page=1,
        has_next=False,
        has_previous=False,
    )
    if settled_data != expected:
        raise AssertionError(f"{label}: settled page mismatch: {settled_data!r} != {expected!r}")
    assert_requests(
        settled,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        f"{label}-settle",
        cookies=cookies,
    )
    status_after = tc.run(status_argv(tc))
    status_after_data = parse_success(tc, status_after, f"{label}-status-after")
    if status_after_data != status_output(status="active", page=1, operation=None):
        raise AssertionError(f"{label}: settled status mismatch: {status_after_data!r}")
    return {"posts_before_failure": 1, "no_replay": True, "settled": True}
