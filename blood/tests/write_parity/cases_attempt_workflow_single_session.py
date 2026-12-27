"""Registered single-session 19-step learner workflow comparison (ATT-20).

Runs the original seven single-page commands and twelve two-page commands in
order against one synthetic account/config root per target.  The second start
opens attempt 31 without resetting the session, cookies, cursor or fixture.
"""
from __future__ import annotations

from typing import Any

from write_parity.attempt_command_support import (
    AUTOSAVE_POST,
    CONFIRM_GET,
    FINISH_POST,
    LEARNER_BUTTONS,
    LISTING_GET,
    NEXT,
    NEXT_POST,
    PREVIOUS,
    PREVIOUS_POST,
    RECEIPT,
    RECEIPT_GET,
    RPC_POST,
    SAVE_UNKNOWN_MESSAGE,
    WHOAMI_PATH,
    answer_argv,
    assert_learner_failure,
    assert_no_secrets_in_result,
    assert_requests,
    body,
    confirm_get,
    confirmation,
    finished_reply,
    goself,
    listing,
    page_argv,
    page_output,
    parse_success,
    question_data,
    questions,
    receipt_get,
    receipt_output,
    reload_reply,
    reply,
    rpc_post,
    saved_reply,
    start_routes,
    status_argv,
    status_output,
    verify_argv,
    workflow_routes,
    write_argv,
)
from write_parity.cases_attempt import _page_route, start_argv
from write_parity.support import case_registry, seed_cookies

CASES, case = case_registry()

ANSWER_ALL = {"101": "o2", "102": ["o11", "o13"], "103": ["four", "six"]}
START_QUIZ = {
    "name": "Week 3",
    "forward_only": False,
    "attempts_allowed": 2,
    "time_limit_minutes": None,
}


def _start_output(attempt_id: int, questions_list: list[dict[str, Any]], *, has_next: bool) -> dict[str, Any]:
    return {
        **page_output(
            questions_list,
            page=1,
            has_next=has_next,
            attempt_id=attempt_id,
        ),
        "resumed": False,
        "quiz": START_QUIZ,
    }


def _check_success(tc: Any, result: Any, label: str, expected: dict[str, Any]) -> dict[str, Any]:
    data = parse_success(tc, result, label)
    if data != expected:
        raise AssertionError(f"{label}: output mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    return data


def _single_page() -> bytes:
    return body(questions())


def _saved_single_page() -> bytes:
    return body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        )
    )


def _two_page_one(
    *,
    sc: tuple[str, ...] = (),
    ms: tuple[str, ...] = (),
    saved: tuple[str, str, str] = ("False", "False", "False"),
) -> bytes:
    return body(
        questions(sc=sc, ms=ms, saved=saved, only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
        attempt_id=31,
    )


def _two_page_two(
    *,
    fb: tuple[str, str] = ("", ""),
    saved: tuple[str, str, str] = ("False", "False", "False"),
) -> bytes:
    return body(
        questions(page=2, fb=fb, saved=saved, only="3"),
        page=2,
        extra=LEARNER_BUTTONS + PREVIOUS,
        flags={101: "1", 102: "1"},
        attempt_id=31,
    )


@case(
    "ATT-20-workflow-single-session-19step",
    "the original 19-step learner workflow runs in order against one persistent synthetic session per target",
    "ATT-20",
)
def att_20_workflow_single_session_19step(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    total_requests = 0
    steps: list[str] = []

    def run_step(label: str, argv: list[str], expected_requests: list[tuple[str, str]]) -> Any:
        nonlocal total_requests
        result = tc.run(argv)
        assert_requests(result, expected_requests, label, cookies=cookies)
        assert_no_secrets_in_result(result, secrets, label)
        total_requests += len(expected_requests)
        steps.append(label)
        return result

    # Single-page workflow: 7 invocations.
    page_path = _page_route(1, 30)
    page1 = _single_page()
    saved = _saved_single_page()
    after_101 = body(questions(sc=("o2",), saved=("True", "False", "False")))
    after_102 = body(questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False")))

    start_routes(tc, page1, page=1, attempt_id=30)
    result = run_step(
        "start",
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        [
            ("GET", WHOAMI_PATH),
            ("GET", "/d2l/api/le/1.93/10/quizzes/20"),
            ("GET", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10"),
            ("POST", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10&cfql=0&inProgress=false"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l?qi=20&ai=30&isprv=&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0&cft=&d2l_body_type=1&ou=10"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l?ou=10&isprv=&impcf=&qi=20&ai=30&dnb=0&cfql=0&fromQB=0&cft=&d2l_body_type=3"),
            ("GET", page_path),
        ],
    )
    _check_success(
        tc,
        result,
        "start",
        _start_output(
            30,
            [question_data(101), question_data(102), question_data(103)],
            has_next=False,
        ),
    )

    workflow_routes(tc, pages=[page1])
    result = run_step("page", page_argv(tc), [("GET", WHOAMI_PATH), ("GET", page_path)])
    _check_success(
        tc,
        result,
        "page",
        page_output([question_data(101), question_data(102), question_data(103)], page=1),
    )

    workflow_routes(
        tc,
        pages=[page1, after_101, after_102, saved],
        posts=[saved_reply("101"), saved_reply("102"), saved_reply("103")],
    )
    result = run_step(
        "answer-all",
        answer_argv(tc, ANSWER_ALL),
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
    )
    _check_success(
        tc,
        result,
        "answer-all",
        page_output(
            [
                question_data(101, selected=("o2",), saved=True),
                question_data(102, selected=("o11", "o13"), saved=True),
                question_data(103, blanks=("four", "six"), saved=True),
            ],
            page=1,
        ),
    )

    workflow_routes(tc, pages=[saved])
    result = run_step(
        "answer-repeat",
        answer_argv(tc, ANSWER_ALL),
        [("GET", WHOAMI_PATH), ("GET", page_path)],
    )
    _check_success(
        tc,
        result,
        "answer-repeat",
        page_output(
            [
                question_data(101, selected=("o2",), saved=True),
                question_data(102, selected=("o11", "o13"), saved=True),
                question_data(103, blanks=("four", "six"), saved=True),
            ],
            page=1,
        ),
    )

    workflow_routes(
        tc,
        pages=[saved],
        posts=[finished_reply(30, 1, "101,102,103")],
        confirmation_body=confirmation(),
        rpc_body=reply(30),
        listing_body=listing(attempt_id=30, attempt_number=1),
        receipt_body=RECEIPT,
    )
    result = run_step(
        "submit",
        write_argv(tc, "submit"),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
    )
    _check_success(tc, result, "submit", receipt_output())

    workflow_routes(
        tc,
        listing_body=listing(attempt_id=30, attempt_number=1),
        receipt_body=RECEIPT,
    )
    result = run_step(
        "verify",
        verify_argv(tc),
        [("GET", WHOAMI_PATH), ("GET", LISTING_GET), ("GET", RECEIPT_GET)],
    )
    _check_success(tc, result, "verify", receipt_output())

    result = run_step(
        "status",
        status_argv(tc),
        [],
    )
    _check_success(
        tc,
        result,
        "status",
        status_output(status="submitted", attempt_id=30, page=1, operation=None),
    )

    # Two-page workflow in the same persistent session: 12 invocations.
    page1 = _two_page_one()
    page1_101 = _two_page_one(sc=("o2",), saved=("True", "False", "False"))
    page1_all = _two_page_one(
        sc=("o2",),
        ms=("o11", "o13"),
        saved=("True", "True", "False"),
    )
    page2_empty = _two_page_two()
    page2_saved = _two_page_two(fb=("four", "six"), saved=("True", "False", "True"))

    start_routes(tc, page1, page=1, attempt_id=31)
    result = run_step(
        "2p-start",
        start_argv(tc, yes=True, json_output=True, allow_real_native=True),
        [
            ("GET", WHOAMI_PATH),
            ("GET", "/d2l/api/le/1.93/10/quizzes/20"),
            ("GET", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10"),
            ("POST", "/d2l/lms/quizzing/user/quiz_summary.d2l?qi=20&ou=10&cfql=0&inProgress=false"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?ou=10&qi=20&isprv=&fromQB=0&inProgress=0"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l?qi=20&ai=31&isprv=&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0&cft=&d2l_body_type=1&ou=10"),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l?ou=10&isprv=&impcf=&qi=20&ai=31&dnb=0&cfql=0&fromQB=0&cft=&d2l_body_type=3"),
            ("GET", _page_route(1, 31)),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-start",
        _start_output(31, [question_data(101), question_data(102)], has_next=True),
    )

    page1_path = _page_route(1, 31)
    workflow_routes(tc, pages=[page1, page1_101], posts=[saved_reply("101")])
    result = run_step(
        "2p-answer-101",
        answer_argv(tc, {"101": "o2"}),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page1_path),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-answer-101",
        page_output(
            [
                question_data(101, selected=("o2",), saved=True),
                question_data(102, saved=False),
            ],
            page=1,
            has_next=True,
            attempt_id=31,
        ),
    )

    workflow_routes(tc, pages=[page1_101, page1_101], posts=[saved_reply("102")])
    result = run_step(
        "2p-answer-102-empty-readback",
        answer_argv(tc, {"101": "o2", "102": ["o11"]}),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page1_path),
        ],
    )
    assert_learner_failure(tc, result, "2p-answer-102-empty-readback", SAVE_UNKNOWN_MESSAGE)

    result = run_step("2p-answer-102-status", status_argv(tc), [])
    _check_success(
        tc,
        result,
        "2p-answer-102-status",
        status_output(status="uncertain", attempt_id=31, page=1, operation="answer"),
    )

    workflow_routes(tc, pages=[page1_101])
    result = run_step(
        "2p-page-settle",
        page_argv(tc),
        [("GET", WHOAMI_PATH), ("GET", page1_path)],
    )
    _check_success(
        tc,
        result,
        "2p-page-settle",
        page_output(
            [
                question_data(101, selected=("o2",), saved=True),
                question_data(102, saved=False),
            ],
            page=1,
            has_next=True,
            attempt_id=31,
        ),
    )

    workflow_routes(
        tc,
        pages=[page1_101, page1_all, page2_empty],
        posts=[saved_reply("102"), reload_reply(2)],
    )
    result = run_step(
        "2p-answer-next",
        answer_argv(tc, {"101": "o2", "102": ["o11", "o13"]}, advance=True),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page1_path),
            ("POST", NEXT_POST),
            ("GET", goself(2, "0", attempt_id=31)),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-answer-next",
        page_output(
            [question_data(103, saved=False)],
            page=2,
            has_previous=True,
            attempt_id=31,
        ),
    )

    page2_path = goself(2, "0", attempt_id=31)
    page1_after_prev = goself(1, "1", attempt_id=31)
    workflow_routes(tc, pages=[page2_empty, page1_all], posts=[reload_reply(1)])
    result = run_step(
        "2p-previous",
        write_argv(tc, "previous"),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", PREVIOUS_POST),
            ("GET", page1_after_prev),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-previous",
        page_output(
            [
                question_data(101, selected=("o2",), saved=True),
                question_data(102, selected=("o11", "o13"), saved=True),
            ],
            page=1,
            has_next=True,
            attempt_id=31,
        ),
    )

    workflow_routes(tc, pages=[page1_all, page2_empty], posts=[reload_reply(2)])
    result = run_step(
        "2p-next",
        write_argv(tc, "next"),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_after_prev),
            ("POST", NEXT_POST),
            ("GET", page2_path),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-next",
        page_output(
            [question_data(103, saved=False)],
            page=2,
            has_previous=True,
            attempt_id=31,
        ),
    )

    workflow_routes(tc, pages=[page2_empty, page2_saved], posts=[saved_reply("103")])
    result = run_step(
        "2p-answer-103",
        answer_argv(tc, {"103": ["four", "six"]}),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", AUTOSAVE_POST),
            ("GET", page2_path),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-answer-103",
        page_output(
            [question_data(103, blanks=("four", "six"), saved=True)],
            page=2,
            has_previous=True,
            attempt_id=31,
        ),
    )

    workflow_routes(
        tc,
        pages=[page2_saved],
        posts=[finished_reply(31, 2, "103")],
        confirmation_body=confirmation(),
        rpc_body=reply(31),
        listing_body=listing(attempt_id=31, attempt_number=2),
        receipt_body=RECEIPT,
    )
    result = run_step(
        "2p-submit",
        write_argv(tc, "submit"),
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", FINISH_POST),
            ("GET", confirm_get(31, 2)),
            ("POST", rpc_post(31)),
            ("GET", LISTING_GET),
            ("GET", receipt_get(31)),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-submit",
        receipt_output(attempt_id=31, attempt_number=2),
    )

    workflow_routes(
        tc,
        listing_body=listing(attempt_id=31, attempt_number=2),
        receipt_body=RECEIPT,
    )
    result = run_step(
        "2p-verify",
        verify_argv(tc),
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_GET),
            ("GET", receipt_get(31)),
        ],
    )
    _check_success(
        tc,
        result,
        "2p-verify",
        receipt_output(attempt_id=31, attempt_number=2),
    )

    result = run_step("2p-status", status_argv(tc), [])
    _check_success(
        tc,
        result,
        "2p-status",
        status_output(status="submitted", attempt_id=31, page=2, operation=None),
    )

    if len(steps) != 19:
        raise AssertionError(f"workflow step count mismatch: {len(steps)}")
    return {
        "steps": len(steps),
        "persistent_session": True,
        "single_page_attempt_id": 30,
        "two_page_attempt_id": 31,
        "requests": total_requests,
    }
