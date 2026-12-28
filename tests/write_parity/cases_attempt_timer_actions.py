"""Differential cases for learner attempt timer behavior on actions (ATT-16)."""
from __future__ import annotations

import copy
import json
import time
from typing import Any, Callable
from urllib.parse import parse_qsl

from auth_parity.harness import Reply, parse_json_document
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    QUIZ_DETAIL_PATH,
    QUIZ_SETTINGS,
    SUMMARY_PATH,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _install_attempt_flow,
    _multipart_fields,
    _page_route,
    _summary_page,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_answer import (
    AUTOSAVE_ROUTE,
    NEXT,
    NEXT_POST_ROUTE,
    _Page,
    _answer_args,
    _expected_page,
    _install_answer_routes,
)
from write_parity.cases_attempt_images import (
    PNG,
    _expected_entry,
    _expected_images,
    _image_reply,
    _images_args,
    _install_image_routes,
)
from write_parity.cases_attempt_navigation import (
    ANSWERED,
    LEARNER_BUTTONS,
    NEXT_BUTTON,
    NEXT_POST,
    PREVIOUS_BUTTON,
    SECOND,
    _goself_route,
    _install_nav_routes,
    _nav_args,
    _nav_body,
    _page_state,
)
from write_parity.cases_attempt_page import (
    ENCODED_SCOPES,
    PAGE_PATH,
    POSTED_SCOPES,
    SUBMITTED_MESSAGE,
    _install_page_routes,
    _learner_question,
    _page_args,
    _page_body,
    _radios,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.cases_attempt_status import _status_args, _status_doc
from write_parity.cases_attempt_timed import (
    TIME_UP_MESSAGE,
    _assert_stored_timer,
    _assert_timer_result,
    _timer_frame,
)
from write_parity.cases_attempt_verify import (
    LISTING_PATH,
    LISTING_ROUTE,
    NOT_SUBMITTED_MESSAGE,
    RECEIPT_PATH,
    RECEIPT_ROUTE,
    _install_verify_routes,
    _listing_page,
    _listing_reply,
    _verify_args,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    text_reply,
)

CASES, case = case_registry()

PAGE_KEYS = {
    "mode",
    "course_id",
    "quiz_id",
    "attempt_id",
    "page",
    "questions",
    "has_next_control",
    "has_previous_control",
    "timer",
}
TIMED_TARGET = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
    "?ou=10&isprv=&impcf=&pg=2&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
    f"&showIncorrectOnly=true&cft=&d2l_body_type=3&d2l_stateScopes={ENCODED_SCOPES}"
    "&d2l_stateGroups=&d2l_statePageId=4242&d2l_change=0"
)

SUBMIT_ATTEMPT_ROUTE = "/d2l/lms/quizzing/user/attempt/"
SUBMIT_SAVE_PATH = SUBMIT_ATTEMPT_ROUTE + "quiz_attempt_save_auto.d2l"
FINISH_POST = SUBMIT_SAVE_PATH + "?dnb=0&cfql=0&fromQB=0&d2l_body_type=3&ou=10"
CONFIRM_PATH = SUBMIT_ATTEMPT_ROUTE + "quiz_confirm_submit_auto.d2l"
RPC_PATH = SUBMIT_ATTEMPT_ROUTE + "quiz_attempt_iframe_auto.d2lfile"
CONFIRM_GET = (
    CONFIRM_PATH
    + "?qi=20&ai=30&isprv=&drc=&impcf=&dnb=0&cfql=0&btlp=1&fromQB=0"
    + "&cft=&d2l_body_type=3&ou=10"
)
RPC_POST = (
    RPC_PATH
    + "?qi=20&ai=30&isprv=&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0"
    + "&cft=&d2l_body_type=1&ou=10&d2l_rh=rpc&d2l_rt=call"
)


def _submit_onload(*calls: str) -> bytes:
    lines = "".join(f"\r\n\t\t{call};" for call in calls)
    return (
        "<html><head><script>function d2l_Onload() {\r\n\tD2L.WebComponentsReady.then(function() {\r\n"
        "\t\tUI.OnPageLoad().Trigger();" + lines + "\r\n\t});\r\n}</script></head>"
        '<body onload="d2l_Onload();"></body></html>'
    ).encode()


FINISHED = _submit_onload(
    "parent.infoFrame.UpdateSaved('101,102,103','')",
    "DoConfirmSubmitAuto(20,30,1,'',0)",
)
CONFIRMATION = (
    '<form><input type="hidden" name="d2l_referrer" value="SESSION_SENTINEL">\n'
    '    <input type="hidden" name="HDN_isRldbUse" value="False">'
    '<input type="hidden" name="HDN_isUsingRldb" value="0">\n'
    '    <button type="button" primary="">Submit Quiz</button>'
    '<button type="button">Back to Questions</button></form>'
).encode()
RPC_REPLY = b"while(true){}" + json.dumps(
    {
        "ResponseType": 0,
        "IsResultMin": False,
        "Result": "parent.QuizDone(20,30,'0','0', '0', 'gotoSv' , '');",
        "RedirectUrl": "",
        "MessageArea": {},
    }
).encode()
RECEIPT = (
    b"<h1>Quiz</h1><h2>Your work has been saved and submitted</h2>"
    b"<p>Written: Oct 3, 2026</p>"
)


def _submit_listing() -> bytes:
    href = (
        "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l?isprv=&amp;qi=20&amp;ai=30"
        "&amp;isInPopup=0&amp;cfql=0&amp;fromQB=0&amp;fromSubmissionsList=1&amp;ou=10"
    )
    grade = (
        "<label>6</label><label> / </label><label>25</label>"
        "<label> - </label><label>24 %</label>"
    )
    cell = f'<td class="d_gn"><div class="dco d2l-d2l-grades-score">{grade}</div></td>'
    row = f'<tr><td><a class="d2l-link" href="{href}">Attempt 1</a></td>{cell}</tr>'
    return f"<table><tr><th>Attempt</th><th>Grade</th></tr>{row}</table>".encode()


def _submit_page() -> bytes:
    return _nav_body(ANSWERED, extra=LEARNER_BUTTONS)


def _install_submit_routes(tc: Any) -> None:
    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
            ("GET", PAGE_PATH): text_reply(
                _submit_page().decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
            ("POST", SUBMIT_SAVE_PATH): Reply(body=FINISHED),
            ("GET", CONFIRM_PATH): text_reply(
                CONFIRMATION.decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
            ("POST", RPC_PATH): Reply(
                status=200,
                headers={"Content-Type": "application/json"},
                body=RPC_REPLY,
            ),
            ("GET", LISTING_ROUTE): text_reply(
                _submit_listing().decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
            ("GET", RECEIPT_ROUTE): text_reply(
                RECEIPT.decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
        },
    )


def _submit_args(
    tc: Any,
    *,
    allow_unanswered: bool = False,
    yes: bool = True,
    json_output: bool = True,
    allow_real: bool = True,
) -> list[str]:
    argv = ["student", "attempt", "submit", "10", "20"]
    if allow_unanswered:
        argv.append("--allow-unanswered")
    if yes:
        argv.append("--yes")
    if tc.is_native and allow_real:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    return argv


def _receipt_output() -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "submitted": True,
        "attempt_number": 1,
        "score": 6.0,
        "out_of": 25.0,
        "percent": 24.0,
    }


def _assert_submit_exchange(result: Any, tag: str) -> None:
    frame = _attempt_frame_route(1, 30)
    page_path = _page_route(1, 30)
    page_request = result.requests[1]
    if (
        page_request.headers.get("referer") != ORIGIN + frame
        or page_request.headers.get("cache-control") != "max-age=0"
        or page_request.headers.get("upgrade-insecure-requests") != "1"
    ):
        raise AssertionError(f"{tag}: page headers mismatch: {page_request.headers!r}")

    finish = result.requests[2]
    if (
        finish.headers.get("origin") != ORIGIN
        or finish.headers.get("referer") != ORIGIN + page_path
        or finish.headers.get("upgrade-insecure-requests") != "1"
    ):
        raise AssertionError(f"{tag}: finish headers mismatch: {finish.headers!r}")
    fields = dict(_multipart_fields(finish))
    expected_fields = {
        "d2l_action": "Update",
        "d2l_actionparam": "5,1",
        "QuizTabId": TAB_ID,
        "d2l_referrer": "SESSION_SENTINEL",
        "tAtom201_300": "o2",
        "tAtom202_300_o11": "1",
        "tAtom202_300_o13": "1",
        "tAtom203_300_601": "four",
        "tAtom203_300_602": "six",
        "z_c": "3",
        "z_r101": "1",
        "z_r102": "1",
        "z_r103": "1",
        "z_r104": "0",
    }
    for key, wanted in expected_fields.items():
        if fields.get(key) != wanted:
            raise AssertionError(
                f"{tag}: finish field {key!r} mismatch: {fields.get(key)!r} != {wanted!r}"
            )
    if "tAtom202_300_o12" in fields:
        raise AssertionError(f"{tag}: finish posted unchecked checkbox o12")
    if not fields.get("d2l_hitCode", "").startswith("1234567890"):
        raise AssertionError(f"{tag}: finish hit code mismatch: {fields.get('d2l_hitCode')!r}")

    confirm = result.requests[3]
    if (
        confirm.headers.get("referer") != ORIGIN + FINISH_POST
        or confirm.headers.get("cache-control") is not None
        or confirm.headers.get("upgrade-insecure-requests") != "1"
    ):
        raise AssertionError(f"{tag}: confirm headers mismatch: {confirm.headers!r}")

    rpc = result.requests[4]
    if (
        rpc.headers.get("origin") != ORIGIN
        or rpc.headers.get("referer") != ORIGIN + frame
        or rpc.headers.get("content-type") != "application/x-www-form-urlencoded"
    ):
        raise AssertionError(f"{tag}: RPC headers mismatch: {rpc.headers!r}")
    rpc_fields = dict(parse_qsl(rpc.body.decode("utf-8"), keep_blank_values=True))
    if (
        rpc_fields.get("d2l_rf") != "ProcessQuizSubmission"
        or rpc_fields.get("d2l_action") != "rpc"
        or rpc_fields.get("d2l_referrer") != "SESSION_SENTINEL"
        or json.loads(rpc_fields.get("params", ""))
        != {
            "param1": "20",
            "param2": "30",
            "param3": False,
            "param4": True,
            "param5": True,
            "param6": False,
            "param7": "",
        }
        or not rpc_fields.get("d2l_hitcode", "").startswith("1234567890")
    ):
        raise AssertionError(f"{tag}: RPC body mismatch: {rpc_fields!r}")

    listing = result.requests[5]
    if (
        listing.headers.get("referer") is not None
        or listing.headers.get("cache-control") != "max-age=0"
        or listing.headers.get("upgrade-insecure-requests") != "1"
    ):
        raise AssertionError(f"{tag}: listing headers mismatch: {listing.headers!r}")
    receipt = result.requests[6]
    if (
        receipt.headers.get("referer") != ORIGIN + frame
        or receipt.headers.get("cache-control") is not None
        or receipt.headers.get("upgrade-insecure-requests") != "1"
    ):
        raise AssertionError(f"{tag}: receipt headers mismatch: {receipt.headers!r}")


def _restore_cursor(tc: Any, path: Any, state: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(state)

    def mutate(current: dict[str, Any]) -> None:
        current.clear()
        current.update(copy.deepcopy(snapshot))

    _rewrite_cursor(tc, path, mutate)


def _assert_timed_page(
    data: Any,
    *,
    page: int,
    has_next: bool,
    has_previous: bool,
    started_seconds: int,
    before_run: float,
    after_run: float,
    tag: str,
    auto_submit: bool = True,
    question_count: int = 3,
) -> None:
    if not isinstance(data, dict) or set(data) != PAGE_KEYS:
        raise AssertionError(f"{tag}: page result key set mismatch: {data!r}")
    expected_subset = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "has_next_control": has_next,
        "has_previous_control": has_previous,
    }
    for key, wanted in expected_subset.items():
        if data.get(key) != wanted:
            raise AssertionError(
                f"{tag}: page data {key!r} mismatch: {data.get(key)!r} != {wanted!r}"
            )
    if (
        not isinstance(data.get("questions"), list)
        or len(data["questions"]) != question_count
    ):
        raise AssertionError(f"{tag}: unexpected questions payload: {data.get('questions')!r}")
    _assert_timer_result(
        data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_run,
        after_run=after_run,
        tag=tag,
        auto_submit=auto_submit,
    )


def _assert_cursor_timer(
    state: dict[str, Any],
    expected_timer: dict[str, Any],
    *,
    tag: str,
    page: int | None = None,
) -> None:
    if state.get("status") != "active" or state.get("operation") is not None:
        raise AssertionError(f"{tag}: cursor is not active: {state!r}")
    if page is not None and state.get("page") != page:
        raise AssertionError(f"{tag}: cursor page mismatch: {state.get('page')!r} != {page}")
    if state.get("timer") != expected_timer:
        raise AssertionError(
            f"{tag}: cursor timer changed: {state.get('timer')!r} != {expected_timer!r}"
        )


@case(
    "ATT-16-attempt-timer-action-reply-fields",
    "timed active answer, page turns and images report the stored timer clock without losing the deadline",
    "ATT-16",
)
def att_16_attempt_timer_action_reply_fields(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, started_seconds = _start_cursor(tc, timed=True)
    if started_seconds is None:
        raise AssertionError("timed setup did not record a start time")
    initial_state = _decrypt_cursor(tc, path)
    stored_timer = _assert_stored_timer(
        initial_state.get("timer"),
        started_seconds=started_seconds,
        tag="action-reply-setup",
    )

    page = _Page(saved=(False, False, False))
    _install_answer_routes(tc, page)
    before_answer = time.time()
    answer_result = tc.run(
        _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True)
    )
    after_answer = time.time()
    answer_tag = _assertion_label(tc, "timed-answer-reply", ASSERT_PARITY)
    answer_data = parse_success(tc, answer_result, answer_tag)
    if answer_result.stderr != "":
        raise AssertionError(f"{answer_tag}: unexpected stderr: {answer_result.stderr[:300]!r}")
    _assert_timer_result(
        answer_data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_answer,
        after_run=after_answer,
        tag=answer_tag,
    )
    expected_answer = {**_expected_page(page), "timer": answer_data.get("timer")}
    if answer_data != expected_answer:
        raise AssertionError(
            f"{answer_tag}: answer data mismatch: {answer_data!r} != {expected_answer!r}"
        )
    assert_requests(
        answer_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        answer_tag,
        cookies=cookies,
    )
    state = _decrypt_cursor(tc, path)
    if state != initial_state:
        raise AssertionError(f"{answer_tag}: answer changed the timed cursor: {state!r}")
    assert_no_secrets_in_result(answer_result, secrets, answer_tag)

    page1 = _Page(extra=LEARNER_BUTTONS + NEXT)
    page2 = _Page(
        page=2,
        sc=("o1",),
        ms=("o12",),
        fb=("five", "seven"),
        saved=(True, False, True),
        extra="",
    )
    _install_answer_routes(tc, page1, page2=page2)
    before_next = time.time()
    answer_next_result = tc.run(
        _answer_args(
            tc,
            '{"101": "o2", "102": ["o11", "o13"], "103": ["four", "six"]}',
            next_page=True,
            yes=True,
            json_output=True,
        )
    )
    after_next = time.time()
    next_tag = _assertion_label(tc, "timed-answer-next-reply", ASSERT_PARITY)
    next_data = parse_success(tc, answer_next_result, next_tag)
    if answer_next_result.stderr != "":
        raise AssertionError(f"{next_tag}: unexpected stderr: {answer_next_result.stderr[:300]!r}")
    _assert_timer_result(
        next_data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_next,
        after_run=after_next,
        tag=next_tag,
    )
    expected_next = {**_expected_page(page2), "timer": next_data.get("timer")}
    if next_data != expected_next:
        raise AssertionError(
            f"{next_tag}: answer --next data mismatch: {next_data!r} != {expected_next!r}"
        )
    assert_requests(
        answer_next_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST_ROUTE),
            ("GET", TIMED_TARGET),
        ],
        next_tag,
        cookies=cookies,
    )
    expected_next_state = {
        **initial_state,
        "page": 2,
        "page_state": {
            "page": 2,
            "scopes": POSTED_SCOPES,
            "page_id": 4242,
            "from_page": 1,
            "from_change": None,
        },
    }
    state = _decrypt_cursor(tc, path)
    if state != expected_next_state:
        raise AssertionError(
            f"{next_tag}: cursor after answer --next mismatch: {state!r} != {expected_next_state!r}"
        )
    assert_no_secrets_in_result(answer_next_result, secrets, next_tag)

    _restore_cursor(tc, path, initial_state)
    current = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    _install_nav_routes(tc, current, target, target_page=2)
    before_move = time.time()
    next_move = tc.run(_nav_args(tc, "next"))
    after_move = time.time()
    move_tag = _assertion_label(tc, "timed-next-reply", ASSERT_PARITY)
    move_data = parse_success(tc, next_move, move_tag)
    if next_move.stderr != "":
        raise AssertionError(f"{move_tag}: unexpected stderr: {next_move.stderr[:300]!r}")
    _assert_timed_page(
        move_data,
        page=2,
        has_next=False,
        has_previous=True,
        started_seconds=started_seconds,
        before_run=before_move,
        after_run=after_move,
        tag=move_tag,
    )
    assert_requests(
        next_move,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST),
            ("GET", _goself_route(2, "0")),
        ],
        move_tag,
        cookies=cookies,
    )
    expected_move_state = {
        **initial_state,
        "page": 2,
        "page_state": _page_state(2, 1, None),
    }
    state = _decrypt_cursor(tc, path)
    if state != expected_move_state:
        raise AssertionError(
            f"{move_tag}: cursor after next mismatch: {state!r} != {expected_move_state!r}"
        )
    assert_no_secrets_in_result(next_move, secrets, move_tag)

    current_two = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    target_one = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, current_two, target_one, target_page=1)
    before_prev = time.time()
    previous_move = tc.run(_nav_args(tc, "previous"))
    after_prev = time.time()
    prev_tag = _assertion_label(tc, "timed-previous-reply", ASSERT_PARITY)
    prev_data = parse_success(tc, previous_move, prev_tag)
    if previous_move.stderr != "":
        raise AssertionError(f"{prev_tag}: unexpected stderr: {previous_move.stderr[:300]!r}")
    _assert_timed_page(
        prev_data,
        page=1,
        has_next=True,
        has_previous=False,
        started_seconds=started_seconds,
        before_run=before_prev,
        after_run=after_prev,
        tag=prev_tag,
    )
    assert_requests(
        previous_move,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _goself_route(2, "0")),
            ("POST", NEXT_POST),
            ("GET", _goself_route(1, "1")),
        ],
        prev_tag,
        cookies=cookies,
    )
    expected_prev_state = {
        **initial_state,
        "page": 1,
        "page_state": _page_state(1, 2, "0"),
    }
    state = _decrypt_cursor(tc, path)
    if state != expected_prev_state:
        raise AssertionError(
            f"{prev_tag}: cursor after previous mismatch: {state!r} != {expected_prev_state!r}"
        )
    assert_no_secrets_in_result(previous_move, secrets, prev_tag)

    _restore_cursor(tc, path, initial_state)
    body = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"]),
            prompt='<p><img src="/content/timed.png" alt="timed"></p>',
        )
    )
    out_dir = tc.root / "timed-images"
    _install_image_routes(
        tc, body, {"/content/timed.png": _image_reply(PNG, "image/png")}
    )
    before_images = path.read_bytes()
    before_run = time.time()
    images_result = tc.run(_images_args(directory=out_dir, json_output=True))
    after_run = time.time()
    images_tag = _assertion_label(tc, "timed-images-reply", ASSERT_PARITY)
    images_data = parse_success(tc, images_result, images_tag)
    if images_result.stderr != "":
        raise AssertionError(
            f"{images_tag}: unexpected stderr: {images_result.stderr[:300]!r}"
        )
    _assert_timer_result(
        images_data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_run,
        after_run=after_run,
        tag=images_tag,
    )
    expected_images = _expected_images(
        out_dir,
        [
            _expected_entry(
                101,
                1,
                "timed",
                path=str(out_dir / "question-1-image-1.png"),
                media_type="image/png",
            )
        ],
        timer=images_data.get("timer"),
    )
    if images_data != expected_images:
        raise AssertionError(
            f"{images_tag}: images data mismatch: {images_data!r} != {expected_images!r}"
        )
    assert_requests(
        images_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("GET", "/content/timed.png"),
        ],
        images_tag,
        cookies=cookies,
    )
    if path.read_bytes() != before_images:
        raise AssertionError(f"{images_tag}: images changed the timed cursor")
    assert_no_secrets_in_result(images_result, secrets, images_tag)
    return {
        "stored_timer": stored_timer,
        "answer_timer": answer_data["timer"],
        "answer_next_timer": next_data["timer"],
        "next_timer": move_data["timer"],
        "previous_timer": prev_data["timer"],
        "images_timer": images_data["timer"],
        "cursor_timer_preserved": True,
    }


@case(
    "ATT-16-attempt-timer-non-auto-submit-late-actions",
    "past-deadline attempts without auto-submit still allow page, answer, page turns, images and continuation with zero seconds left",
    "ATT-16",
)
def att_16_attempt_timer_non_auto_submit_late_actions(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)
    late_started = int(time.time()) - 300
    late_ends_at = late_started + 240
    late_timer = {
        "limit_seconds": 240,
        "ends_at": float(late_ends_at),
        "clock_offset": 0.0,
        "auto_submit": False,
    }

    def _late(state: dict[str, Any]) -> None:
        state["timer"] = dict(late_timer)

    _rewrite_cursor(tc, path, _late)
    late_state = _decrypt_cursor(tc, path)
    if late_state.get("timer") != late_timer:
        raise AssertionError(f"late-setup: timer mismatch: {late_state.get('timer')!r}")

    def _assert_late_timer(timer: Any, before_run: float, after_run: float, tag: str) -> None:
        _assert_timer_result(
            timer,
            started_seconds=late_started,
            before_run=before_run,
            after_run=after_run,
            tag=tag,
            auto_submit=False,
        )
        if timer.get("seconds_left") != 0:
            raise AssertionError(f"{tag}: late timer has time left: {timer!r}")

    status_before = time.time()
    status_result = tc.run(_status_args(json_output=True))
    status_after = time.time()
    status_tag = _assertion_label(tc, "late-status", ASSERT_PARITY)
    status_doc = _status_doc(tc, status_result, json_output=True, label=status_tag)
    if status_result.requests:
        raise AssertionError(f"{status_tag}: status contacted the fixture")
    if (
        status_doc.get("status") != "active"
        or status_doc.get("page") != 1
        or status_doc.get("operation") is not None
    ):
        raise AssertionError(f"{status_tag}: status fields mismatch: {status_doc!r}")
    _assert_late_timer(status_doc.get("timer"), status_before, status_after, status_tag)

    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    page_before_raw = path.read_bytes()
    page_before = time.time()
    page_result = tc.run(_page_args(json_output=True))
    page_after = time.time()
    page_tag = _assertion_label(tc, "late-page", ASSERT_PARITY)
    page_data = parse_success(tc, page_result, page_tag)
    _assert_timed_page(
        page_data,
        page=1,
        has_next=False,
        has_previous=False,
        started_seconds=late_started,
        before_run=page_before,
        after_run=page_after,
        tag=page_tag,
        auto_submit=False,
        question_count=1,
    )
    if page_data["timer"]["seconds_left"] != 0:
        raise AssertionError(f"{page_tag}: late page timer has time left: {page_data['timer']!r}")
    assert_requests(
        page_result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        page_tag,
        cookies=cookies,
    )
    if path.read_bytes() != page_before_raw:
        raise AssertionError(f"{page_tag}: late page changed the cursor")

    late_page = _Page(saved=(False, False, False))
    _install_answer_routes(tc, late_page)
    answer_before = time.time()
    answer_result = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
    answer_after = time.time()
    answer_tag = _assertion_label(tc, "late-answer", ASSERT_PARITY)
    answer_data = parse_success(tc, answer_result, answer_tag)
    _assert_late_timer(answer_data.get("timer"), answer_before, answer_after, answer_tag)
    expected_answer = {**_expected_page(late_page), "timer": answer_data.get("timer")}
    if answer_data != expected_answer:
        raise AssertionError(
            f"{answer_tag}: late answer data mismatch: {answer_data!r} != {expected_answer!r}"
        )
    assert_requests(
        answer_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        answer_tag,
        cookies=cookies,
    )
    _assert_cursor_timer(_decrypt_cursor(tc, path), late_timer, tag=answer_tag, page=1)

    late_current = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    late_target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    _install_nav_routes(tc, late_current, late_target, target_page=2)
    next_before = time.time()
    next_result = tc.run(_nav_args(tc, "next"))
    next_after = time.time()
    next_tag = _assertion_label(tc, "late-next", ASSERT_PARITY)
    next_data = parse_success(tc, next_result, next_tag)
    _assert_timed_page(
        next_data,
        page=2,
        has_next=False,
        has_previous=True,
        started_seconds=late_started,
        before_run=next_before,
        after_run=next_after,
        tag=next_tag,
        auto_submit=False,
    )
    if next_data["timer"]["seconds_left"] != 0:
        raise AssertionError(f"{next_tag}: late next timer has time left: {next_data['timer']!r}")
    assert_requests(
        next_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST),
            ("GET", _goself_route(2, "0")),
        ],
        next_tag,
        cookies=cookies,
    )
    next_state = _decrypt_cursor(tc, path)
    _assert_cursor_timer(next_state, late_timer, tag=next_tag, page=2)
    if next_state.get("page_state") != _page_state(2, 1, None):
        raise AssertionError(f"{next_tag}: late next page state mismatch: {next_state!r}")

    prev_current = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    prev_target = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, prev_current, prev_target, target_page=1)
    prev_before = time.time()
    prev_result = tc.run(_nav_args(tc, "previous"))
    prev_after = time.time()
    prev_tag = _assertion_label(tc, "late-previous", ASSERT_PARITY)
    prev_data = parse_success(tc, prev_result, prev_tag)
    _assert_timed_page(
        prev_data,
        page=1,
        has_next=True,
        has_previous=False,
        started_seconds=late_started,
        before_run=prev_before,
        after_run=prev_after,
        tag=prev_tag,
        auto_submit=False,
    )
    if prev_data["timer"]["seconds_left"] != 0:
        raise AssertionError(f"{prev_tag}: late previous timer has time left: {prev_data['timer']!r}")
    assert_requests(
        prev_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _goself_route(2, "0")),
            ("POST", NEXT_POST),
            ("GET", _goself_route(1, "1")),
        ],
        prev_tag,
        cookies=cookies,
    )
    prev_state = _decrypt_cursor(tc, path)
    _assert_cursor_timer(prev_state, late_timer, tag=prev_tag, page=1)

    _restore_cursor(tc, path, late_state)
    image_body = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"]),
            prompt='<p><img src="/content/late.png" alt="late"></p>',
        )
    )
    out_dir = tc.root / "late-images"
    _install_image_routes(
        tc, image_body, {"/content/late.png": _image_reply(PNG, "image/png")}
    )
    images_before_raw = path.read_bytes()
    images_before = time.time()
    images_result = tc.run(_images_args(directory=out_dir, json_output=True))
    images_after = time.time()
    images_tag = _assertion_label(tc, "late-images", ASSERT_PARITY)
    images_data = parse_success(tc, images_result, images_tag)
    _assert_late_timer(images_data.get("timer"), images_before, images_after, images_tag)
    expected_images = _expected_images(
        out_dir,
        [
            _expected_entry(
                101,
                1,
                "late",
                path=str(out_dir / "question-1-image-1.png"),
                media_type="image/png",
            )
        ],
        timer=images_data.get("timer"),
    )
    if images_data != expected_images:
        raise AssertionError(
            f"{images_tag}: late images data mismatch: {images_data!r} != {expected_images!r}"
        )
    assert_requests(
        images_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("GET", "/content/late.png"),
        ],
        images_tag,
        cookies=cookies,
    )
    if path.read_bytes() != images_before_raw:
        raise AssertionError(f"{images_tag}: late images changed the cursor")

    _restore_cursor(tc, path, late_state)
    continue_started = int(time.time()) - 300
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    continue_paths = _install_attempt_flow(
        tc,
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        ),
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
        settings=enforced_settings,
        timer_header=_timer_frame(
            started_seconds=continue_started, auto_submit=False
        ),
    )
    continue_before = time.time()
    continue_result = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True)
    )
    continue_after = time.time()
    continue_tag = _assertion_label(tc, "late-continue", ASSERT_PARITY)
    expect_exit(continue_result, 0, continue_tag)
    if continue_result.stderr != "":
        raise AssertionError(
            f"{continue_tag}: unexpected stderr: {continue_result.stderr[:500]!r}"
        )
    continue_data = parse_success(tc, continue_result, continue_tag)
    _assert_timer_result(
        continue_data.get("timer"),
        started_seconds=continue_started,
        before_run=continue_before,
        after_run=continue_after,
        tag=continue_tag,
        auto_submit=False,
    )
    if (
        continue_data["timer"]["seconds_left"] != 0
        or continue_data.get("attempt_id") != 30
        or continue_data.get("page") != 2
        or continue_data.get("resumed") is not True
        or continue_data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(
            f"{continue_tag}: unexpected late continuation data: {continue_data!r}"
        )
    assert_requests(
        continue_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", continue_paths["post"]),
            ("GET", continue_paths["outer"]),
            ("GET", continue_paths["inner"]),
            ("GET", continue_paths["process"]),
            ("GET", continue_paths["frame"]),
            ("GET", continue_paths["timer"]),
            ("GET", continue_paths["learner_page"]),
        ],
        continue_tag,
        cookies=cookies,
    )
    posts = [request for request in continue_result.requests if request.method == "POST"]
    if len(posts) != 1 or posts[0].query != "qi=20&ou=10&cfql=0&inProgress=true":
        raise AssertionError(
            f"{continue_tag}: late continuation did not continue once: {posts!r}"
        )
    continue_state = _decrypt_cursor(tc, path)
    _assert_cursor_timer(continue_state, continue_state.get("timer"), tag=continue_tag, page=2)
    _assert_stored_timer(
        continue_state.get("timer"),
        started_seconds=continue_started,
        tag=continue_tag,
        auto_submit=False,
    )
    assert_no_secrets_in_result(continue_result, secrets, continue_tag)
    return {
        "late_timer": late_timer,
        "answer_timer": answer_data["timer"],
        "next_timer": next_data["timer"],
        "previous_timer": prev_data["timer"],
        "images_timer": images_data["timer"],
        "continued_timer": continue_data["timer"],
        "allowed_actions": 6,
    }


@case(
    "ATT-16-attempt-timer-expired-precedence-no-network",
    "an expired auto-submit timer refuses before network even with uncertain or unknown-account cursors, while submitted still reports submitted",
    "ATT-16",
)
def att_16_attempt_timer_expired_precedence(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)
    expired_ends_at = float(int(time.time()) - 10)
    expired_timer = {
        "limit_seconds": 240,
        "ends_at": expired_ends_at,
        "clock_offset": 0.0,
        "auto_submit": True,
    }

    def _apply(status: str, operation: str | None) -> None:
        def mutate(state: dict[str, Any]) -> None:
            state["status"] = status
            state["operation"] = operation
            state["timer"] = dict(expired_timer)

        _rewrite_cursor(tc, path, mutate)

    page_body = _page_body(_learner_question(1, _radios(1, ["o1", "o2"])))
    current_nav = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    target_nav = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    current_two = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    target_one = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)

    def _expect_time_up(
        label: str,
        argv: list[str],
        install: Callable[[], None],
    ) -> None:
        install()
        before_raw = path.read_bytes()
        before_state = _decrypt_cursor(tc, path)
        result = tc.run(argv)
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=TIME_UP_MESSAGE,
            reference_message=TIME_UP_MESSAGE,
        )
        if result.requests:
            raise AssertionError(
                f"{tag}: expired timer contacted the fixture: "
                f"{[(request.method, request.path) for request in result.requests]!r}"
            )
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: expired refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    _apply("active", None)
    _expect_time_up(
        "expired-active-answer-next",
        _answer_args(
            tc, '{"101": "o2"}', next_page=True, yes=True, json_output=True
        ),
        lambda: _install_answer_routes(tc, _Page(extra=LEARNER_BUTTONS + NEXT)),
    )
    _apply("active", None)
    _expect_time_up(
        "expired-active-other-account",
        _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True),
        lambda: _install_answer_routes(tc, _Page(), whoami=9999),
    )

    _apply("uncertain", "answer")
    _expect_time_up(
        "expired-uncertain-answer-page",
        _page_args(json_output=True),
        lambda: _install_page_routes(tc, page_body),
    )
    _apply("uncertain", "answer")
    _expect_time_up(
        "expired-uncertain-answer-answer",
        _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True),
        lambda: _install_answer_routes(tc, _Page()),
    )
    _apply("uncertain", "next")
    _expect_time_up(
        "expired-uncertain-next-next",
        _nav_args(tc, "next"),
        lambda: _install_nav_routes(
            tc, current_nav, target_nav, target_page=2
        ),
    )
    _apply("uncertain", "previous")
    _expect_time_up(
        "expired-uncertain-previous-previous",
        _nav_args(tc, "previous"),
        lambda: _install_nav_routes(
            tc, current_two, target_one, target_page=1
        ),
    )
    _apply("uncertain", "start")
    _expect_time_up(
        "expired-uncertain-start-answer",
        _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True),
        lambda: _install_answer_routes(tc, _Page()),
    )
    _apply("uncertain", "submit")
    _expect_time_up(
        "expired-uncertain-submit-images",
        _images_args(json_output=True),
        lambda: _install_image_routes(tc, page_body, None),
    )
    _apply("uncertain", "submit")
    _expect_time_up(
        "expired-uncertain-submit-page",
        _page_args(json_output=True),
        lambda: _install_page_routes(tc, page_body),
    )

    _apply("submitted", None)
    _install_answer_routes(tc, _Page())
    submitted_before = path.read_bytes()
    submitted_result = tc.run(
        _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True)
    )
    submitted_tag = _assertion_label(tc, "expired-submitted-answer", ASSERT_PARITY)
    _assert_start_error(
        tc,
        submitted_result,
        "expired-submitted-answer",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=SUBMITTED_MESSAGE,
        reference_message=SUBMITTED_MESSAGE,
    )
    assert_requests(
        submitted_result,
        [("GET", WHOAMI_PATH)],
        submitted_tag,
        cookies=cookies,
    )
    if path.read_bytes() != submitted_before:
        raise AssertionError(f"{submitted_tag}: submitted refusal changed the cursor")
    assert_no_secrets_in_result(submitted_result, secrets, submitted_tag)

    return {
        "expired_timer": expired_timer,
        "zero_request_refusals": 9,
        "submitted_reported_before_expiry": True,
    }


@case(
    "ATT-16-attempt-timer-refreshed-continuation",
    "verify refreshes an expired timer into extra time and attempt start then continues the same attempt once",
    "ATT-16",
)
def att_16_attempt_timer_refreshed_continuation(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)

    def _expire(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": round(time.time() - 60.0, 3),
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    _rewrite_cursor(tc, path, _expire)
    refreshed_started = int(time.time()) - 10
    _install_verify_routes(
        tc,
        listing=_listing_reply(
            _listing_page(row_extra="<td>In progress</td>")
        ),
        timer=text_reply(
            _timer_frame(
                attempt_id=30, started_seconds=refreshed_started
            ).decode(),
            content_type="text/html",
        ),
    )
    verify_result = tc.run(_verify_args())
    verify_tag = _assertion_label(tc, "refresh-verify", ASSERT_PARITY)
    expect_exit(verify_result, 1, verify_tag)
    verify_doc = parse_json_document(verify_result.stdout)
    if tc.is_native:
        expected_verify_error = {
            "ok": False,
            "error": {"code": "refused", "message": NOT_SUBMITTED_MESSAGE},
        }
    else:
        expected_verify_error = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": NOT_SUBMITTED_MESSAGE,
        }
    if verify_doc != expected_verify_error:
        raise AssertionError(
            f"{verify_tag}: verify refreshed refusal mismatch: {verify_doc!r} != {expected_verify_error!r}"
        )
    assert_requests(
        verify_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", LISTING_PATH),
            ("GET", _timer_route(30)),
        ],
        verify_tag,
        cookies=cookies,
    )
    verify_timer_request = verify_result.requests[2]
    if verify_timer_request.headers.get("referer") != ORIGIN + _attempt_frame_route(1, 30):
        raise AssertionError(
            f"{verify_tag}: timer refresh Referer mismatch: "
            f"{verify_timer_request.headers.get('referer')!r}"
        )
    verified_state = _decrypt_cursor(tc, path)
    if verified_state.get("status") != "active" or verified_state.get("operation") is not None:
        raise AssertionError(
            f"{verify_tag}: refreshed cursor status mismatch: {verified_state!r}"
        )
    refreshed_timer = _assert_stored_timer(
        verified_state.get("timer"),
        started_seconds=refreshed_started,
        tag=verify_tag,
    )
    assert_no_secrets_in_result(verify_result, secrets, verify_tag)

    continue_started = int(time.time()) - 3
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    continue_paths = _install_attempt_flow(
        tc,
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        ),
        page=2,
        attempt_id=30,
        resume=True,
        process_tab_id=None,
        settings=enforced_settings,
        timer_header=_timer_frame(
            attempt_id=30, started_seconds=continue_started
        ),
    )
    before_run = time.time()
    continue_result = tc.run(
        start_argv(tc, yes=True, json_output=True, allow_real_native=True)
    )
    after_run = time.time()
    continue_tag = _assertion_label(tc, "refresh-continue", ASSERT_PARITY)
    expect_exit(continue_result, 0, continue_tag)
    if continue_result.stderr != "":
        raise AssertionError(
            f"{continue_tag}: unexpected stderr: {continue_result.stderr[:500]!r}"
        )
    continue_data = parse_success(tc, continue_result, continue_tag)
    _assert_timer_result(
        continue_data.get("timer"),
        started_seconds=continue_started,
        before_run=before_run,
        after_run=after_run,
        tag=continue_tag,
    )
    if (
        continue_data.get("attempt_id") != 30
        or continue_data.get("page") != 2
        or continue_data.get("resumed") is not True
        or continue_data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(
            f"{continue_tag}: unexpected refreshed continuation data: {continue_data!r}"
        )
    assert_requests(
        continue_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", continue_paths["post"]),
            ("GET", continue_paths["outer"]),
            ("GET", continue_paths["inner"]),
            ("GET", continue_paths["process"]),
            ("GET", continue_paths["frame"]),
            ("GET", continue_paths["timer"]),
            ("GET", continue_paths["learner_page"]),
        ],
        continue_tag,
        cookies=cookies,
    )
    posts = [request for request in continue_result.requests if request.method == "POST"]
    if len(posts) != 1 or posts[0].query != "qi=20&ou=10&cfql=0&inProgress=true":
        raise AssertionError(
            f"{continue_tag}: refreshed continuation did not continue once: {posts!r}"
        )
    final_state = _decrypt_cursor(tc, path)
    if (
        final_state.get("status") != "active"
        or final_state.get("operation") is not None
        or final_state.get("attempt_id") != 30
        or final_state.get("page") != 2
        or final_state.get("forward_only") is not False
        or final_state.get("tab_id") != TAB_ID
        or final_state.get("frame_page") != 2
        or final_state.get("show_incorrect_only") != "true"
        or final_state.get("page_state") is not None
    ):
        raise AssertionError(
            f"{continue_tag}: final refreshed cursor mismatch: {final_state!r}"
        )
    _assert_stored_timer(
        final_state.get("timer"),
        started_seconds=continue_started,
        tag=continue_tag,
    )
    assert_no_secrets_in_result(continue_result, secrets, continue_tag)
    return {
        "verify_requests": 3,
        "refreshed_timer": refreshed_timer,
        "continued_timer": continue_data["timer"],
        "continued": True,
        "posts": 1,
    }


@case(
    "ATT-16-attempt-timer-submit-active",
    "timed active attempt submit succeeds, preserves the timer in the submitted cursor and reports it in status",
    "ATT-16",
)
def att_16_attempt_timer_submit_active(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, started_seconds = _start_cursor(tc, timed=True)
    if started_seconds is None:
        raise AssertionError("timed submit setup did not record a start time")
    initial_state = _decrypt_cursor(tc, path)
    stored_timer = _assert_stored_timer(
        initial_state.get("timer"),
        started_seconds=started_seconds,
        tag="submit-active-setup",
    )
    _install_submit_routes(tc)
    result = tc.run(_submit_args(tc))
    tag = _assertion_label(tc, "timed-submit-active", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if data != _receipt_output():
        raise AssertionError(f"{tag}: receipt mismatch: {data!r} != {_receipt_output()!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:400]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_PATH),
            ("GET", RECEIPT_PATH),
        ],
        tag,
        cookies=cookies,
    )
    _assert_submit_exchange(result, tag)
    assert_no_secrets_in_result(result, secrets, tag)

    state = _decrypt_cursor(tc, path)
    expected_state = {**initial_state, "status": "submitted", "operation": None}
    if state != expected_state:
        raise AssertionError(
            f"{tag}: submitted cursor mismatch: {state!r} != {expected_state!r}"
        )
    if state.get("timer") != stored_timer:
        raise AssertionError(
            f"{tag}: submitted cursor changed the timer: {state.get('timer')!r} != {stored_timer!r}"
        )
    _assert_stored_timer(
        state.get("timer"),
        started_seconds=started_seconds,
        tag=tag,
    )

    status_before = time.time()
    status_result = tc.run(_status_args(json_output=True))
    status_after = time.time()
    status_tag = _assertion_label(tc, "timed-submit-active-status", ASSERT_PARITY)
    status_doc = _status_doc(tc, status_result, json_output=True, label=status_tag)
    if status_result.requests:
        raise AssertionError(f"{status_tag}: status contacted the fixture")
    _assert_timer_result(
        status_doc.get("timer"),
        started_seconds=started_seconds,
        before_run=status_before,
        after_run=status_after,
        tag=status_tag,
    )
    expected_status = {
        "mode": "learner",
        "status": "submitted",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": status_doc.get("timer"),
    }
    if status_doc != expected_status:
        raise AssertionError(
            f"{status_tag}: submitted status mismatch: {status_doc!r} != {expected_status!r}"
        )
    assert_no_secrets_in_result(status_result, secrets, status_tag)
    return {
        "stored_timer": stored_timer,
        "submitted_status": status_doc["status"],
        "submitted_timer": status_doc["timer"],
        "requests": 7,
    }


@case(
    "ATT-16-attempt-timer-submit-expired-auto-refusals",
    "expired auto-submit timer refuses submit before network for active, wrong-account and uncertain-submit cursors, while submitted still reports submitted",
    "ATT-16",
)
def att_16_attempt_timer_submit_expired_auto_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)
    base_state = _decrypt_cursor(tc, path)
    expired_timer = {
        "limit_seconds": 240,
        "ends_at": float(int(time.time()) - 10),
        "clock_offset": 0.0,
        "auto_submit": True,
    }

    def _set_cursor(
        *,
        status: str = "active",
        operation: str | None = None,
        actor_id: int = 4242,
    ) -> None:
        _restore_cursor(tc, path, base_state)

        def mutate(state: dict[str, Any]) -> None:
            state["status"] = status
            state["operation"] = operation
            state["actor_id"] = actor_id
            state["timer"] = dict(expired_timer)

        _rewrite_cursor(tc, path, mutate)

    def _expect_time_up(label: str) -> None:
        _set_cursor()
        _install_submit_routes(tc)
        before_raw = path.read_bytes()
        before_state = _decrypt_cursor(tc, path)
        result = tc.run(_submit_args(tc))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=TIME_UP_MESSAGE,
            reference_message=TIME_UP_MESSAGE,
        )
        if result.requests:
            raise AssertionError(
                f"{tag}: expired submit contacted the fixture: "
                f"{[(request.method, request.path) for request in result.requests]!r}"
            )
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: expired refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    _expect_time_up("expired-submit-active")

    _set_cursor(actor_id=9999)
    _install_submit_routes(tc)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    result = tc.run(_submit_args(tc))
    tag = _assertion_label(tc, "expired-submit-other-account", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "expired-submit-other-account",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: expired wrong-account submit contacted the fixture")
    if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
        raise AssertionError(f"{tag}: expired wrong-account refusal changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)

    _set_cursor(status="uncertain", operation="submit")
    _install_submit_routes(tc)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    result = tc.run(_submit_args(tc))
    tag = _assertion_label(tc, "expired-submit-uncertain", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "expired-submit-uncertain",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: expired uncertain submit contacted the fixture")
    if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
        raise AssertionError(f"{tag}: expired uncertain submit changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)

    _set_cursor(status="submitted", operation=None)
    _install_submit_routes(tc)
    before_raw = path.read_bytes()
    submitted_result = tc.run(_submit_args(tc))
    submitted_tag = _assertion_label(tc, "expired-submit-submitted", ASSERT_PARITY)
    _assert_start_error(
        tc,
        submitted_result,
        "expired-submit-submitted",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=SUBMITTED_MESSAGE,
        reference_message=SUBMITTED_MESSAGE,
    )
    assert_requests(
        submitted_result,
        [("GET", WHOAMI_PATH)],
        submitted_tag,
        cookies=cookies,
    )
    if path.read_bytes() != before_raw:
        raise AssertionError(f"{submitted_tag}: submitted refusal changed the cursor")
    assert_no_secrets_in_result(submitted_result, secrets, submitted_tag)

    return {
        "expired_timer": expired_timer,
        "zero_request_refusals": 3,
        "submitted_checked_after_whoami": True,
    }


@case(
    "ATT-16-attempt-timer-submit-non-auto-submit-late",
    "past-deadline attempt without auto-submit still submits once late and keeps its zero-seconds timer",
    "ATT-16",
)
def att_16_attempt_timer_submit_non_auto_submit_late(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)
    late_started = int(time.time()) - 300
    late_ends_at = late_started + 240
    late_timer = {
        "limit_seconds": 240,
        "ends_at": float(late_ends_at),
        "clock_offset": 0.0,
        "auto_submit": False,
    }

    def _late(state: dict[str, Any]) -> None:
        state["timer"] = dict(late_timer)

    _rewrite_cursor(tc, path, _late)
    late_state = _decrypt_cursor(tc, path)
    if late_state.get("timer") != late_timer:
        raise AssertionError(f"late-submit-setup: timer mismatch: {late_state.get('timer')!r}")

    _install_submit_routes(tc)
    result = tc.run(_submit_args(tc))
    tag = _assertion_label(tc, "timed-submit-late", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if data != _receipt_output():
        raise AssertionError(f"{tag}: receipt mismatch: {data!r} != {_receipt_output()!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:400]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_PATH),
            ("GET", RECEIPT_PATH),
        ],
        tag,
        cookies=cookies,
    )
    _assert_submit_exchange(result, tag)
    assert_no_secrets_in_result(result, secrets, tag)

    expected_state = {**late_state, "status": "submitted", "operation": None}
    state = _decrypt_cursor(tc, path)
    if state != expected_state:
        raise AssertionError(
            f"{tag}: late submitted cursor mismatch: {state!r} != {expected_state!r}"
        )
    if state.get("timer") != late_timer:
        raise AssertionError(
            f"{tag}: late submitted cursor changed timer: {state.get('timer')!r} != {late_timer!r}"
        )

    status_before = time.time()
    status_result = tc.run(_status_args(json_output=True))
    status_after = time.time()
    status_tag = _assertion_label(tc, "timed-submit-late-status", ASSERT_PARITY)
    status_doc = _status_doc(tc, status_result, json_output=True, label=status_tag)
    if status_result.requests:
        raise AssertionError(f"{status_tag}: status contacted the fixture")
    _assert_timer_result(
        status_doc.get("timer"),
        started_seconds=late_started,
        before_run=status_before,
        after_run=status_after,
        tag=status_tag,
        auto_submit=False,
    )
    if status_doc["timer"]["seconds_left"] != 0:
        raise AssertionError(f"{status_tag}: late submit timer has time left: {status_doc['timer']!r}")
    expected_status = {
        "mode": "learner",
        "status": "submitted",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "timer": status_doc.get("timer"),
    }
    if status_doc != expected_status:
        raise AssertionError(
            f"{status_tag}: late submitted status mismatch: {status_doc!r} != {expected_status!r}"
        )
    assert_no_secrets_in_result(status_result, secrets, status_tag)
    return {
        "late_timer": late_timer,
        "submitted_status": status_doc["status"],
        "submitted_timer": status_doc["timer"],
        "requests": 7,
    }


@case(
    "ATT-16-attempt-timer-unsettled-writes-point-to-verify",
    "an expired auto-submit timer on an unsettled answer, next, previous or submit cursor refuses locally with the time-up message pointing to verify and no network",
    "ATT-16",
)
def att_16_attempt_timer_unsettled_writes_point_to_verify(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc, timed=True)
    base_state = _decrypt_cursor(tc, path)
    expired_timer = {
        "limit_seconds": 240,
        "ends_at": float(int(time.time()) - 10),
        "clock_offset": 0.0,
        "auto_submit": True,
    }
    verify_hint = "Run attempt verify to check the submission."
    if verify_hint not in TIME_UP_MESSAGE:
        raise AssertionError(f"unsettled-setup: TIME_UP_MESSAGE lacks verify hint: {TIME_UP_MESSAGE!r}")

    current_nav = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    target_two = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    current_two = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    target_one = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    scenarios: list[tuple[str, Callable[[], list[str]], Callable[[], None]]] = [
        (
            "answer",
            lambda: _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True),
            lambda: _install_answer_routes(tc, _Page()),
        ),
        (
            "next",
            lambda: _nav_args(tc, "next"),
            lambda: _install_nav_routes(tc, current_nav, target_two, target_page=2),
        ),
        (
            "previous",
            lambda: _nav_args(tc, "previous"),
            lambda: _install_nav_routes(tc, current_two, target_one, target_page=1),
        ),
        (
            "submit",
            lambda: _submit_args(tc),
            lambda: _install_submit_routes(tc),
        ),
    ]
    for operation, argv, install in scenarios:
        _restore_cursor(tc, path, base_state)

        def mutate(state: dict[str, Any], op: str = operation) -> None:
            state["status"] = "uncertain"
            state["operation"] = op
            state["timer"] = dict(expired_timer)

        _rewrite_cursor(tc, path, mutate)
        install()
        before_raw = path.read_bytes()
        before_state = _decrypt_cursor(tc, path)
        label = f"unsettled-{operation}-points-to-verify"
        result = tc.run(argv())
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=TIME_UP_MESSAGE,
            reference_message=TIME_UP_MESSAGE,
        )
        if verify_hint not in result.stderr or verify_hint not in result.stdout:
            raise AssertionError(
                f"{tag}: refusal does not point to verify: stderr={result.stderr!r} stdout={result.stdout!r}"
            )
        if result.requests:
            raise AssertionError(
                f"{tag}: unsettled timed write contacted fixture: "
                f"{[(request.method, request.path) for request in result.requests]!r}"
            )
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: unsettled timed refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    return {
        "expired_timer": expired_timer,
        "operations": [operation for operation, _, _ in scenarios],
        "zero_request_refusals": len(scenarios),
        "verify_hint": verify_hint,
    }
