"""Differential cases for reading a learner quiz attempt page (ATT-03)."""
from __future__ import annotations

import json
import time
from html import escape
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE, Reply, parse_json_document
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    CHECKPOINT_INVALID_MESSAGE,
    QUIZ_SETTINGS,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _install_attempt_flow,
    _page_route,
    _summary_page,
    _timer_header,
    start_argv,
)
from write_parity.cases_attempt_timed import (
    CURSOR_NAME,
    TIME_UP_MESSAGE,
    _assert_timer_result,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()

PAGE_PATH = "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
NOT_CURRENT_MESSAGE = (
    "Brightspace did not return a supported current page of this attempt. "
    "If the attempt changed elsewhere, run attempt start to continue it where Brightspace has it."
)
NOT_OPEN_MESSAGE = "No attempt of this quiz is open in the CLI. Run attempt start."
REOPEN_MESSAGE = (
    "The last change could not be verified. Run attempt start to reopen the attempt "
    "where Brightspace has it."
)
SUBMITTED_MESSAGE = "This attempt has been submitted. Run attempt start for a new attempt."
SUBMIT_UNVERIFIED_MESSAGE = (
    "The last submission could not be verified. Run attempt verify to check it, "
    "or attempt start to continue the attempt if it is still open."
)
OTHER_ACCOUNT_MESSAGE = "The saved attempt belongs to a different signed-in account."
REFERENCE_INVALID = "The saved quiz attempt checkpoint is invalid. Run attempt start to replace it."
NATIVE_SESSION_EXPIRED = "Session expired. Run: lh auth login"
REFERENCE_SESSION_EXPIRED = "Session expired. Run: lighthouse auth login"
NATIVE_ACCOUNT_FORBIDDEN = (
    "Brightspace could not verify the signed-in account (HTTP 403). The session may have ended. "
    "Run: lh auth login. If that does not help, the account may not have API access."
)
REFERENCE_ACCOUNT_FORBIDDEN = (
    "Brightspace could not verify the signed-in account (HTTP 403). The session may have ended. "
    "Run: lighthouse auth login. If that does not help, the account may not have API access."
)
POSTED_SCOPES = '{"1":["pagenum"],"2":["lcs"],"3":["grid"]}'
ENCODED_SCOPES = "%7B%221%22%3A%5B%22pagenum%22%5D,%222%22%3A%5B%22lcs%22%5D,%223%22%3A%5B%22grid%22%5D%7D"


def _page_args(course: str = "10", quiz: str = "20", *, json_output: bool = False) -> list[str]:
    argv = ["student", "attempt", "page", course, quiz]
    if json_output:
        argv.append("--json")
    return argv


def _rewrite_cursor(tc: Any, path: Any, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


def _hidden_inputs(pairs: list[tuple[str, str]]) -> str:
    return "".join(
        f'<input type="hidden" name="{escape(key, quote=True)}" value="{escape(value, quote=True)}">'
        for key, value in pairs
    )


def _question_metadata(
    qid: int, number: int, page: int, tid: int, tvid: int, saved: str
) -> str:
    values = {
        "object-id": str(qid),
        "autosave-question-num": str(number),
        "autosave-page": str(page),
        "autosave-tid": str(tid),
        "autosave-tvid": str(tvid),
        "autosave-is-saved": saved,
    }
    return "".join(
        f'<div class="d2l-quiz-question-{key}"><input type="hidden" value="{escape(value, quote=True)}"></div>'
        for key, value in values.items()
    )


def _learner_question(
    number: int,
    options: str,
    *,
    prompt: str = "Pick the right answer.",
    saved: str = "False",
    page: int = 1,
    qid: int | None = None,
    tid: int | None = None,
    tvid: int = 300,
    extra_before: str = "",
) -> str:
    qid = 100 + number if qid is None else qid
    tid = 200 + number if tid is None else tid
    lead = (
        f'<div><d2l-html-block html="{escape(prompt, quote=True)}"></d2l-html-block></div>'
        if prompt
        else ""
    )
    return (
        f'<div class="d2l-quiz-question-autosave-container">'
        f"{_question_metadata(qid, number, page, tid, tvid, saved)}"
        f"{lead}{extra_before}"
        f'<fieldset><legend>Question {number} options:</legend>{options}</fieldset></div>'
    )


def _radios(
    number: int,
    values: list[str],
    *,
    checked: tuple[str, ...] = (),
    labels: dict[str, str] | None = None,
) -> str:
    group = f"tAtom{200 + number}_300"
    rows = []
    for value in values:
        label = (labels or {}).get(value, f"Option {value}")
        checked_attr = " checked" if value in checked else ""
        rows.append(
            f'<tr><td><input type="radio" name="{group}" id="{group}_{value}_id" '
            f'value="{value}"{checked_attr}></td>'
            f'<td><label for="{group}_{value}_id">{label}</label></td></tr>'
        )
    return "<table>" + "".join(rows) + "</table>"


def _checkboxes(number: int, options: list[str], *, checked: tuple[str, ...] = ()) -> str:
    group = f"tAtom{200 + number}_300"
    rows = []
    for option in options:
        checked_attr = " checked" if option in checked else ""
        rows.append(
            f'<tr><td><input type="checkbox" name="{group}_{option}" '
            f'id="{group}_{option}_id" value="1"{checked_attr}></td>'
            f'<td><label for="{group}_{option}_id">Option {option}</label></td></tr>'
        )
    return "<table>" + "".join(rows) + "</table>"


def _segment(text: str) -> str:
    return f'<d2l-html-block html="{escape(text, quote=True)}"></d2l-html-block>'


def _blank(number: int, blank_id: str, value: str = "") -> str:
    return (
        f'<input type="text" name="tAtom{200 + number}_300_{blank_id}" '
        f'value="{escape(value, quote=True)}">'
    )


def _page_body(
    content: str,
    *,
    page: int = 1,
    attempt_id: int = 30,
    extra: str = "",
    isprv: str = "",
) -> bytes:
    hidden = {
        "ou": "10",
        "qi": "20",
        "ai": str(attempt_id),
        "pg": str(page),
        "isprv": isprv,
        "d2l_referrer": "SESSION_SENTINEL",
        "d2l_controlMap": json.dumps([{"hdn_resp_101": ["z_r1"]}, {}]),
        "z_r1": "0",
    }
    return (
        f"<form>{_hidden_inputs(list(hidden.items()))}{content}{extra}</form>"
    ).encode()


def _rich_body(*, page: int = 1, attempt_id: int = 30) -> bytes:
    prompt = (
        "<p>Use the graph "
        '<img src="/content/prompt.png" alt="graph"> and solve '
        "<math><semantics><mrow><msup><mi>x</mi><mn>2</mn></msup><mo>+</mo><mn>1</mn></mrow>"
        '<annotation encoding="application/x-tex">x^2 + 1</annotation></semantics></math>.</p>'
    )
    attached = (
        '<div class="d2l-quiz-image-container">'
        '<img src="/content/attached.png" alt="attached"></div>'
    )
    first_options = (
        "<table>"
        f'<tr><td><input type="radio" name="tAtom201_300" id="tAtom201_300_o1_id" value="o1"></td>'
        '<td><label for="tAtom201_300_o1_id">Option '
        '<img src="/content/choice.png" alt="choice"> One</label></td></tr>'
        f'<tr><td><input type="radio" name="tAtom201_300" id="tAtom201_300_o2_id" '
        'value="o2" checked></td>'
        '<td><label for="tAtom201_300_o2_id">Option o2</label></td></tr>'
        "</table>"
    )
    q1 = _learner_question(
        1, first_options, prompt=prompt, saved="True", page=page, extra_before=attached
    )
    q2 = _learner_question(
        2,
        _checkboxes(2, ["o11", "o12", "o13"], checked=("o11", "o13")),
        prompt=(
            "Select all that apply. Compute "
            "<math><mfrac><mi>a</mi><mi>b</mi></mfrac></math>."
        ),
        saved="True",
        page=page,
    )
    options3 = (
        _segment("Two plus two is")
        + _blank(3, "601", "four")
        + _segment("and three plus three is")
        + _blank(3, "602")
        + _segment("in total.")
    )
    q3 = _learner_question(3, options3, prompt="", saved="False", page=page)
    return _page_body(
        q1 + q2 + q3,
        page=page,
        attempt_id=attempt_id,
        extra='<button type="button">Next Page</button>',
    )


def _rich_expected(*, page: int = 1) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "questions": [
            {
                "question_id": 101,
                "number": 1,
                "text": "[image 1: attached] Use the graph [image 2: graph] and solve \\( x^2 + 1 \\).",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Option [image 3: choice] One"},
                    {"choice_id": "o2", "text": "Option o2"},
                ],
                "selected_choice_ids": ["o2"],
                "blanks": [],
                "images": [
                    {"number": 1, "src": "/content/attached.png", "alt": "attached"},
                    {"number": 2, "src": "/content/prompt.png", "alt": "graph"},
                    {"number": 3, "src": "/content/choice.png", "alt": "choice"},
                ],
                "saved": True,
            },
            {
                "question_id": 102,
                "number": 2,
                "text": "Select all that apply. Compute \\( \\frac{a}{b} \\).",
                "kind": "multi-select",
                "supported": True,
                "choices": [
                    {"choice_id": "o11", "text": "Option o11"},
                    {"choice_id": "o12", "text": "Option o12"},
                    {"choice_id": "o13", "text": "Option o13"},
                ],
                "selected_choice_ids": ["o11", "o13"],
                "blanks": [],
                "images": [],
                "saved": True,
            },
            {
                "question_id": 103,
                "number": 3,
                "text": "Two plus two is (blank 1) and three plus three is (blank 2) in total.",
                "kind": "fill-blank",
                "supported": True,
                "choices": [],
                "selected_choice_ids": [],
                "blanks": [
                    {"blank_id": "601", "number": 1, "value": "four"},
                    {"blank_id": "602", "number": 2, "value": ""},
                ],
                "images": [],
                "saved": False,
            },
        ],
        "has_next_control": True,
        "has_previous_control": False,
    }


def _install_page_routes(
    tc: Any,
    body: bytes | None = None,
    *,
    whoami: int = 4242,
    whoami_reply: Any = None,
    page_reply: Any = None,
) -> None:
    reply = (
        page_reply
        if page_reply is not None
        else text_reply(
            "" if body is None else body.decode("utf-8"),
            content_type="text/html; charset=utf-8",
        )
    )
    actor_reply = (
        whoami_reply
        if whoami_reply is not None
        else json_reply({"Identifier": whoami})
    )
    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): actor_reply,
            ("GET", PAGE_PATH): reply,
        },
    )


def _start_cursor(
    tc: Any,
    *,
    timed: bool = False,
    forward_only: bool = False,
) -> tuple[Any, dict[str, str], dict[str, str], int | None]:
    cookies, secrets = seed_cookies(tc)
    started_seconds: int | None = None
    if timed:
        settings = {
            **QUIZ_SETTINGS,
            "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
        }
        started_seconds = int(time.time()) - 5
        timer_header = _timer_header(
            attempt_id=30, enforced=True, started_seconds=started_seconds
        )
    else:
        settings = {
            **QUIZ_SETTINGS,
            "SubmissionTimeLimit": {"IsEnforced": False},
            "PreventMovingBackwards": forward_only,
        }
        timer_header = None
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=settings,
        timer_header=timer_header,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    parse_success(tc, started, _assertion_label(tc, "page-start-setup", ASSERT_PARITY))
    return tc.config / CURSOR_NAME, cookies, secrets, started_seconds


def _assert_page_get_headers(tc: Any, result: Any, label: str, referer_path: str) -> None:
    page_request = result.requests[1]
    if page_request.headers.get("cache-control") != "max-age=0":
        raise AssertionError(
            f"{label}: page GET lacks Cache-Control max-age=0: {page_request.headers.get('cache-control')!r}"
        )
    if page_request.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: page GET lacks Upgrade-Insecure-Requests")
    if page_request.headers.get("referer") != ORIGIN + referer_path:
        raise AssertionError(
            f"{label}: page GET Referer mismatch: {page_request.headers.get('referer')!r} "
            f"!= {ORIGIN + referer_path!r}"
        )


def _goself_route(page: int, change: str, *, show: str = "true") -> str:
    return (
        f"{PAGE_PATH}?ou=10&isprv=&impcf=&pg={page}&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
        f"&showIncorrectOnly={show}&cft=&d2l_body_type=3&d2l_stateScopes={ENCODED_SCOPES}"
        f"&d2l_stateGroups=&d2l_statePageId=4242&d2l_change={change}"
    )


@case(
    "ATT-03-attempt-page-rich-json",
    "attempt page reads visible multiple-choice, multi-select, blanks, saved state, image markers and LaTeX in JSON",
    "ATT-03",
)
def att_03_attempt_page_rich_json(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    _install_page_routes(tc, _rich_body())
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-rich-json", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected = {**_rich_expected(), "timer": None}
    if data != expected:
        raise AssertionError(f"{tag}: page data mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, result, tag, _attempt_frame_route(1, 30))
    if sum(1 for request in result.requests if request.method != "GET") != 0:
        raise AssertionError(f"{tag}: page command sent a non-GET request")
    if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
        raise AssertionError(f"{tag}: active page read changed the cursor")
    if not path.is_file() or (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: cursor is not private")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"page": data, "requests": 2, "cursor_unchanged": True}


@case(
    "ATT-03-attempt-page-timed-human-and-json",
    "attempt page reports the stored timer in human and JSON output without reading the timer frame",
    "ATT-03",
)
def att_03_attempt_page_timed_human_and_json(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, started_seconds = _start_cursor(tc, timed=True)
    if started_seconds is None:
        raise AssertionError("timed setup did not record a start time")
    before_raw = path.read_bytes()
    body = _page_body(
        _learner_question(1, _radios(1, ["o1", "o2"], checked=("o1",)), saved="True")
    )
    _install_page_routes(tc, body)
    before_run = time.time()
    human = tc.run(_page_args(json_output=False))
    after_run = time.time()
    tag = _assertion_label(tc, "page-timed-human", ASSERT_PARITY)
    expect_exit(human, 0, tag)
    if human.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {human.stderr[:500]!r}")
    try:
        human_doc = json.loads(human.stdout)
    except ValueError as exc:
        raise AssertionError(f"{tag}: human output is not JSON: {human.stdout[:500]!r}") from exc
    if not isinstance(human_doc, dict) or human_doc.get("page") != 1:
        raise AssertionError(f"{tag}: unexpected human document: {human_doc!r}")
    if set(human_doc) != {
        "mode", "course_id", "quiz_id", "attempt_id", "page", "questions",
        "has_next_control", "has_previous_control", "timer",
    }:
        raise AssertionError(f"{tag}: human document key set mismatch: {sorted(human_doc)!r}")
    assert_requests(
        human,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, human, tag, _attempt_frame_route(1, 30))

    _install_page_routes(tc, body)
    before_json = time.time()
    json_result = tc.run(_page_args(json_output=True))
    after_json = time.time()
    json_tag = _assertion_label(tc, "page-timed-json", ASSERT_PARITY)
    data = parse_success(tc, json_result, json_tag)
    assert_requests(
        json_result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        json_tag,
        cookies=cookies,
    )
    _assert_timer_result(
        human_doc.get("timer"),
        started_seconds=started_seconds,
        before_run=before_run,
        after_run=after_run,
        tag=tag,
    )
    _assert_timer_result(
        data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_json,
        after_run=after_json,
        tag=json_tag,
    )
    if path.read_bytes() != before_raw:
        raise AssertionError("page-timed: page command rewrote the timed cursor")
    if any("quiz_attempt_top_auto" in request.path for request in json_result.requests):
        raise AssertionError("page-timed: page command read the timer frame")
    return {"timer": data["timer"], "requests_per_run": 2, "cursor_unchanged": True}


@case(
    "ATT-03-attempt-page-unsupported-question-and-media",
    "attempt page reports unsupported controls and invalid image media without aborting or sending writes",
    "ATT-03",
)
def att_03_attempt_page_unsupported_question_and_media(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before_raw = path.read_bytes()
    mixed_options = _radios(1, ["o1", "o2"]) + _checkboxes(1, ["o3"])
    q1 = _learner_question(1, mixed_options, prompt="Mixed controls.", saved="False")
    bad_image = '<img src="data:image/png;base64,AAAA" alt="bad">'
    q2 = _learner_question(
        2,
        _radios(2, ["o4", "o5"]),
        prompt=f"{bad_image} Bad media.",
        saved="False",
    )
    _install_page_routes(tc, _page_body(q1 + q2))
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-unsupported", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    questions = data.get("questions")
    if not isinstance(questions, list) or len(questions) != 2:
        raise AssertionError(f"{tag}: unexpected questions: {questions!r}")
    expected_first = {
        "question_id": 101,
        "number": 1,
        "text": "Mixed controls.",
        "kind": "unsupported",
        "supported": False,
        "choices": [],
        "selected_choice_ids": [],
        "blanks": [],
        "images": [],
        "saved": False,
    }
    if questions[0] != expected_first:
        raise AssertionError(f"{tag}: mixed question mismatch: {questions[0]!r}")
    second = questions[1]
    if (
        second.get("kind") != "unsupported"
        or second.get("supported") is not False
        or second.get("text") != "[image 1: bad] Bad media."
        or second.get("images") != [{"number": 1, "src": None, "alt": "bad"}]
        or second.get("choices") != [
            {"choice_id": "o4", "text": "Option o4"},
            {"choice_id": "o5", "text": "Option o5"},
        ]
    ):
        raise AssertionError(f"{tag}: invalid media question mismatch: {second!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{tag}: unsupported page caused a write request")
    if path.read_bytes() != before_raw:
        raise AssertionError(f"{tag}: page command rewrote the cursor")
    return {"first": questions[0], "second": second, "writes": 0}


@case(
    "ATT-03-attempt-page-wrong-identity-or-incomplete",
    "attempt page rejects pages from another attempt or page and malformed responses before reading later pages",
    "ATT-03",
)
def att_03_attempt_page_wrong_identity_or_incomplete(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    simple_options = _radios(1, ["o1", "o2"])
    variants = [
        (
            "wrong-attempt",
            _page_body(
                _learner_question(1, simple_options),
                attempt_id=31,
            ),
        ),
        (
            "wrong-page",
            _page_body(
                _learner_question(1, simple_options),
                page=2,
            ),
        ),
        ("no-questions", _page_body("<p>Empty form</p>")),
        (
            "private-flag",
            _page_body(_learner_question(1, simple_options), isprv="1"),
        ),
    ]
    for name, body in variants:
        _install_page_routes(tc, body)
        result = tc.run(_page_args(json_output=True))
        tag = _assertion_label(tc, f"page-{name}", ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            f"page-{name}",
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=NOT_CURRENT_MESSAGE,
            reference_message=NOT_CURRENT_MESSAGE,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: rejected page changed the cursor")
    return {"variants": [name for name, _ in variants], "requests_each": 2, "cursor_unchanged": True}


@case(
    "ATT-03-attempt-page-settles-unverified-answer",
    "attempt page settles an unverified answer save by reading the current page and refuses other uncertain operations",
    "ATT-03",
)
def att_03_attempt_page_settles_unverified_answer(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)

    def _uncertain_answer(state: dict[str, Any]) -> None:
        state["status"] = "uncertain"
        state["operation"] = "answer"

    _rewrite_cursor(tc, path, _uncertain_answer)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    saved_body = _page_body(
        _learner_question(
            1, _radios(1, ["o1", "o2"], checked=("o2",)), saved="True"
        )
    )
    _install_page_routes(tc, saved_body)
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-settle-answer", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    question = data.get("questions", [{}])[0]
    if (
        data.get("page") != 1
        or question.get("selected_choice_ids") != ["o2"]
        or question.get("saved") is not True
        or question.get("supported") is not True
        or data.get("timer") is not None
    ):
        raise AssertionError(f"{tag}: settled page mismatch: {data!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{tag}: page settlement sent a write request")
    if path.read_bytes() == before_raw:
        raise AssertionError(f"{tag}: settlement did not reseal the cursor")
    after_state = _decrypt_cursor(tc, path)
    expected_state = {**before_state, "status": "active", "operation": None}
    if after_state != expected_state:
        raise AssertionError(f"{tag}: settled cursor mismatch: {after_state!r} != {expected_state!r}")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: settled cursor mode changed")
    assert_no_secrets_in_result(result, secrets, tag)

    refusals = [
        ("next", REOPEN_MESSAGE),
        ("previous", REOPEN_MESSAGE),
        ("start", REOPEN_MESSAGE),
        ("submit", SUBMIT_UNVERIFIED_MESSAGE),
    ]
    bases: dict[str, tuple[bytes, dict[str, Any]]] = {}
    for operation, message in refusals:
        def _make_mutation(op: str = operation) -> Any:
            def mutate(state: dict[str, Any]) -> None:
                state["status"] = "uncertain"
                state["operation"] = op

            return mutate

        _rewrite_cursor(tc, path, _make_mutation())
        raw = path.read_bytes()
        bases[operation] = (raw, _decrypt_cursor(tc, path))
        _install_page_routes(tc, saved_body)
        refused = tc.run(_page_args(json_output=True))
        refusal_tag = _assertion_label(tc, f"page-uncertain-{operation}", ASSERT_PARITY)
        _assert_start_error(
            tc,
            refused,
            f"page-uncertain-{operation}",
            classification=ASSERT_PARITY,
            native_code="refused",
            native_message=message,
            reference_message=message,
        )
        assert_requests(refused, [("GET", WHOAMI_PATH)], refusal_tag, cookies=cookies)
        if path.read_bytes() != raw or _decrypt_cursor(tc, path) != bases[operation][1]:
            raise AssertionError(f"{refusal_tag}: refused read changed the cursor")
    return {
        "settled_question": question,
        "refused_operations": [op for op, _ in refusals],
        "cursor_after": after_state,
    }


@case(
    "ATT-03-attempt-page-gates-absent-submitted-other-account-invalid-view",
    "attempt page refuses absent, submitted, other-account and invalid-view cursors locally before page GET",
    "ATT-03",
)
def att_03_attempt_page_gates(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    tags: list[str] = []
    absent_path = tc.config / CURSOR_NAME
    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    absent = tc.run(_page_args(json_output=True))
    absent_tag = _assertion_label(tc, "page-absent", ASSERT_PARITY)
    _assert_start_error(
        tc,
        absent,
        "page-absent",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=NOT_OPEN_MESSAGE,
        reference_message=NOT_OPEN_MESSAGE,
    )
    if absent.requests:
        raise AssertionError(f"{absent_tag}: absent page read contacted the fixture")
    if absent_path.exists():
        raise AssertionError(f"{absent_tag}: absent page read created a cursor")
    tags.append("absent")

    path, cookies, _secrets, _ = _start_cursor(tc)

    def _submitted(state: dict[str, Any]) -> None:
        state["status"] = "submitted"
        state["operation"] = None

    _rewrite_cursor(tc, path, _submitted)
    submitted_raw = path.read_bytes()
    submitted_state = _decrypt_cursor(tc, path)
    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    submitted = tc.run(_page_args(json_output=True))
    submitted_tag = _assertion_label(tc, "page-submitted", ASSERT_PARITY)
    _assert_start_error(
        tc,
        submitted,
        "page-submitted",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=SUBMITTED_MESSAGE,
        reference_message=SUBMITTED_MESSAGE,
    )
    assert_requests(submitted, [("GET", WHOAMI_PATH)], submitted_tag, cookies=cookies)
    if path.read_bytes() != submitted_raw or _decrypt_cursor(tc, path) != submitted_state:
        raise AssertionError(f"{submitted_tag}: submitted refusal changed the cursor")
    tags.append("submitted")

    def _active(state: dict[str, Any]) -> None:
        state["status"] = "active"
        state["operation"] = None

    _rewrite_cursor(tc, path, _active)
    active_raw = path.read_bytes()
    active_state = _decrypt_cursor(tc, path)
    _install_page_routes(
        tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))), whoami=9999
    )
    other = tc.run(_page_args(json_output=True))
    other_tag = _assertion_label(tc, "page-other-account", ASSERT_PARITY)
    _assert_start_error(
        tc,
        other,
        "page-other-account",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=OTHER_ACCOUNT_MESSAGE,
        reference_message=OTHER_ACCOUNT_MESSAGE,
    )
    assert_requests(other, [("GET", WHOAMI_PATH)], other_tag, cookies=cookies)
    if path.read_bytes() != active_raw or _decrypt_cursor(tc, path) != active_state:
        raise AssertionError(f"{other_tag}: other-account refusal changed the cursor")
    tags.append("other-account")

    _install_page_routes(
        tc,
        _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))),
        whoami_reply=Reply(
            status=403,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"<html>SESSION_SENTINEL forbidden</html>",
        ),
    )
    forbidden = tc.run(_page_args(json_output=True))
    forbidden_tag = _assertion_label(
        tc, "page-account-forbidden", ASSERT_PARITY_MESSAGE_MAPPING
    )
    _assert_start_error(
        tc,
        forbidden,
        "page-account-forbidden",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="permission",
        native_message=NATIVE_ACCOUNT_FORBIDDEN,
        reference_message=REFERENCE_ACCOUNT_FORBIDDEN,
    )
    assert_requests(forbidden, [("GET", WHOAMI_PATH)], forbidden_tag, cookies=cookies)
    if "SESSION_SENTINEL" in forbidden.stdout + forbidden.stderr:
        raise AssertionError(f"{forbidden_tag}: forbidden response text leaked")
    if path.read_bytes() != active_raw or _decrypt_cursor(tc, path) != active_state:
        raise AssertionError(f"{forbidden_tag}: forbidden refusal changed the cursor")
    tags.append("account-forbidden")

    def _bad_page_state(state: dict[str, Any]) -> None:
        state["page_state"] = {"page": 2}

    _rewrite_cursor(tc, path, _bad_page_state)
    bad_raw = path.read_bytes()
    bad_state = _decrypt_cursor(tc, path)
    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    invalid = tc.run(_page_args(json_output=True))
    invalid_tag = _assertion_label(tc, "page-invalid-view", ASSERT_INTENTIONAL_DIVERGENCE)
    _assert_start_error(
        tc,
        invalid,
        "page-invalid-view",
        classification=ASSERT_INTENTIONAL_DIVERGENCE,
        native_code="validation",
        native_message=CHECKPOINT_INVALID_MESSAGE,
        reference_message=REFERENCE_INVALID,
    )
    if invalid.requests:
        raise AssertionError(f"{invalid_tag}: invalid-view page read contacted the fixture")
    if path.read_bytes() != bad_raw or _decrypt_cursor(tc, path) != bad_state:
        raise AssertionError(f"{invalid_tag}: invalid-view refusal changed the cursor")
    tags.append("invalid-view")

    def _stale_bare(state: dict[str, Any]) -> None:
        state["page"] = 2
        state["frame_page"] = 1
        state["page_state"] = None

    _rewrite_cursor(tc, path, _stale_bare)
    bare_raw = path.read_bytes()
    bare_state = _decrypt_cursor(tc, path)
    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    bare = tc.run(_page_args(json_output=True))
    bare_tag = _assertion_label(tc, "page-stale-bare-view", ASSERT_INTENTIONAL_DIVERGENCE)
    _assert_start_error(
        tc,
        bare,
        "page-stale-bare-view",
        classification=ASSERT_INTENTIONAL_DIVERGENCE,
        native_code="validation",
        native_message=CHECKPOINT_INVALID_MESSAGE,
        reference_message=REFERENCE_INVALID,
    )
    if bare.requests:
        raise AssertionError(f"{bare_tag}: stale bare-view page read contacted the fixture")
    if path.read_bytes() != bare_raw or _decrypt_cursor(tc, path) != bare_state:
        raise AssertionError(f"{bare_tag}: stale bare-view refusal changed the cursor")
    tags.append("stale-bare-view")
    return {"checked": tags, "zero_requests_for_absent_and_invalid_view": True}


@case(
    "ATT-03-attempt-page-time-up-refuses-locally",
    "attempt page refuses a timed-out cursor before any account or page request and keeps the cursor",
    "ATT-03",
)
def att_03_attempt_page_time_up(tc: Any) -> dict[str, Any]:
    path, _cookies, _secrets, _ = _start_cursor(tc, timed=True)

    def _expired(state: dict[str, Any]) -> None:
        state["timer"]["ends_at"] = 1.0
        state["timer"]["clock_offset"] = 0.0

    _rewrite_cursor(tc, path, _expired)
    raw = path.read_bytes()
    state = _decrypt_cursor(tc, path)
    _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-time-up", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        "page-time-up",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: timed-out page read contacted the fixture")
    if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state:
        raise AssertionError(f"{tag}: timed-out refusal changed the cursor")
    return {"message": TIME_UP_MESSAGE, "requests": 0, "cursor_unchanged": True}


@case(
    "ATT-03-attempt-page-session-expiry-and-sanitized-error",
    "attempt page reports session expiry and server errors without losing the attempt or leaking response text",
    "ATT-03",
)
def att_03_attempt_page_errors(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    raw = path.read_bytes()
    state = _decrypt_cursor(tc, path)
    _install_page_routes(
        tc,
        page_reply=Reply(
            status=401,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"<html>SESSION_SENTINEL sign in</html>",
        ),
    )
    expired = tc.run(_page_args(json_output=True))
    expired_tag = _assertion_label(tc, "page-expired", ASSERT_PARITY_MESSAGE_MAPPING)
    _assert_start_error(
        tc,
        expired,
        "page-expired",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="session_expired",
        native_message=NATIVE_SESSION_EXPIRED,
        reference_message=REFERENCE_SESSION_EXPIRED,
    )
    assert_requests(
        expired,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        expired_tag,
        cookies=cookies,
    )
    if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state:
        raise AssertionError(f"{expired_tag}: session expiry changed the cursor")

    _install_page_routes(
        tc,
        page_reply=Reply(
            status=500,
            headers={"Content-Type": "text/plain; charset=utf-8"},
            body=b"SESSION_SENTINEL server exploded",
        ),
    )
    server_error = tc.run(_page_args(json_output=True))
    server_tag = _assertion_label(tc, "page-server-error", ASSERT_PARITY)
    _assert_start_error(
        tc,
        server_error,
        "page-server-error",
        classification=ASSERT_PARITY,
        native_code="network",
        native_message="Remote server error (HTTP 500).",
        reference_message="Remote server error (HTTP 500).",
    )
    assert_requests(
        server_error,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        server_tag,
        cookies=cookies,
    )
    if "SESSION_SENTINEL" in server_error.stdout + server_error.stderr:
        raise AssertionError(f"{server_tag}: response text leaked into output")
    if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state:
        raise AssertionError(f"{server_tag}: server error changed the cursor")
    assert_no_secrets_in_result(expired, secrets, expired_tag)
    assert_no_secrets_in_result(server_error, secrets, server_tag)
    return {
        "session_expired": REFERENCE_SESSION_EXPIRED,
        "server_error": "Remote server error (HTTP 500).",
        "cursor_unchanged": True,
    }


@case(
    "ATT-03-attempt-page-older-cursor-reads-current-page",
    "attempt page reads an older cursor without view keys using the frame prompt for its page, without rewriting it",
    "ATT-03",
)
def att_03_attempt_page_older_cursor(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)

    def _older_page_two(state: dict[str, Any]) -> None:
        for key in ("tab_id", "frame_page", "show_incorrect_only", "page_state", "timer"):
            state.pop(key, None)
        state["page"] = 2

    _rewrite_cursor(tc, path, _older_page_two)
    raw = path.read_bytes()
    state = _decrypt_cursor(tc, path)
    body = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"], checked=("o1",)),
            saved="True",
            page=2,
            qid=102,
            tid=201,
        ),
        page=2,
    )
    _install_page_routes(tc, body)
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-older-cursor", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if (
        data.get("page") != 2
        or data.get("timer") is not None
        or data.get("questions", [{}])[0].get("question_id") != 102
        or data.get("questions", [{}])[0].get("selected_choice_ids") != ["o1"]
    ):
        raise AssertionError(f"{tag}: older cursor page mismatch: {data!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(2, 30))],
        tag,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, result, tag, _attempt_frame_route(2, 30))
    if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state:
        raise AssertionError(f"{tag}: reading an older cursor rewrote it")
    if any(key in _decrypt_cursor(tc, path) for key in ("tab_id", "page_state", "timer")):
        raise AssertionError(f"{tag}: reading an older cursor added view keys")
    return {"page": 2, "requests": 2, "cursor_unchanged": True}


@case(
    "ATT-03-attempt-page-state-view-uses-stored-url",
    "attempt page reads a current page-state view from its stored page URL and referer",
    "ATT-03",
)
def att_03_attempt_page_state_view(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)

    def _page_two_state(state: dict[str, Any]) -> None:
        state["page"] = 2
        state["page_state"] = {
            "page": 2,
            "scopes": POSTED_SCOPES,
            "page_id": 4242,
            "from_page": 1,
            "from_change": None,
        }

    _rewrite_cursor(tc, path, _page_two_state)
    raw = path.read_bytes()
    state = _decrypt_cursor(tc, path)
    body = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"]),
            saved="False",
            page=2,
            qid=102,
            tid=201,
        ),
        page=2,
    )
    _install_page_routes(tc, body)
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "page-state-view", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if data.get("page") != 2 or data.get("timer") is not None:
        raise AssertionError(f"{tag}: page-state view data mismatch: {data!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _goself_route(2, "0"))],
        tag,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, result, tag, _page_route(1, 30))
    if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state:
        raise AssertionError(f"{tag}: page-state read changed the cursor")

    def _page_three_state(state: dict[str, Any]) -> None:
        state["page"] = 3
        state["page_state"] = {
            "page": 3,
            "scopes": POSTED_SCOPES,
            "page_id": 4242,
            "from_page": 2,
            "from_change": "0",
        }

    _rewrite_cursor(tc, path, _page_three_state)
    raw3 = path.read_bytes()
    state3 = _decrypt_cursor(tc, path)
    body3 = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"]),
            saved="False",
            page=3,
            qid=103,
            tid=201,
        ),
        page=3,
    )
    _install_page_routes(tc, body3)
    result3 = tc.run(_page_args(json_output=True))
    tag3 = _assertion_label(tc, "page-state-view-change", ASSERT_PARITY)
    data3 = parse_success(tc, result3, tag3)
    if data3.get("page") != 3:
        raise AssertionError(f"{tag3}: page-state next view mismatch: {data3!r}")
    assert_requests(
        result3,
        [("GET", WHOAMI_PATH), ("GET", _goself_route(3, "1"))],
        tag3,
        cookies=cookies,
    )
    _assert_page_get_headers(tc, result3, tag3, _goself_route(2, "0"))
    if path.read_bytes() != raw3 or _decrypt_cursor(tc, path) != state3:
        raise AssertionError(f"{tag3}: page-state next read changed the cursor")
    return {"pages": [2, 3], "stored_page_state": True, "cursor_unchanged": True}
