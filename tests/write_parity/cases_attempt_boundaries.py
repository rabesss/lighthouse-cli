"""Boundary refusal and error-envelope comparisons for learner attempts (ATT-22)."""
from __future__ import annotations

import copy
import json
from typing import Any
from urllib.parse import parse_qsl

from auth_parity.harness import parse_json_document
from read_parity.support import expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    WHOAMI_PATH,
    _assertion_label,
    _decrypt_cursor,
    _page_route,
)
from write_parity.cases_attempt_answer import (
    ANSWERS_MESSAGE,
    AUTOSAVE_ROUTE,
    LEARNER_BUTTONS,
    NEXT,
    NEXT_POST_ROUTE,
    REFUSE_ANSWER_SHAPE,
    REFUSE_BLANK_TEXT,
    REFUSE_LEARNER_FORM,
    REFUSE_LEARNER_NOT_ON_PAGE,
    REFUSE_LEARNER_UNANSWERED,
    REFUSE_LEARNER_UNSUPPORTED,
    REFUSE_NOT_A_CHOICE,
    REFUSE_PAGE_PROTECTION,
    _Page,
    _answer_args,
    _assert_answer_error,
    _blank,
    _checkboxes,
    _expected_page,
    _install_answer_routes,
    _learner_question,
    _page_body,
    _radios,
    _segment,
)
from write_parity.cases_attempt_page import (
    ENCODED_SCOPES,
    NOT_CURRENT_MESSAGE,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.cases_attempt_submit import (
    CONFIRM_GET,
    FINISH_POST,
    FINISHED,
    LISTING_GET,
    RECEIPT,
    RECEIPT_GET,
    REFUSE_LEARNER_NOT_LAST_PAGE,
    REFUSE_QUIZ_UNANSWERED,
    RPC_POST,
    _cursor_path,
    _saved_page,
    assert_learner_failure,
    body,
    confirmation,
    listing,
    receipt_output,
    questions as submit_questions,
    reply,
    start_active_attempt,
    workflow_routes,
    write_argv,
)
from write_parity.support import (
    USAGE_MESSAGE,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    stderr_error_line,
    text_reply,
)

CASES, case = case_registry()

PAGE_ROUTE = "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"


def _raw_page_routes(tc: Any, page_body: bytes) -> None:
    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
            ("GET", PAGE_ROUTE): text_reply(
                page_body.decode("utf-8"), content_type="text/html; charset=utf-8"
            ),
        },
    )


def _inject_form(page_body: bytes, markup: str) -> bytes:
    text = page_body.decode("utf-8")
    if "</form>" not in text:
        raise AssertionError("fixture replacement: page has no form")
    return text.replace("</form>", f"{markup}</form>", 1).encode("utf-8")


def _replace_once(page_body: bytes, old: str, new: str) -> bytes:
    text = page_body.decode("utf-8")
    if old not in text:
        raise AssertionError(f"fixture replacement: {old!r} not found")
    return text.replace(old, new, 1).encode("utf-8")


def _control_map_json(*, duplicate_key: bool = False, bad_entry: bool = False) -> str:
    cm0: dict[str, object] = {"hd_savedquestions": ["z_c", "Hidden", [], {}, 0, 1]}
    for qid in range(101, 105):
        cm0[f"hdn_resp_{qid}"] = [f"z_r{qid}", "Hidden", [], {}, 0, 1]
    if bad_entry:
        cm0["bad"] = ["bad-name", "Hidden", [], {}, 0, 1]
    cm1 = {"lblatom": {"ctl_2": ["z_l", "RichText", [], {}, 0, 0]}}
    text = json.dumps([cm0, cm1])
    if duplicate_key:
        entry = '"hdn_resp_101": ["z_r101", "Hidden", [], {}, 0, 1]'
        if entry not in text:
            raise AssertionError("fixture replacement: control-map entry not found")
        text = text.replace(entry, f"{entry}, {entry}", 1)
    return text


def _assert_cursor_unchanged(tc: Any, path: Any, baseline: dict[str, Any], label: str) -> None:
    state = _decrypt_cursor(tc, path)
    if state != baseline or state.get("status") != "active" or state.get("operation") is not None:
        raise AssertionError(f"{label}: refusal changed cursor state: {state!r} != {baseline!r}")


def _failure_document(
    tc: Any,
    message: str,
    *,
    code: str,
    details: Any = None,
    reference_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if tc.is_native:
        doc: dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
        if details is not None:
            doc["details"] = details
        return doc
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "error": message,
        **(reference_extra or {}),
    }


def _assert_error_mode(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    code: str,
    json_output: bool,
) -> dict[str, Any] | None:
    tag = _assertion_label(tc, f"{label}-{'json' if json_output else 'human'}", ASSERT_PARITY)
    expect_exit(result, 1, tag)
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{tag}: failure leaked a traceback")
    if result.stderr != message + "\n":
        raise AssertionError(f"{tag}: stderr mismatch: {result.stderr!r} != {message + chr(10)!r}")
    if not json_output:
        if result.stdout != "":
            raise AssertionError(f"{tag}: human failure wrote stdout: {result.stdout[:300]!r}")
        return None
    doc = parse_json_document(result.stdout)
    expected = _failure_document(tc, message, code=code)
    if doc != expected:
        raise AssertionError(f"{tag}: failure document mismatch: {doc!r} != {expected!r}")
    return doc


@case(
    "ATT-22-answer-document-validation",
    "malformed --answers JSON and wrong document types are rejected before any request",
    "ATT-22",
)
def att_22_answer_document_validation(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    bad_documents = [
        ("empty", ""),
        ("top-array", '["101"]'),
        ("top-empty-array", "[]"),
        ("top-string", '"o1"'),
        ("top-number", "101"),
        ("top-null", "null"),
        ("top-bool", "true"),
        ("empty-object", "{}"),
        ("unquoted-key", "{101: 1}"),
        ("number-value", '{"101": 2}'),
        ("null-value", '{"101": null}'),
        ("bool-value", '{"101": true}'),
        ("float-value", '{"101": 1.5}'),
        ("object-value", '{"101": {}}'),
        ("nested-list-value", '{"101": [["o1"]]}'),
        ("list-number-item", '{"101": ["o1", 2]}'),
        ("list-null-item", '{"101": ["o1", null]}'),
        ("trailing-comma", '{"101": "MALFORMED_SENTINEL",}'),
        ("single-quotes", "{'101': 'o1'}"),
        ("truncated", '{"101": '),
        ("duplicate-key", '{"101": "o1", "101": "MALFORMED_SENTINEL"}'),
        ("duplicate-escaped-key", '{"101": "o1", "\\u0031\\u00301": "MALFORMED_SENTINEL"}'),
        ("zero-key", '{"0": "o1"}'),
        ("leading-zero-key", '{"0101": "o1"}'),
        ("negative-key", '{"-1": "o1"}'),
        ("exponent-key", '{"1e3": "o1"}'),
        ("leading-space-key", '{" 101": "o1"}'),
        ("trailing-space-key", '{"101 ": "o1"}'),
        ("plus-key", '{"+101": "o1"}'),
        ("fullwidth-digit-key", '{"１０１": "o1"}'),
        ("empty-key", '{"": "o1"}'),
        ("too-large-key", '{"1000000000000000000": "o1"}'),
        ("too-long-key", '{"' + "1" * 5000 + '": "o1"}'),
    ]
    sentinel = "MALFORMED_SENTINEL"
    for name, text in bad_documents:
        result = tc.run(_answer_args(tc, text, yes=True, json_output=True, allow_real=True))
        tag = _assertion_label(tc, f"answers-doc-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"answers-doc-{name}", ANSWERS_MESSAGE, code="validation")
        if result.requests:
            raise AssertionError(f"{tag}: rejected document contacted the fixture")
        if sentinel in result.stdout or sentinel in result.stderr:
            raise AssertionError(f"{tag}: rejected answer text leaked into output")
        assert_no_secrets_in_result(result, secrets, tag)

    valid_documents = [
        ("max-key", '{"999999999999999999": "o1"}'),
        (
            "empty-strings-and-lists",
            json.dumps({"101": "", "102": [], "103": ["", "x"]}),
        ),
    ]
    for name, text in valid_documents:
        result = tc.run(
            _answer_args(
                tc, text, dry_run=True, json_output=True, allow_real=False
            )
        )
        tag = _assertion_label(tc, f"answers-doc-valid-{name}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        expected = {
            "mode": "learner",
            "operation": "answer",
            "course_id": 10,
            "quiz_id": 20,
            "dry_run": True,
            "options": {
                "answers": json.loads(text),
                "advance": False,
                "allow_unanswered": False,
            },
        }
        if data != expected:
            raise AssertionError(f"{tag}: dry-run document mismatch: {data!r} != {expected!r}")
        if result.stderr != "" or result.requests:
            raise AssertionError(f"{tag}: valid dry-run wrote stderr or contacted the fixture")
        assert_no_secrets_in_result(result, secrets, tag)
    return {"rejected": len(bad_documents), "accepted": len(valid_documents), "requests": 0}


@case(
    "ATT-22-next-unanswered-precheck",
    "next without --allow-unanswered prechecks unanswered questions before any save and allows them only with the flag",
    "ATT-22",
)
def att_22_next_unanswered_precheck(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    page1 = _Page(extra=LEARNER_BUTTONS + NEXT)
    page2 = _Page(page=2, sc=("o1",), extra="")
    _install_answer_routes(tc, page1, page2=page2)

    result = tc.run(
        _answer_args(tc, '{"101": "o2"}', next_page=True, yes=True, json_output=True)
    )
    tag = _assertion_label(tc, "answer-next-unanswered", ASSERT_PARITY)
    _assert_answer_error(tc, result, "answer-next-unanswered", REFUSE_LEARNER_UNANSWERED, code="refused")
    assert_requests(
        result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], tag, cookies=cookies
    )
    if page1.posts:
        raise AssertionError(f"{tag}: unanswered --next posted answers: {page1.posts!r}")
    _assert_cursor_unchanged(tc, path, baseline, tag)
    assert_no_secrets_in_result(result, secrets, tag)

    next_result = tc.run(write_argv(tc, "next", json_output=True))
    next_tag = _assertion_label(tc, "next-unanswered", ASSERT_PARITY)
    assert_learner_failure(
        tc, next_result, "next-unanswered", REFUSE_LEARNER_UNANSWERED, native_codes="refused"
    )
    assert_requests(
        next_result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], next_tag, cookies=cookies
    )
    if page1.posts:
        raise AssertionError(f"{next_tag}: unanswered next posted: {page1.posts!r}")
    _assert_cursor_unchanged(tc, path, baseline, next_tag)
    assert_no_secrets_in_result(next_result, secrets, next_tag)

    target_path = (
        PAGE_ROUTE
        + "?ou=10&isprv=&impcf=&pg=2&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
        + "&showIncorrectOnly=true&cft=&d2l_body_type=3&d2l_stateScopes="
        + ENCODED_SCOPES
        + "&d2l_stateGroups=&d2l_statePageId=4242&d2l_change=0"
    )
    allowed = tc.run(
        _answer_args(
            tc,
            '{"101": "o2"}',
            next_page=True,
            allow_unanswered=True,
            yes=True,
            json_output=True,
        )
    )
    allowed_tag = _assertion_label(tc, "answer-next-allow-unanswered", ASSERT_PARITY)
    allowed_data = parse_success(tc, allowed, allowed_tag)
    if allowed_data != _expected_page(page2) or len(page1.posts) != 1:
        raise AssertionError(
            f"{allowed_tag}: allowed --next mismatch: data={allowed_data!r}, posts={len(page1.posts)}"
        )
    assert_requests(
        allowed,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST_ROUTE),
            ("GET", target_path),
        ],
        allowed_tag,
        cookies=cookies,
    )
    state = _decrypt_cursor(tc, path)
    if (state.get("status"), state.get("operation"), state.get("page")) != ("active", None, 2):
        raise AssertionError(f"{allowed_tag}: allowed --next cursor mismatch: {state!r}")
    assert_no_secrets_in_result(allowed, secrets, allowed_tag)

    def restore(saved: dict[str, Any]) -> None:
        saved.clear()
        saved.update(copy.deepcopy(baseline))

    _rewrite_cursor(tc, path, restore)
    page1_next = _Page(extra=LEARNER_BUTTONS + NEXT)
    page2_next = _Page(page=2, sc=("o1",), extra="")
    _install_answer_routes(tc, page1_next, page2=page2_next)
    next_allowed = tc.run(write_argv(tc, "next", allow_unanswered=True, json_output=True))
    next_allowed_tag = _assertion_label(tc, "next-allow-unanswered", ASSERT_PARITY)
    next_data = parse_success(tc, next_allowed, next_allowed_tag)
    if next_data != _expected_page(page2_next):
        raise AssertionError(f"{next_allowed_tag}: allowed next data mismatch: {next_data!r}")
    assert_requests(
        next_allowed,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST_ROUTE),
            ("GET", target_path),
        ],
        next_allowed_tag,
        cookies=cookies,
    )
    state = _decrypt_cursor(tc, path)
    if (state.get("status"), state.get("operation"), state.get("page")) != ("active", None, 2):
        raise AssertionError(f"{next_allowed_tag}: allowed next cursor mismatch: {state!r}")
    assert_no_secrets_in_result(next_allowed, secrets, next_allowed_tag)
    return {"refusals": 2, "allowed": 2, "no_saves_on_refusal": True}


@case(
    "ATT-22-submit-non-last-page",
    "submit from a page with Next is refused before any finish or submission write",
    "ATT-22",
)
def att_22_submit_non_last_page(tc: Any) -> dict[str, Any]:
    page = body(
        submit_questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        ),
        extra=LEARNER_BUTTONS + NEXT,
    )
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit", json_output=True))
    label = "submit-non-last-page"
    tag = _assertion_label(tc, label, ASSERT_PARITY)
    assert_learner_failure(
        tc, result, label, REFUSE_LEARNER_NOT_LAST_PAGE, native_codes="refused"
    )
    assert_requests(
        result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], tag, cookies=cookies
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{tag}: non-last submit sent a non-GET request")
    _assert_cursor_unchanged(tc, path, baseline, tag)
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": 2, "posts": 0}


@case(
    "ATT-22-submit-unanswered-details",
    "submit with unanswered questions stops before the RPC and reports every page and number in form order",
    "ATT-22",
)
def att_22_submit_unanswered_details(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    unanswered = ((2, 103, 5), (1, 101, 1), (2, 102, 2))
    expected_list = [
        {"page": page_no, "question_id": qid, "number": number}
        for page_no, qid, number in unanswered
    ]
    expected_stderr = REFUSE_QUIZ_UNANSWERED + "".join(
        f" Question {number} (page {page_no}) is unanswered."
        for page_no, _qid, number in unanswered
    )
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(unanswered=unanswered),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit", json_output=True))
    label = "submit-unanswered"
    tag = _assertion_label(tc, label, ASSERT_PARITY)
    expect_exit(result, 1, tag)
    doc = parse_json_document(result.stdout)
    expected_doc = _failure_document(
        tc,
        REFUSE_QUIZ_UNANSWERED,
        code="refused",
        details={"unanswered": expected_list},
        reference_extra={"unanswered": expected_list},
    )
    if doc != expected_doc:
        raise AssertionError(f"{tag}: unanswered document mismatch: {doc!r} != {expected_doc!r}")
    if stderr_error_line(result) != expected_stderr:
        raise AssertionError(
            f"{tag}: stderr decision mismatch: {stderr_error_line(result)!r} != {expected_stderr!r}"
        )
    if result.stderr != expected_stderr + "\n":
        raise AssertionError(f"{tag}: stderr is not one exact decision line: {result.stderr!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
        ],
        tag,
        cookies=cookies,
    )
    _assert_cursor_unchanged(tc, path, baseline, tag)
    assert_no_secrets_in_result(result, secrets, tag)

    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(unanswered=unanswered, rldb_use=""),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    override = tc.run(write_argv(tc, "submit", allow_unanswered=True, json_output=True))
    override_label = "submit-unanswered-allowed"
    override_tag = _assertion_label(tc, override_label, ASSERT_PARITY)
    data = parse_success(tc, override, override_tag)
    if data != receipt_output():
        raise AssertionError(f"{override_tag}: receipt mismatch: {data!r}")
    assert_requests(
        override,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        override_tag,
        cookies=cookies,
    )
    fields = dict(parse_qsl(override.requests[4].body.decode("utf-8"), keep_blank_values=True))
    params = json.loads(fields["params"])
    if params["param5"] is not False:
        raise AssertionError(f"{override_tag}: allow-unanswered RPC param5 mismatch: {params!r}")
    state = _decrypt_cursor(tc, path)
    if (state.get("status"), state.get("operation")) != ("submitted", None):
        raise AssertionError(f"{override_tag}: cursor not submitted: {state!r}")
    assert_no_secrets_in_result(override, secrets, override_tag)
    return {"unanswered": len(unanswered), "refusal_requests": 4, "override_requests": 7}


@case(
    "ATT-22-answer-semantic-refusals",
    "unknown questions, choices, blank texts and unsupported questions are refused before the first save",
    "ATT-22",
)
def att_22_answer_semantic_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    variants: list[tuple[str, _Page | bytes, str, str]] = [
        ("not-on-page", _Page(), json.dumps({"999": "o1"}), REFUSE_LEARNER_NOT_ON_PAGE),
        ("not-a-choice-single", _Page(), json.dumps({"101": "o9"}), REFUSE_NOT_A_CHOICE),
        (
            "not-a-choice-multi",
            _Page(),
            json.dumps({"102": ["o11", "o99"]}),
            REFUSE_NOT_A_CHOICE,
        ),
        ("single-shape-list", _Page(), json.dumps({"101": ["o1"]}), REFUSE_ANSWER_SHAPE),
        ("multi-shape-string", _Page(), json.dumps({"102": "o11"}), REFUSE_ANSWER_SHAPE),
        (
            "multi-duplicate",
            _Page(),
            json.dumps({"102": ["o11", "o11"]}),
            REFUSE_ANSWER_SHAPE,
        ),
        ("blank-short", _Page(), json.dumps({"103": ["four"]}), REFUSE_ANSWER_SHAPE),
        (
            "blank-long-list",
            _Page(),
            json.dumps({"103": ["four", "six", "eight"]}),
            REFUSE_ANSWER_SHAPE,
        ),
        ("blank-newline", _Page(), json.dumps({"103": ["a\nb", "x"]}), REFUSE_BLANK_TEXT),
        ("blank-tab", _Page(), json.dumps({"103": ["a\tb", "x"]}), REFUSE_BLANK_TEXT),
        (
            "blank-nonprintable",
            _Page(),
            json.dumps({"103": ["a\u200bb", "x"]}),
            REFUSE_BLANK_TEXT,
        ),
        ("blank-too-long", _Page(), json.dumps({"103": ["x" * 1001, "y"]}), REFUSE_BLANK_TEXT),
    ]
    default_page = _Page()
    unsupported_content = default_page.content() + _learner_question(
        4, _radios(4, ["o1", "o2"]), prompt='Which? <img src="x.png">'
    )
    variants.append(
        (
            "unsupported-question",
            _page_body(unsupported_content),
            json.dumps({"101": "o2"}),
            REFUSE_LEARNER_UNSUPPORTED,
        )
    )
    unsupported_control_content = (
        _learner_question(
            1,
            '<select name="tAtom201_300"><option value="o1">Answer o1</option></select>',
        )
        + _learner_question(2, _checkboxes(2, ["o11", "o12", "o13"]))
        + _learner_question(
            3,
            _segment("Two plus two is")
            + _blank(3, "601")
            + _segment("and three plus three is")
            + _blank(3, "602"),
            prompt="",
        )
    )
    variants.append(
        (
            "unsupported-control",
            _page_body(unsupported_control_content),
            json.dumps({"101": "o1"}),
            REFUSE_LEARNER_UNSUPPORTED,
        )
    )
    for name, page_like, answers_text, message in variants:
        tag = _assertion_label(tc, f"semantic-{name}", ASSERT_PARITY)
        page_obj: _Page | None = page_like if isinstance(page_like, _Page) else None
        if page_obj is not None:
            _install_answer_routes(tc, page_obj)
        else:
            _raw_page_routes(tc, page_like)
        result = tc.run(_answer_args(tc, answers_text, yes=True, json_output=True))
        _assert_answer_error(tc, result, f"semantic-{name}", message, code="refused")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: semantic refusal sent a POST")
        if page_obj is not None and page_obj.posts:
            raise AssertionError(f"{tag}: semantic refusal posted answers: {page_obj.posts!r}")
        _assert_cursor_unchanged(tc, path, baseline, tag)
        assert_no_secrets_in_result(result, secrets, tag)
    return {"variants": [name for name, *_ in variants], "posts": 0}


@case(
    "ATT-22-page-change-target-refusal",
    "page changes whose browser target exceeds the GET limit are refused before any save",
    "ATT-22",
)
def att_22_page_change_target_refusal(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    page = _Page(
        sc=("o2",),
        ms=("o11",),
        fb=("four", "six"),
        saved=(True, True, True),
        extra=LEARNER_BUTTONS + NEXT,
    )
    many_scopes = {"1": [f"{index:02d}" + "a" * 62 for index in range(32)]}
    long_state = json.dumps([many_scopes, []], separators=(",", ":"))
    long_body = _page_body(
        page.content(),
        page=1,
        extra=LEARNER_BUTTONS + NEXT,
        state=long_state,
    )
    _raw_page_routes(tc, long_body)

    result = tc.run(
        _answer_args(
            tc,
            json.dumps({"101": "o1"}),
            next_page=True,
            allow_unanswered=True,
            yes=True,
            json_output=True,
        )
    )
    answer_tag = _assertion_label(tc, "page-change-target-answer-next", ASSERT_PARITY)
    _assert_answer_error(
        tc, result, "page-change-target-answer-next", REFUSE_LEARNER_FORM, code="refused"
    )
    assert_requests(
        result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], answer_tag, cookies=cookies
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{answer_tag}: overlong target refusal sent a POST")
    _assert_cursor_unchanged(tc, path, baseline, answer_tag)
    assert_no_secrets_in_result(result, secrets, answer_tag)

    next_result = tc.run(write_argv(tc, "next", allow_unanswered=True, json_output=True))
    next_tag = _assertion_label(tc, "page-change-target-next", ASSERT_PARITY)
    assert_learner_failure(
        tc, next_result, "page-change-target-next", REFUSE_LEARNER_FORM, native_codes="refused"
    )
    assert_requests(
        next_result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], next_tag, cookies=cookies
    )
    if any(request.method != "GET" for request in next_result.requests):
        raise AssertionError(f"{next_tag}: overlong target refusal sent a POST")
    _assert_cursor_unchanged(tc, path, baseline, next_tag)
    assert_no_secrets_in_result(next_result, secrets, next_tag)
    return {"refusals": 2}


@case(
    "ATT-22-form-and-script-refusals",
    "extra or impossible server form fields, page scripts and Next handlers are refused before any POST",
    "ATT-22",
)
def att_22_form_and_script_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    base_page = _Page()
    base = base_page.body()
    default_content = base_page.content()
    variants: dict[str, tuple[bytes, str, str]] = {
        "second-form": (base + b"<form></form>", NOT_CURRENT_MESSAGE, "validation"),
        "no-form": (
            base.replace(b"<form>", b"", 1).replace(b"</form>", b"", 1),
            NOT_CURRENT_MESSAGE,
            "validation",
        ),
        "duplicate-hidden": (
            _inject_form(base, '<input type="hidden" name="ou" value="10">'),
            NOT_CURRENT_MESSAGE,
            "validation",
        ),
        "duplicate-quiztabid": (
            _inject_form(base, '<input type="hidden" name="QuizTabId" value="">'),
            NOT_CURRENT_MESSAGE,
            "validation",
        ),
        "form-attr-control": (
            _replace_once(base, 'name="z_c" value=', 'name="z_c" form="other" value='),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "form-attr-outside": (
            _page_body(
                default_content,
                after='<input type="hidden" form="other" name="z_out" value="1">',
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "noscript-control": (
            _inject_form(
                base, '<noscript><input type="hidden" name="z_ns" value="1"></noscript>'
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "extra-text-outside": (
            _inject_form(base, '<input type="text" name="z_search" value="query">'),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "missing-quiztabid": (
            _replace_once(
                base,
                '<input type="hidden" name="QuizTabId" value="">',
                "",
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "appended-field-in-source": (
            _inject_form(base, '<input type="hidden" name="d2l_multiedit" value="">'),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "fetch-missing": (
            _page_body(default_content, fetch=None),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "fetch-true": (
            _page_body(default_content, fetch="true"),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "fetch-duplicate": (
            _page_body(
                default_content,
                after="<script>var quizAttemptSaveFetchEnabled = false;</script>",
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "page-id-missing": (
            _page_body(default_content, page_id=None),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "page-id-duplicate": (
            _page_body(
                default_content,
                after=(
                    '<script>D2L.Serialization.JsonDeserializerMin.Deserialize('
                    '["cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",999,1,[]])</script>'
                ),
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "state-invalid-shape": (
            _page_body(default_content, state='[{"1":["pagenum"]},["extra"]]'),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "state-duplicate-key": (
            _page_body(
                default_content, state='[{"1":["pagenum"],"1":["other"]},[]]'
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "state-invalid-scope": (
            _page_body(default_content, state='[{"bad-key":["pagenum"]},[]]'),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "state-too-many-scopes": (
            _page_body(
                default_content,
                state=(
                    '[{"s":['
                    + ",".join(f'"s{i}"' for i in range(33))
                    + "]},[]]"
                ),
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "control-map-duplicate-key": (
            _page_body(default_content, control_map=_control_map_json(duplicate_key=True)),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "control-map-invalid-entry": (
            _page_body(default_content, control_map=_control_map_json(bad_entry=True)),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "referrer-mismatch": (
            _replace_once(
                base,
                '<input type="hidden" name="d2l_referrer" value="SESSION_SENTINEL">',
                '<input type="hidden" name="d2l_referrer" value="OTHER_SENTINEL">',
            ),
            REFUSE_LEARNER_FORM,
            "refused",
        ),
        "protection-missing": (
            _page_body(default_content, protected=False),
            REFUSE_PAGE_PROTECTION,
            "refused",
        ),
    }
    for name, (page_body, message, code) in variants.items():
        _raw_page_routes(tc, page_body)
        result = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
        tag = _assertion_label(tc, f"form-refusal-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"form-refusal-{name}", message, code=code)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: refused page sent a non-GET request")
        _assert_cursor_unchanged(tc, path, baseline, tag)
        assert_no_secrets_in_result(result, secrets, tag)

    answered = _Page(
        sc=("o2",),
        ms=("o11",),
        fb=("four", "six"),
        saved=(True, True, True),
        extra=LEARNER_BUTTONS + NEXT,
    )
    answered_content = answered.content()
    script_variants = {
        "race-missing": _page_body(answered_content, extra=LEARNER_BUTTONS + NEXT, race=None),
        "race-duplicate": _page_body(
            answered_content,
            extra=LEARNER_BUTTONS + NEXT,
            after=(
                "<script>function GoNextPage(isFO, currPg, newPg, isPreviewFromQB) { "
                "const isForwardOnlyDialogRaceConditionFlagEnabled = 'False' === 'True'; }</script>"
            ),
        ),
        "next-handler-wrong-pages": _page_body(
            answered_content,
            extra=LEARNER_BUTTONS + NEXT,
            next_handler="GoNextPage(false, 1,3,0);;return false;",
        ),
        "next-handler-extra-code": _page_body(
            answered_content,
            extra=LEARNER_BUTTONS + NEXT,
            next_handler="GoNextPage(false, 1,2,0);;return false;steal();",
        ),
        "next-forward-only-mismatch": _page_body(
            answered_content,
            extra=LEARNER_BUTTONS + NEXT,
            next_handler="GoNextPage(true, 1,2,0);;return false;",
        ),
    }
    for name, page_body in script_variants.items():
        _raw_page_routes(tc, page_body)
        result = tc.run(write_argv(tc, "next", json_output=True))
        tag = _assertion_label(tc, f"script-refusal-{name}", ASSERT_PARITY)
        assert_learner_failure(
            tc, result, f"script-refusal-{name}", REFUSE_LEARNER_FORM, native_codes="refused"
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: refused Next handler sent a non-GET request")
        _assert_cursor_unchanged(tc, path, baseline, tag)
        assert_no_secrets_in_result(result, secrets, tag)
    return {"form_variants": len(variants), "script_variants": len(script_variants), "posts": 0}


@case(
    "ATT-22-error-envelopes-and-exit-codes",
    "human decision text, fixed JSON errors, no leaked server/answer text and exit codes match for success, failure and usage",
    "ATT-22",
)
def att_22_error_envelopes_and_exit_codes(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))
    sentinel = "SERVER_TEXT_SENTINEL_9f3c"
    malformed_sentinel = "MALFORMED_ENVELOPE_SENTINEL"

    bad_answers = f'{{"101": "{malformed_sentinel}",}}'
    for json_output in (True, False):
        result = tc.run(
            _answer_args(
                tc, bad_answers, yes=True, json_output=json_output, allow_real=True
            )
        )
        mode_label = f"malformed-answers-{'json' if json_output else 'human'}"
        _assert_error_mode(
            tc,
            result,
            "malformed-answers",
            ANSWERS_MESSAGE,
            code="validation",
            json_output=json_output,
        )
        if result.requests:
            raise AssertionError(f"{mode_label}: malformed answers contacted the fixture")
        if malformed_sentinel in result.stdout or malformed_sentinel in result.stderr:
            raise AssertionError(f"{mode_label}: malformed answers leaked their input")
        assert_no_secrets_in_result(result, secrets, mode_label)
    _assert_cursor_unchanged(tc, path, baseline, "malformed-answers")

    usage = tc.run(["student", "attempt", "answer", "0", "20", "--answers", '{"101": "o2"}'])
    usage_tag = _assertion_label(tc, "usage-exit-2", ASSERT_PARITY)
    expect_exit(usage, 2, usage_tag)
    if usage.stdout != "":
        raise AssertionError(f"{usage_tag}: usage wrote stdout: {usage.stdout[:300]!r}")
    if "Usage:" not in usage.stderr or USAGE_MESSAGE not in usage.stderr:
        raise AssertionError(f"{usage_tag}: usage stderr lacks sanitized message: {usage.stderr[:400]!r}")
    if "Traceback" in usage.stderr or usage.requests:
        raise AssertionError(f"{usage_tag}: usage leaked a traceback or contacted the fixture")

    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
            ("GET", PAGE_ROUTE): text_reply(
                f"<html><body>{sentinel}</body></html>",
                content_type="text/html; charset=utf-8",
            ),
        },
    )
    for json_output in (True, False):
        mode_label = f"fixed-page-error-{'json' if json_output else 'human'}"
        result = tc.run(
            _answer_args(
                tc, '{"101": "o2"}', yes=True, json_output=json_output, allow_real=True
            )
        )
        _assert_error_mode(
            tc,
            result,
            "fixed-page-error",
            NOT_CURRENT_MESSAGE,
            code="validation",
            json_output=json_output,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            _assertion_label(tc, mode_label, ASSERT_PARITY),
            cookies=cookies,
        )
        if sentinel in result.stdout or sentinel in result.stderr:
            raise AssertionError(f"{mode_label}: fixed page error echoed server text")
        assert_no_secrets_in_result(result, secrets, mode_label)
        _assert_cursor_unchanged(tc, path, baseline, mode_label)

    _install_answer_routes(tc, _Page())
    for json_output in (True, False):
        mode_label = f"live-semantic-{'json' if json_output else 'human'}"
        result = tc.run(
            _answer_args(
                tc, '{"101": "o9"}', yes=True, json_output=json_output, allow_real=True
            )
        )
        _assert_error_mode(
            tc,
            result,
            "live-semantic-refusal",
            REFUSE_NOT_A_CHOICE,
            code="refused",
            json_output=json_output,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            _assertion_label(tc, mode_label, ASSERT_PARITY),
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{mode_label}: live semantic refusal sent a POST")
        assert_no_secrets_in_result(result, secrets, mode_label)
        _assert_cursor_unchanged(tc, path, baseline, mode_label)

    dry_expected = {
        "mode": "learner",
        "operation": "answer",
        "course_id": 10,
        "quiz_id": 20,
        "dry_run": True,
        "options": {"answers": {"101": "o2"}, "advance": False, "allow_unanswered": False},
    }
    json_dry = tc.run(
        _answer_args(tc, '{"101": "o2"}', dry_run=True, json_output=True, allow_real=False)
    )
    json_tag = _assertion_label(tc, "dry-run-json-success", ASSERT_PARITY)
    json_data = parse_success(tc, json_dry, json_tag)
    if json_data != dry_expected or json_dry.stderr != "" or json_dry.requests:
        raise AssertionError(f"{json_tag}: dry-run success mismatch: {json_data!r}")
    human_dry = tc.run(
        _answer_args(tc, '{"101": "o2"}', dry_run=True, json_output=False, allow_real=False)
    )
    human_tag = _assertion_label(tc, "dry-run-human-success", ASSERT_PARITY)
    expect_exit(human_dry, 0, human_tag)
    if human_dry.stderr != "" or human_dry.requests:
        raise AssertionError(f"{human_tag}: dry-run human wrote stderr or contacted the fixture")
    human_data = parse_json_document(human_dry.stdout)
    if human_data != dry_expected:
        raise AssertionError(f"{human_tag}: dry-run human document mismatch: {human_data!r}")
    assert_no_secrets_in_result(json_dry, secrets, "dry-run-json-success")
    assert_no_secrets_in_result(human_dry, secrets, "dry-run-human-success")
    return {"malformed_modes": 2, "fixed_error_modes": 2, "refusal_modes": 2, "success_modes": 2, "usage": 2}
