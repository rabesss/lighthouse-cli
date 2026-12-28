"""Differential cases for browser-form and protocol safety (ATT-15)."""
from __future__ import annotations

import json
import re
from html import escape
from typing import Any

from auth_parity.harness import Reply, parse_json_document
from read_parity.support import ORIGIN, expect_exit
from write_parity.attempt_command_support import (
    ADVANCE_UNKNOWN_MESSAGE,
    AUTOSAVE_POST,
    CONFIRM_GET,
    FINISH_POST,
    FINISHED,
    LEARNER_BUTTONS,
    LISTING_GET,
    NEXT,
    NEXT_POST,
    PREVIOUS,
    PREVIOUS_POST,
    RECEIPT,
    RECEIPT_GET,
    REFUSE_LEARNER_FIRST_PAGE,
    REFUSE_LEARNER_LAST_PAGE,
    REFUSE_LEARNER_NOT_LAST_PAGE,
    REFUSE_LEARNER_UNANSWERED,
    REOPEN_MESSAGE,
    RPC_POST,
    SAVE_UNKNOWN_MESSAGE,
    SAVE_UNVERIFIED_MESSAGE,
    answer_argv,
    assert_form_headers,
    assert_learner_failure,
    assert_page_headers,
    assert_rpc_body,
    assert_save_fields,
    body,
    confirmation,
    finished_reply,
    goself,
    listing,
    page_output,
    question_data,
    questions,
    receipt_output,
    reload_reply,
    reply,
    saved_reply,
    start_active_attempt,
    status_argv,
    status_output,
    workflow_routes,
    write_argv,
)
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    POST_SUMMARY,
    QUIZ_DETAIL_PATH,
    QUIZ_SETTINGS,
    START_INNER,
    START_OUTER,
    START_PROCESS,
    SUMMARY_PATH,
    SUMMARY_ROUTE,
    TAB_ID,
    WHOAMI_PATH,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _multipart_fields,
    _page_route,
    _process_page,
    _start_routes,
    _summary_page,
    _timer_header,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_page import (
    PAGE_PATH,
    SUBMIT_UNVERIFIED_MESSAGE,
    _hidden_inputs,
    _learner_question,
    _radios,
    _start_cursor,
)
from write_parity.support import (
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

SAVE_PATH = "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"
AUTOSAVE_ROUTE = f"{SAVE_PATH}?d2l_body_type=3&ou=10&fromQB=0"
NOT_CURRENT_MESSAGE = (
    "Brightspace did not return a supported current page of this attempt. "
    "If the attempt changed elsewhere, run attempt start to continue it where Brightspace has it."
)
REFUSE_LEARNER_FORM = (
    "This quiz page is not one the CLI can send as a browser would, so nothing was sent. "
    "Answer it in Brightspace in a browser."
)
REFUSE_PAGE_PROTECTION = "Form protection could not be read from the quiz page. Nothing was sent."

SCOPES_RAW = '[{"3":["grid"],"1":["pagenum"],"10":["x"],"2":["lcs"],"Zeta":["z"],"Alpha":["a"]},[]]'
POSTED_SCOPES = '{"1":["pagenum"],"2":["lcs"],"3":["grid"],"10":["x"],"Zeta":["z"],"Alpha":["a"]}'
PAGE_ID_SCRIPT = (
    '<script>D2L.Serialization.JsonDeserializerMin.Deserialize('
    '["abababababababababababababababab",4242,1,[]])</script>'
)
FETCH_SCRIPT = "<script>var quizAttemptSaveFetchEnabled = false;</script>"
BENIGN_SCRIPT = "<script>fetch('/d2l/protocol-never-run');window.__protocolScriptRan=true;</script>"
BOOTSTRAP = (
    '<script>const graph={"1":'
    + json.dumps(
        json.dumps(
            {
                "_type": "func",
                "N": "D2L.LP.Web.Authentication.Xsrf.Init",
                "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
            }
        )
    )
    + "};</script>"
)

CM0: dict[str, Any] = {}
for _key, _control in (
    ("10", "z_ten"),
    ("2", "z_two"),
    ("7", "z_seven"),
    ("Zeta", "z_zeta"),
    ("hd_savedquestions", "z_c"),
    ("hdn_resp_101", "z_r101"),
    ("Alpha", "z_alpha"),
    ("3", "z_three"),
):
    CM0[_key] = [_control, "Hidden", [], {}, 0, 1]
CM1: dict[str, Any] = {
    "10": {
        "beta": ["z_g10_beta", "Button", [], {}, 0, 0],
        "2": ["z_g10_2", "Button", [], {}, 0, 0],
        "alpha": ["z_g10_alpha", "Button", [], {}, 0, 0],
    },
    "ZetaGroup": {
        "gamma": ["z_gz_gamma", "Button", [], {}, 0, 0],
        "1": ["z_gz_1", "Button", [], {}, 0, 0],
    },
    "2": {"delta": ["z_g2_delta", "Button", [], {}, 0, 0]},
    "AlphaGroup": {"beta": ["z_ga_beta", "Button", [], {}, 0, 0]},
}
CONTROL_MAP = json.dumps([CM0, CM1], separators=(",", ":"))
CONTROL_MAP_PREV = (
    '{"ID":{"2":"z_two","3":"z_three","7":"z_seven","10":"z_ten","Zeta":"z_zeta",'
    '"hd_savedquestions":"z_c","hdn_resp_101":"z_r101","Alpha":"z_alpha"},"SID":{'
    '"2":{"delta":"z_g2_delta"},'
    '"10":{"2":"z_g10_2","beta":"z_g10_beta","alpha":"z_g10_alpha"},'
    '"ZetaGroup":{"1":"z_gz_1","gamma":"z_gz_gamma"},'
    '"AlphaGroup":{"beta":"z_ga_beta"}}}'
)


def _radio_row(value: str, checked: bool) -> str:
    return (
        f'<tr><td><input type="radio" name="tAtom201_300" id="tAtom201_300_{value}_id" '
        f'value="{value}"{" checked" if checked else ""}></td>'
        f'<td><d2l-html-block html="&lt;p&gt;Answer {value}&lt;/p&gt;"></d2l-html-block></td></tr>'
    )


def _protocol_page(
    *,
    selected: str | None = None,
    saved: bool = False,
    state_raw: str = SCOPES_RAW,
    control_map_raw: str = CONTROL_MAP,
    referrer: str = "SESSION_SENTINEL",
    tab_id_hidden: bool = True,
    page_id_scripts: tuple[str, ...] = (PAGE_ID_SCRIPT,),
    fetch_scripts: tuple[str, ...] = (FETCH_SCRIPT,),
    extra_scripts: tuple[str, ...] = (BENIGN_SCRIPT,),
    protected: bool = True,
    extra_before_content: str = "",
    extra_after_content: str = "",
    extra_outside_form: str = "",
) -> bytes:
    options = (
        "<table>"
        + _radio_row("o1", selected == "o1")
        + '<tr><td><input type="hidden" name="z_mid" value="mid"></td></tr>'
        + _radio_row("o2", selected == "o2")
        + "</table>"
    )
    content = _learner_question(
        1, options, saved="True" if saved else "False", page=1
    )
    head = [
        ("d2l_state", state_raw),
        ("d2l_controlMap", control_map_raw),
        ("d2l_referrer", referrer),
        ("ou", "10"),
        ("qi", "20"),
        ("ai", "30"),
        ("pg", "1"),
        ("isprv", ""),
        ("drc", ""),
        ("impcf", ""),
        ("cft", ""),
        ("isFinalAutoSave", "false"),
        ("useNewFinalAutoSave", "true"),
        ("z_c", "1" if saved else "0"),
        ("z_extra_hidden", 'a&b "q"'),
    ]
    tail = [
        ("z_d", "4"),
        ("timeLimitFromQuiz", "30"),
        ("z_r101", "1" if saved else "0"),
        ("d2l_controlMapPrev", ""),
        ("d2l_action", ""),
        ("d2l_actionparam", ""),
        ("d2l_hitCode", ""),
        ("d2l_rf", ""),
    ]
    form_parts = [
        _hidden_inputs(head),
        '<input type="hidden" name="z_disabled" value="skip" disabled>',
        '<input type="hidden" value="unnamed">',
        extra_before_content,
        content,
        extra_after_content,
        _hidden_inputs(tail),
    ]
    if tab_id_hidden:
        form_parts.append(_hidden_inputs([("QuizTabId", "")]))
    form_parts.extend(
        [
            '<input type="text" name="z_disabled_text" value="skip" disabled>',
            '<button type="button" class="d2l-button d2l-hidden">Save All Responses</button>',
            '<button type="button" primary="" class="d2l-button">Submit Quiz</button>',
            '<button type="button" name="btn_named" value="ignored" id="z_helper">Helper</button>',
            '<input type="reset" name="reset_named" value="Reset">',
            '<input type="submit" name="submit_named" value="Send">',
        ]
    )
    scripts = "".join(page_id_scripts) + "".join(fetch_scripts) + "".join(extra_scripts)
    body = (
        "<form>" + "".join(form_parts) + "</form>" + scripts
        + extra_outside_form
        + (BOOTSTRAP if protected else "")
    )
    return body.encode()


def _saved_reply(saved: str, unsaved: str = "") -> bytes:
    lines = "".join(
        f"\r\n\t\t{call};"
        for call in (
            f"parent.infoFrame.UpdateSaved('{saved}','{unsaved}')",
            f"parent.pageFrame.UpdateSaved('{saved}','{unsaved}', '','true')",
        )
    )
    return (
        "<html><head><script>function d2l_Onload() {\r\n"
        "\tD2L.WebComponentsReady.then(function() {\r\n"
        "\t\tUI.OnPageLoad().Trigger();" + lines
        + "\r\n\t});\r\n}</script></head>"
        '<body onload="d2l_Onload();"></body></html>'
    ).encode()


class _ProtocolPageState:
    def __init__(self) -> None:
        self.selected: str | None = None
        self.saved = False
        self.posts: list[list[tuple[str, str]]] = []

    def body(self) -> bytes:
        return _protocol_page(selected=self.selected, saved=self.saved)

    def handle_save(self, request: Any) -> Reply:
        fields = _multipart_fields(request)
        self.posts.append(fields)
        values = dict(fields)
        if values.get("d2l_actionparam") != "3,1,201,300,1":
            return text_reply("unexpected action", status=500)
        choice = values.get("tAtom201_300")
        if choice not in ("o1", "o2"):
            return text_reply("missing choice", status=500)
        self.selected = choice
        self.saved = True
        return text_reply(
            _saved_reply("101").decode("utf-8"),
            content_type="text/html; charset=utf-8",
        )


def _answer_args(tc: Any, answers: str) -> list[str]:
    argv = ["student", "attempt", "answer", "10", "20", "--answers", answers, "--yes", "--json"]
    if tc.is_native:
        argv.append("--allow-real-graded-attempt")
    return argv


def _install_protocol_routes(tc: Any, page: _ProtocolPageState) -> None:
    def page_route(_request: Any) -> Reply:
        return text_reply(page.body().decode("utf-8"), content_type="text/html; charset=utf-8")

    install_routes(
        tc,
        {
            ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
            ("GET", PAGE_PATH): page_route,
            ("POST", SAVE_PATH): page.handle_save,
        },
    )


def _expected_post_fields(*, saved: bool) -> list[tuple[str, str]]:
    return [
        ("d2l_state", SCOPES_RAW),
        ("d2l_controlMap", CONTROL_MAP),
        ("d2l_referrer", "SESSION_SENTINEL"),
        ("ou", "10"),
        ("qi", "20"),
        ("ai", "30"),
        ("pg", "1"),
        ("isprv", ""),
        ("drc", ""),
        ("impcf", ""),
        ("cft", ""),
        ("isFinalAutoSave", "false"),
        ("useNewFinalAutoSave", "true"),
        ("z_c", "1" if saved else "0"),
        ("z_extra_hidden", 'a&b "q"'),
        ("z_mid", "mid"),
        ("tAtom201_300", "o2"),
        ("z_d", "4"),
        ("timeLimitFromQuiz", "30"),
        ("z_r101", "1" if saved else "0"),
        ("d2l_controlMapPrev", CONTROL_MAP_PREV),
        ("d2l_action", "Update"),
        ("d2l_actionparam", "3,1,201,300,1"),
        ("d2l_hitCode", "HIT"),
        ("d2l_rf", ""),
        ("QuizTabId", TAB_ID),
        ("d2l_multiedit", '{"Controls":[]}'),
        ("d2l_stateScopes", POSTED_SCOPES),
        ("d2l_stateGroups", ""),
        ("d2l_statePageId", "4242"),
    ]


@case(
    "ATT-15-attempt-form-document-and-key-order",
    "attempt answer posts the page's one form with JavaScript key order, document control order and appended fields",
    "ATT-15",
)
def att_15_attempt_form_document_and_key_order(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)
    page = _ProtocolPageState()
    _install_protocol_routes(tc, page)
    result = tc.run(_answer_args(tc, '{"101": "o2"}'))
    tag = _assertion_label(tc, "form-document-order", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
    if data.get("page") != 1 or data.get("attempt_id") != 30:
        raise AssertionError(f"{tag}: unexpected page identity: {data!r}")
    questions = data.get("questions")
    if not isinstance(questions, list) or len(questions) != 1:
        raise AssertionError(f"{tag}: unexpected questions: {questions!r}")
    question = questions[0]
    if (
        question.get("question_id") != 101
        or question.get("selected_choice_ids") != ["o2"]
        or question.get("saved") is not True
    ):
        raise AssertionError(f"{tag}: unexpected question readback: {question!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        tag,
        cookies=cookies,
    )
    if len(page.posts) != 1:
        raise AssertionError(f"{tag}: expected one autosave POST, got {len(page.posts)}")
    fields = page.posts[0]
    normalized: list[tuple[str, str]] = []
    hit_codes: list[str] = []
    for key, value in fields:
        if key == "d2l_hitCode":
            if not (
                value.startswith("1234567890")
                and value.endswith("2")
                and value[10:-1].isdigit()
            ):
                raise AssertionError(f"{tag}: unexpected hit code shape: {value!r}")
            hit_codes.append(value)
            value = "HIT"
        normalized.append((key, value))
    if normalized != _expected_post_fields(saved=False):
        raise AssertionError(
            f"{tag}: posted form mismatch: {normalized!r} != {_expected_post_fields(saved=False)!r}"
        )
    post = result.requests[2]
    expected_headers = {
        "origin": ORIGIN,
        "referer": ORIGIN + _page_route(1, 30),
        "upgrade-insecure-requests": "1",
        "cache-control": "max-age=0",
    }
    for name, wanted in expected_headers.items():
        if post.headers.get(name) != wanted:
            raise AssertionError(
                f"{tag}: POST header {name!r} mismatch: {post.headers.get(name)!r} != {wanted!r}"
            )
    if post.headers.get("x-csrf-token"):
        raise AssertionError(f"{tag}: POST unexpectedly carried X-Csrf-Token")
    readback = result.requests[3]
    if readback.headers.get("cache-control") != "max-age=0":
        raise AssertionError(f"{tag}: readback GET lacks Cache-Control max-age=0")
    if readback.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{tag}: readback GET lacks Upgrade-Insecure-Requests")
    if readback.headers.get("referer") != ORIGIN + _attempt_frame_route(1, 30):
        raise AssertionError(f"{tag}: readback GET Referer mismatch: {readback.headers.get('referer')!r}")
    state = _decrypt_cursor(tc, path)
    if state != baseline:
        raise AssertionError(f"{tag}: answer save changed the cursor: {state!r} != {baseline!r}")
    assert_no_secrets_in_result(result, secrets, tag)
    return {
        "field_count": len(fields),
        "hit_code": hit_codes[0] if hit_codes else "",
        "orders": {
            "stateScopes": POSTED_SCOPES,
            "controlMapPrev": CONTROL_MAP_PREV,
        },
        "posts": len(page.posts),
        "script_requests": 0,
    }


def _assert_protocol_error(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    code: str,
) -> None:
    tag = _assertion_label(tc, label, ASSERT_PARITY)
    expect_exit(result, 1, tag)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        expected = {"ok": False, "error": {"code": code, "message": message}}
        if doc != expected:
            raise AssertionError(f"{tag}: native error mismatch: {doc!r} != {expected!r}")
    else:
        expected = {"mode": "learner", "course_id": 10, "quiz_id": 20, "error": message}
        if doc != expected:
            raise AssertionError(f"{tag}: reference error mismatch: {doc!r} != {expected!r}")
    if stderr_error_line(result) != message:
        raise AssertionError(f"{tag}: stderr mismatch: {stderr_error_line(result)!r} != {message!r}")


def _replace_once(body: bytes, old: str, new: str, label: str) -> bytes:
    old_bytes = old.encode("utf-8")
    if body.count(old_bytes) != 1:
        raise AssertionError(f"fixture {label}: expected one {old!r}, found {body.count(old_bytes)}")
    return body.replace(old_bytes, new.encode("utf-8"), 1)


@case(
    "ATT-15-attempt-form-document-refusals",
    "attempt answer refuses second forms, added controls, duplicate fields and malformed script state before any POST",
    "ATT-15",
)
def att_15_attempt_form_document_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)
    variants: dict[str, tuple[bytes, str, str]] = {}

    base = _protocol_page()
    variants["second-form"] = (
        base + b"<form></form>",
        NOT_CURRENT_MESSAGE,
        "validation",
    )
    variants["no-form"] = (
        base.replace(b"<form>", b"", 1).replace(b"</form>", b"", 1),
        NOT_CURRENT_MESSAGE,
        "validation",
    )
    variants["duplicate-hidden"] = (
        _replace_once(
            base,
            '<input type="hidden" name="z_mid" value="mid">',
            '<input type="hidden" name="z_mid" value="mid">'
            '<input type="hidden" name="z_mid" value="again">',
            "duplicate-hidden",
        ),
        NOT_CURRENT_MESSAGE,
        "validation",
    )
    variants["duplicate-quiztabid"] = (
        _protocol_page(extra_after_content=_hidden_inputs([("QuizTabId", TAB_ID)])),
        NOT_CURRENT_MESSAGE,
        "validation",
    )
    variants["form-attr-control"] = (
        _replace_once(
            base,
            'name="z_mid" value="mid"',
            'name="z_mid" value="mid" form="other"',
            "form-attr-control",
        ),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["form-attr-outside"] = (
        _protocol_page(
            extra_outside_form='<input type="hidden" form="other" name="z_out" value="1">'
        ),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["noscript-control"] = (
        _protocol_page(
            extra_after_content='<noscript><input type="hidden" name="z_ns" value="1"></noscript>'
        ),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["extra-text-outside"] = (
        _protocol_page(
            extra_after_content='<input type="text" name="z_search" value="query">'
        ),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["missing-quiztabid"] = (
        _protocol_page(tab_id_hidden=False),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["appended-field-in-source"] = (
        _protocol_page(
            extra_after_content='<input type="hidden" name="d2l_multiedit" value="">'
        ),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["fetch-missing"] = (
        _protocol_page(fetch_scripts=()),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["fetch-duplicate"] = (
        _protocol_page(fetch_scripts=(FETCH_SCRIPT, FETCH_SCRIPT)),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    second_page_id = (
        '<script>D2L.Serialization.JsonDeserializerMin.Deserialize('
        '["cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",999,1,[]])</script>'
    )
    variants["page-id-missing"] = (
        _protocol_page(page_id_scripts=()),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["page-id-duplicate"] = (
        _protocol_page(page_id_scripts=(PAGE_ID_SCRIPT, second_page_id)),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["state-invalid-shape"] = (
        _protocol_page(state_raw='[{"1":["pagenum"]},["extra"]]'),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["state-duplicate-key"] = (
        _protocol_page(state_raw='[{"1":["pagenum"],"1":["other"]},[]]'),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["state-invalid-scope"] = (
        _protocol_page(state_raw='[{"bad-key":["pagenum"]},[]]'),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    too_many = ",".join(f'"s{i}"' for i in range(33))
    variants["state-too-many-scopes"] = (
        _protocol_page(state_raw=f'[{{"s":[{too_many}]}},[]]'),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    duplicate_map = CONTROL_MAP.replace(
        '"hdn_resp_101":["z_r101","Hidden",[],{},0,1]',
        '"hdn_resp_101":["z_r101","Hidden",[],{},0,1],'
        '"hdn_resp_101":["z_r101","Hidden",[],{},0,1]',
        1,
    )
    if duplicate_map == CONTROL_MAP:
        raise AssertionError("fixture duplicate-map: control map did not contain expected entry")
    variants["control-map-duplicate-key"] = (
        _protocol_page(control_map_raw=duplicate_map),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    bad_map = CONTROL_MAP.replace(
        '"10":["z_ten","Hidden",[],{},0,1]',
        '"10":["bad-name","Hidden",[],{},0,1]',
        1,
    )
    if bad_map == CONTROL_MAP:
        raise AssertionError("fixture bad-map: control map did not contain expected entry")
    variants["control-map-invalid-entry"] = (
        _protocol_page(control_map_raw=bad_map),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["referrer-mismatch"] = (
        _protocol_page(referrer="OTHER_SENTINEL"),
        REFUSE_LEARNER_FORM,
        "refused",
    )
    variants["protection-missing"] = (
        _protocol_page(protected=False),
        REFUSE_PAGE_PROTECTION,
        "refused",
    )

    outcomes: list[str] = []
    for name, (body, message, code) in variants.items():
        install_routes(
            tc,
            {
                ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
                ("GET", PAGE_PATH): text_reply(
                    body.decode("utf-8"), content_type="text/html; charset=utf-8"
                ),
            },
        )
        result = tc.run(_answer_args(tc, '{"101": "o2"}'))
        _assert_protocol_error(tc, result, f"form-refusal-{name}", message, code=code)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            _assertion_label(tc, f"form-refusal-{name}-requests", ASSERT_PARITY),
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"form-refusal-{name}: refusal sent a non-GET request")
        if _decrypt_cursor(tc, path) != baseline:
            raise AssertionError(f"form-refusal-{name}: refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, f"form-refusal-{name}")
        outcomes.append(name)
    return {"variants": outcomes, "posts": 0}


@case(
    "ATT-15-attempt-start-summary-form-and-process-tab",
    "attempt start posts the summary form in document order and carries the rendered process tab id into later forms",
    "ATT-15",
)
def att_15_attempt_start_summary_form_and_process_tab(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    tab = "98765432109876543210"
    summary_extra = _hidden_inputs(
        [
            ("z_summary_mid", 'left&right "quoted" <tag>'),
            ("z_summary_last", "tail-value"),
        ]
    )
    summary = _summary_page(extra=summary_extra)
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
        _process_page(attempt_id=30, page=1, tab_id=tab).decode(),
        content_type="text/html; charset=utf-8",
    )
    frame = _attempt_frame_route(1, 30)
    timer = _timer_route(30)
    page_path = _page_route(1, 30)
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(page_path, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        _timer_header(attempt_id=30).decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", PAGE_PATH)] = text_reply(
        _protocol_page().decode(), content_type="text/html; charset=utf-8"
    )
    install_routes(tc, routes)

    tag = _assertion_label(tc, "start-form", ASSERT_PARITY)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    data = parse_success(tc, result, tag)
    if (
        result.stderr != ""
        or data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not False
    ):
        raise AssertionError(f"{tag}: unexpected start result: {data!r} / {result.stderr[:300]!r}")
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
            ("GET", frame),
            ("GET", timer),
            ("GET", page_path),
        ],
        tag,
        cookies=cookies,
    )
    post = result.requests[3]
    assert_form_headers(post, tag, referer=SUMMARY_PATH)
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
        "z_summary_mid",
        "z_summary_last",
        "d2l_multiedit",
        "d2l_stateScopes",
        "d2l_stateGroups",
        "d2l_statePageId",
    ]
    if [name for name, _ in fields] != expected_names:
        raise AssertionError(
            f"{tag}: summary POST field order mismatch: {[name for name, _ in fields]!r}"
        )
    values = dict(fields)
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
        "z_summary_mid": 'left&right "quoted" <tag>',
        "z_summary_last": "tail-value",
        "d2l_multiedit": '{"Controls":[]}',
        "d2l_stateScopes": '{"1":["pagenum"]}',
        "d2l_stateGroups": "",
        "d2l_statePageId": "77",
    }
    for key, wanted in expected_values.items():
        if values.get(key) != wanted:
            raise AssertionError(f"{tag}: summary field {key!r}: {values.get(key)!r} != {wanted!r}")
    hit = values.get("d2l_hitCode", "")
    if not (hit.startswith("1234567890") and hit.endswith("2") and hit[10:-1].isdigit()):
        raise AssertionError(f"{tag}: unexpected summary hit code: {hit!r}")

    page_reads = [
        (4, SUMMARY_PATH, True, "outer-start"),
        (5, START_OUTER, False, "inner-start"),
        (6, START_INNER, False, "process"),
        (7, START_INNER, False, "attempt-frame"),
        (8, frame, False, "timer"),
        (9, frame, False, "page"),
    ]
    for index, referer, reload, label in page_reads:
        assert_page_headers(
            result.requests[index], f"{tag}-{label}", referer=referer, reload=reload
        )
    cursor_path = tc.config / "learner-10-20.json"
    state_after_start = _decrypt_cursor(tc, cursor_path)

    page_state = _ProtocolPageState()
    _install_protocol_routes(tc, page_state)
    answer = tc.run(_answer_args(tc, '{"101": "o2"}'))
    answer_tag = _assertion_label(tc, "start-tab-answer", ASSERT_PARITY)
    parse_success(tc, answer, answer_tag)
    if len(page_state.posts) != 1:
        raise AssertionError(f"{answer_tag}: expected one autosave POST, got {len(page_state.posts)}")
    posted = dict(page_state.posts[0])
    if posted.get("QuizTabId") != tab:
        raise AssertionError(f"{answer_tag}: QuizTabId mismatch: {posted.get('QuizTabId')!r} != {tab!r}")
    assert_requests(
        answer,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", page_path),
        ],
        answer_tag,
        cookies=cookies,
    )
    if _decrypt_cursor(tc, cursor_path) != state_after_start:
        raise AssertionError(f"{answer_tag}: answer save changed the start cursor")
    assert_no_secrets_in_result(result, secrets, tag)
    assert_no_secrets_in_result(answer, secrets, answer_tag)
    return {"members": len(expected_names), "tab_id": tab, "process_requests": 1}


def _benign_page(body_bytes: bytes) -> bytes:
    return body_bytes + BENIGN_SCRIPT.encode()


@case(
    "ATT-15-attempt-next-and-previous-forms",
    "attempt next and previous post the page's form once and follow the target from the previous page's own URL",
    "ATT-15",
)
def att_15_attempt_next_and_previous_forms(tc: Any) -> dict[str, Any]:
    page1 = _benign_page(
        body(
            questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
            extra=LEARNER_BUTTONS + NEXT,
        )
    )
    page2 = _benign_page(
        body(
            questions(page=2, fb=("four", "six"), saved=("False", "False", "True"), only="3"),
            page=2,
            extra=LEARNER_BUTTONS + NEXT + PREVIOUS,
            flags={101: "1", 102: "1"},
        )
    )
    cookies, secrets = start_active_attempt(tc, page1)
    next_tag = _assertion_label(tc, "next-form", ASSERT_PARITY)
    page1_path = _page_route(1, 30)
    frame1 = _attempt_frame_route(1, 30)
    workflow_routes(tc, pages=[page1, page2], posts=[reload_reply(2)])
    result = tc.run(write_argv(tc, "next"))
    data = parse_success(tc, result, next_tag)
    expected = page_output(
        [question_data(103, blanks=("four", "six"), saved=True)],
        page=2,
        has_next=True,
        has_previous=True,
    )
    if data != expected or result.stderr != "":
        raise AssertionError(f"{next_tag}: next output mismatch: {data!r} / {result.stderr[:300]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page1_path),
            ("POST", NEXT_POST),
            ("GET", goself(2, "0")),
        ],
        next_tag,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{next_tag}-read", referer=frame1, reload=True)
    assert_save_fields(
        result.requests[2],
        f"{next_tag}-post",
        actionparam="2,2,1",
        values={"tAtom201_300": "o2", "tAtom202_300_o11": "1", "tAtom202_300_o13": "1"},
        absent=("tAtom202_300_o12",),
        referer=page1_path,
        flags={"z_c": "2", "z_r101": "1", "z_r102": "1", "z_r103": "0", "z_r104": "0"},
    )
    assert_page_headers(
        result.requests[3], f"{next_tag}-target", referer=page1_path, reload=False
    )

    page1_after = _benign_page(
        body(
            questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
            extra=LEARNER_BUTTONS + NEXT,
        )
    )
    previous_tag = _assertion_label(tc, "previous-form", ASSERT_PARITY)
    page2_path = goself(2, "0")
    workflow_routes(tc, pages=[page2, page1_after], posts=[reload_reply(1)])
    back = tc.run(write_argv(tc, "previous"))
    back_data = parse_success(tc, back, previous_tag)
    expected_back = page_output(
        [
            question_data(101, selected=("o2",), saved=True),
            question_data(102, selected=("o11", "o13"), saved=True),
        ],
        page=1,
        has_next=True,
        has_previous=False,
    )
    if back_data != expected_back or back.stderr != "":
        raise AssertionError(
            f"{previous_tag}: previous output mismatch: {back_data!r} / {back.stderr[:300]!r}"
        )
    assert_requests(
        back,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", PREVIOUS_POST),
            ("GET", goself(1, "1")),
        ],
        previous_tag,
        cookies=cookies,
    )
    assert_page_headers(
        back.requests[1], f"{previous_tag}-read", referer=page1_path, reload=True
    )
    assert_save_fields(
        back.requests[2],
        f"{previous_tag}-post",
        actionparam="2,1,2",
        values={"tAtom203_300_601": "four", "tAtom203_300_602": "six"},
        referer=page2_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    assert_page_headers(
        back.requests[3],
        f"{previous_tag}-target",
        referer=page2_path,
        reload=False,
    )
    assert_no_secrets_in_result(result, secrets, next_tag)
    assert_no_secrets_in_result(back, secrets, previous_tag)
    return {
        "posts": 2,
        "next_target": goself(2, "0"),
        "previous_target": goself(1, "1"),
        "script_requests": 0,
    }


@case(
    "ATT-15-attempt-forward-only-next-race",
    "attempt next follows the server race flag for forward-only GoNextPage queries on first and later pages",
    "ATT-15",
)
def att_15_attempt_forward_only_next_race(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc, forward_only=True)
    page_path = _page_route(1, 30)
    page1 = _benign_page(
        body(
            questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
            extra=LEARNER_BUTTONS + NEXT,
            next_handler="GoNextPage(true, 1,2,0);;return false;",
            race="False",
        )
    )
    page2 = _benign_page(
        body(
            questions(page=2, fb=("four", "six"), saved=("False", "False", "True"), only="3"),
            page=2,
            extra=LEARNER_BUTTONS + NEXT,
            flags={101: "1", 102: "1"},
            next_handler="GoNextPage(true, 2,3,0);;return false;",
            race="True",
        )
    )
    page3 = _benign_page(
        body(
            questions(page=3, fb=("four", "six"), saved=("False", "False", "True"), only="3"),
            page=3,
            extra=LEARNER_BUTTONS + PREVIOUS,
            flags={101: "1", 102: "1"},
        )
    )
    tag1 = _assertion_label(tc, "forward-only-no-race", ASSERT_PARITY)
    workflow_routes(tc, pages=[page1, page2], posts=[reload_reply(2)])
    first = tc.run(write_argv(tc, "next"))
    data1 = parse_success(tc, first, tag1)
    expected2 = page_output(
        [question_data(103, blanks=("four", "six"), saved=True)],
        page=2,
        has_next=True,
        has_previous=False,
    )
    if data1 != expected2 or first.stderr != "":
        raise AssertionError(f"{tag1}: output mismatch: {data1!r} / {first.stderr[:300]!r}")
    undefined_post = (
        SAVE_PATH + "?cfql=0&fromQB=undefined&d2l_body_type=3&ou=10"
    )
    assert_requests(
        first,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", undefined_post),
            ("GET", goself(2, "0")),
        ],
        tag1,
        cookies=cookies,
    )
    assert_page_headers(first.requests[1], f"{tag1}-read", referer=_attempt_frame_route(1, 30), reload=True)
    assert_save_fields(
        first.requests[2],
        f"{tag1}-post",
        actionparam="2,2,1",
        values={"tAtom201_300": "o2", "tAtom202_300_o11": "1", "tAtom202_300_o13": "1"},
        absent=("tAtom201_300_o1", "tAtom202_300_o12"),
        referer=page_path,
        flags={"z_c": "2", "z_r101": "1", "z_r102": "1", "z_r103": "0", "z_r104": "0"},
    )
    assert_page_headers(first.requests[3], f"{tag1}-target", referer=page_path, reload=False)

    tag2 = _assertion_label(tc, "forward-only-race", ASSERT_PARITY)
    workflow_routes(tc, pages=[page2, page3], posts=[reload_reply(3)])
    second = tc.run(write_argv(tc, "next"))
    data2 = parse_success(tc, second, tag2)
    expected3 = page_output(
        [question_data(103, blanks=("four", "six"), saved=True)],
        page=3,
        has_next=False,
        has_previous=True,
    )
    if data2 != expected3 or second.stderr != "":
        raise AssertionError(f"{tag2}: output mismatch: {data2!r} / {second.stderr[:300]!r}")
    page2_path = goself(2, "0")
    assert_requests(
        second,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", SAVE_PATH + "?cfql=0&fromQB=0&isFONav=1&d2l_body_type=3&ou=10"),
            ("GET", goself(3, "1")),
        ],
        tag2,
        cookies=cookies,
    )
    assert_page_headers(second.requests[1], f"{tag2}-read", referer=page_path, reload=True)
    assert_save_fields(
        second.requests[2],
        f"{tag2}-post",
        actionparam="2,3,2",
        values={"tAtom203_300_601": "four", "tAtom203_300_602": "six"},
        referer=page2_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    assert_page_headers(second.requests[3], f"{tag2}-target", referer=page2_path, reload=False)
    if _decrypt_cursor(tc, cursor_path).get("page") != 3:
        raise AssertionError(f"{tag2}: cursor did not advance to page 3")
    assert_no_secrets_in_result(first, secrets, tag1)
    assert_no_secrets_in_result(second, secrets, tag2)
    return {
        "race_false_post": undefined_post,
        "race_true_post": SAVE_PATH + "?cfql=0&fromQB=0&isFONav=1&d2l_body_type=3&ou=10",
        "page": 3,
    }


@case(
    "ATT-15-attempt-navigation-refusals",
    "attempt navigation refuses malformed button scripts, missing page state and invalid moves before any POST",
    "ATT-15",
)
def att_15_attempt_navigation_refusals(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, cursor_path)
    page_path = _page_route(1, 30)
    answered = body(
        questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
    )
    duplicate_race = answered + (
        b"<script>function GoNextPage(isFO, currPg, newPg, isPreviewFromQB) {\r\n"
        b"\tconst isForwardOnlyDialogRaceConditionFlagEnabled = 'True' === 'True';\r\n"
        b"}</script>"
    )
    variants: list[tuple[str, str, bytes, str]] = [
        (
            "forward-only-setting-mismatch",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                next_handler="GoNextPage(true, 1,2,0);;return false;",
                race="True",
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "race-flag-missing",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                race=None,
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "race-flag-odd",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                race="Maybe",
            ),
            REFUSE_LEARNER_FORM,
        ),
        ("race-flag-duplicate", "next", duplicate_race, REFUSE_LEARNER_FORM),
        (
            "next-handler-extra-script",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                next_handler="GoNextPage(false, 1,2,0);;return false;steal();",
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "next-handler-wrong-target",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                next_handler="GoNextPage(false, 1,3,0);;return false;",
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "next-unmapped-button",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS
                + NEXT
                + '<button type="button" class="d2l-button" id="z_v">Next Page</button>',
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "next-missing-page-id",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
                page_id=None,
            ),
            REFUSE_LEARNER_FORM,
        ),
        (
            "next-last-page",
            "next",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS,
            ),
            REFUSE_LEARNER_LAST_PAGE,
        ),
        (
            "next-unanswered",
            "next",
            body(
                questions(only="1"),
                extra=LEARNER_BUTTONS + NEXT,
            ),
            REFUSE_LEARNER_UNANSWERED,
        ),
        (
            "previous-first-page",
            "previous",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + PREVIOUS,
            ),
            REFUSE_LEARNER_FIRST_PAGE,
        ),
        (
            "submit-not-last-page",
            "submit",
            body(
                questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
                extra=LEARNER_BUTTONS + NEXT,
            ),
            REFUSE_LEARNER_NOT_LAST_PAGE,
        ),
    ]
    outcomes: list[str] = []
    for name, command, page_bytes, message in variants:
        workflow_routes(tc, pages=[page_bytes])
        result = tc.run(write_argv(tc, command))
        tag = _assertion_label(tc, f"nav-refusal-{name}", ASSERT_PARITY)
        assert_learner_failure(tc, result, tag, message)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", page_path)],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: refusal sent a non-GET request")
        if _decrypt_cursor(tc, cursor_path) != baseline:
            raise AssertionError(f"{tag}: refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)
        outcomes.append(name)
    return {"variants": outcomes, "posts": 0}


def _chunked_reply() -> bytes:
    result = "parent.QuizDone(20,30,'0','0','0','gotoSv','');"
    return (
        "while(true){}"
        + json.dumps(
            {
                "ResponseType": 0,
                "IsResultMin": False,
                "Result": result,
                "RedirectUrl": "",
                "MessageArea": {"Pad": "x" * 9000},
            },
            separators=(",", ":"),
        )
    ).encode()


@case(
    "ATT-15-attempt-finish-rpc-and-receipt",
    "attempt submit posts the finish form and encoded RPC body, accepts a chunked spaced reply and verifies the receipt",
    "ATT-15",
)
def att_15_attempt_finish_rpc_and_receipt(tc: Any) -> dict[str, Any]:
    page = _benign_page(
        body(
            questions(
                sc=("o2",),
                ms=("o11", "o13"),
                fb=("four", "six"),
                saved=("True", "True", "True"),
            )
        )
    )
    cookies, secrets = start_active_attempt(tc, page)
    tag = _assertion_label(tc, "finish-rpc", ASSERT_PARITY)
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=_chunked_reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit"))
    data = parse_success(tc, result, tag)
    expected = receipt_output()
    if data != expected or result.stderr != "":
        raise AssertionError(f"{tag}: submit output mismatch: {data!r} / {result.stderr[:300]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        tag,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{tag}-read", referer=frame, reload=True)
    fields = assert_save_fields(
        result.requests[2],
        f"{tag}-finish",
        actionparam="5,1",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
            "tAtom203_300_601": "four",
            "tAtom203_300_602": "six",
        },
        absent=("tAtom202_300_o12",),
        referer=page_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    if not fields.get("d2l_hitCode", "").endswith("2"):
        raise AssertionError(f"{tag}: finish hit code did not advance to 2: {fields.get('d2l_hitCode')!r}")
    assert_page_headers(result.requests[3], f"{tag}-confirm", referer=FINISH_POST, reload=False)
    rpc = result.requests[4]
    assert_rpc_body(rpc, f"{tag}-rpc")
    raw = rpc.body.decode("utf-8")
    prefix = (
        "d2l_rf=ProcessQuizSubmission&params="
        "%7B%22param1%22%3A%2220%22,%22param2%22%3A%2230%22,%22param3%22%3Afalse,"
        "%22param4%22%3Atrue,%22param5%22%3Atrue,%22param6%22%3Afalse,%22param7%22%3A%22%22%7D"
        "&d2l_referrer=SESSION_SENTINEL&d2l_hitcode="
    )
    suffix = "&d2l_action=rpc"
    if not raw.startswith(prefix) or not raw.endswith(suffix):
        raise AssertionError(f"{tag}: RPC form encoding/order mismatch: {raw!r}")
    hit = raw[len(prefix):-len(suffix)]
    if not re.fullmatch(r"1234567890[0-9]+2", hit):
        raise AssertionError(f"{tag}: RPC hit code shape mismatch: {hit!r}")
    if rpc.headers.get("origin") != ORIGIN or rpc.headers.get("referer") != ORIGIN + frame:
        raise AssertionError(
            f"{tag}: RPC Origin/Referer mismatch: {rpc.headers.get('origin')!r} / {rpc.headers.get('referer')!r}"
        )
    if rpc.headers.get("content-type") != "application/x-www-form-urlencoded":
        raise AssertionError(f"{tag}: RPC Content-Type mismatch: {rpc.headers.get('content-type')!r}")
    assert_page_headers(result.requests[5], f"{tag}-listing", referer=None, reload=True)
    assert_page_headers(result.requests[6], f"{tag}-receipt", referer=frame, reload=False)
    status = tc.run(status_argv(tc))
    status_tag = _assertion_label(tc, "finish-status", ASSERT_PARITY)
    status_data = parse_success(tc, status, status_tag)
    if status_data != status_output(status="submitted", page=1, operation=None) or status.requests != []:
        raise AssertionError(f"{status_tag}: status mismatch: {status_data!r} / {len(status.requests)}")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"submitted": True, "requests": 7, "rpc_reply_bytes": len(_chunked_reply()), "receipt": expected}


@case(
    "ATT-15-attempt-save-reply-validation",
    "attempt answer rejects a save reply that marks unsaved ids as saved, sends no replay and becomes uncertain",
    "ATT-15",
)
def att_15_attempt_save_reply_validation(tc: Any) -> dict[str, Any]:
    page = body(questions(only="1-2"), extra=LEARNER_BUTTONS)
    cookies, secrets = start_active_attempt(tc, page)
    page_path = _page_route(1, 30)
    tag = _assertion_label(tc, "save-reply-invalid", ASSERT_PARITY)
    workflow_routes(tc, pages=[page], posts=[saved_reply("101,102")])
    result = tc.run(answer_argv(tc, {"101": "o2"}))
    assert_learner_failure(tc, result, tag, SAVE_UNKNOWN_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", AUTOSAVE_POST),
        ],
        tag,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tag}: malformed save reply was replayed")
    status = tc.run(status_argv(tc))
    status_tag = _assertion_label(tc, "save-reply-status", ASSERT_PARITY)
    if parse_success(tc, status, status_tag) != status_output(
        status="uncertain", page=1, operation="answer"
    ):
        raise AssertionError(f"{status_tag}: status mismatch")
    workflow_routes(tc, pages=[page])
    settled_page = tc.run(["student", "attempt", "page", "10", "20", "--json"])
    page_tag = _assertion_label(tc, "save-reply-settle-page", ASSERT_PARITY)
    settled_data = parse_success(tc, settled_page, page_tag)
    expected_page = page_output(
        [question_data(101), question_data(102)], page=1, has_next=False, has_previous=False
    )
    if settled_data != expected_page:
        raise AssertionError(f"{page_tag}: settled page mismatch: {settled_data!r} != {expected_page!r}")
    assert_requests(
        settled_page,
        [("GET", WHOAMI_PATH), ("GET", page_path)],
        page_tag,
        cookies=cookies,
    )
    if any(request.method != "GET" for request in settled_page.requests):
        raise AssertionError(f"{page_tag}: settling page read sent a write")
    settled_status = tc.run(status_argv(tc))
    status2_tag = _assertion_label(tc, "save-reply-settled-status", ASSERT_PARITY)
    if parse_success(tc, settled_status, status2_tag) != status_output(
        status="active", page=1, operation=None
    ):
        raise AssertionError(f"{status2_tag}: status did not settle")
    assert_no_secrets_in_result(result, secrets, tag)
    assert_no_secrets_in_result(settled_page, secrets, page_tag)
    return {"posts": 1, "no_replay": True, "settled_by_page_read": True}


@case(
    "ATT-15-attempt-change-reply-validation",
    "attempt next rejects a reply that loads another page, sends no target read or replay and becomes uncertain",
    "ATT-15",
)
def att_15_attempt_change_reply_validation(tc: Any) -> dict[str, Any]:
    page = body(
        questions(sc=("o2",), ms=("o11", "o13"), saved=("True", "True", "False"), only="1-2"),
        extra=LEARNER_BUTTONS + NEXT,
    )
    cookies, secrets = start_active_attempt(tc, page)
    page_path = _page_route(1, 30)
    tag = _assertion_label(tc, "change-reply-invalid", ASSERT_PARITY)
    workflow_routes(tc, pages=[page], posts=[reload_reply(3)])
    result = tc.run(write_argv(tc, "next"))
    assert_learner_failure(tc, result, tag, ADVANCE_UNKNOWN_MESSAGE)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", NEXT_POST),
        ],
        tag,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tag}: malformed change reply was replayed")
    status = tc.run(status_argv(tc))
    status_tag = _assertion_label(tc, "change-reply-status", ASSERT_PARITY)
    if parse_success(tc, status, status_tag) != status_output(
        status="uncertain", page=1, operation="next"
    ):
        raise AssertionError(f"{status_tag}: status mismatch")
    retry = tc.run(write_argv(tc, "next"))
    retry_tag = _assertion_label(tc, "change-reply-retry", ASSERT_PARITY)
    assert_learner_failure(tc, retry, retry_tag, REOPEN_MESSAGE)
    assert_requests(retry, [("GET", WHOAMI_PATH)], retry_tag, cookies=cookies)
    assert_no_secrets_in_result(result, secrets, tag)
    return {"posts": 1, "no_replay": True, "status": "uncertain"}


@case(
    "ATT-15-attempt-finish-reply-validation",
    "attempt submit rejects a finish reply for another page before confirmation or RPC and sends no replay",
    "ATT-15",
)
def att_15_attempt_finish_reply_validation(tc: Any) -> dict[str, Any]:
    page = body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        )
    )
    cookies, secrets = start_active_attempt(tc, page)
    page_path = _page_route(1, 30)
    tag = _assertion_label(tc, "finish-reply-invalid", ASSERT_PARITY)
    workflow_routes(
        tc,
        pages=[page],
        posts=[finished_reply(30, 2, "101,102,103")],
        confirmation_body=confirmation(),
    )
    result = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(
        tc, result, tag, "Quiz submission could not be verified. Check the quiz's submissions before retrying."
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
        ],
        tag,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tag}: malformed finish reply was replayed")
    status = tc.run(status_argv(tc))
    status_tag = _assertion_label(tc, "finish-reply-status", ASSERT_PARITY)
    if parse_success(tc, status, status_tag) != status_output(
        status="uncertain", page=1, operation="submit"
    ):
        raise AssertionError(f"{status_tag}: status mismatch")
    retry = tc.run(write_argv(tc, "submit"))
    retry_tag = _assertion_label(tc, "finish-reply-retry", ASSERT_PARITY)
    assert_learner_failure(tc, retry, retry_tag, SUBMIT_UNVERIFIED_MESSAGE)
    assert_requests(retry, [("GET", WHOAMI_PATH)], retry_tag, cookies=cookies)
    assert_no_secrets_in_result(result, secrets, tag)
    return {"posts": 1, "no_replay": True, "status": "uncertain"}


START_UNKNOWN_MESSAGE = (
    "Quiz start could not be verified. Read the quiz state before starting again."
)


def _install_start_frame_routes(
    tc: Any,
    *,
    process_body: bytes | None = None,
    frame_body: bytes | None = None,
) -> None:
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
    process = process_body or _process_page(attempt_id=30, page=1, tab_id=TAB_ID)
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = text_reply(
        process.decode(), content_type="text/html; charset=utf-8"
    )
    frame = _attempt_frame_route(1, 30)
    timer = _timer_route(30)
    page = _page_route(1, 30)
    default_frame = (
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(page, quote=True)}"></iframe>'
    ).encode()
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        (frame_body or default_frame).decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        _timer_header(attempt_id=30).decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", PAGE_PATH)] = text_reply(
        _protocol_page().decode(), content_type="text/html; charset=utf-8"
    )
    install_routes(tc, routes)


@case(
    "ATT-15-attempt-process-tab-identity-refusal",
    "attempt start refuses a malformed process tab id after one POST and never opens the attempt frames",
    "ATT-15",
)
def att_15_attempt_process_tab_identity_refusal(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    bad_process = _process_page(
        attempt_id=30, page=1, tab_id="123456789012345678901"
    )
    _install_start_frame_routes(tc, process_body=bad_process)
    tag = _assertion_label(tc, "start-tab-refusal", ASSERT_PARITY)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_protocol_error(tc, result, "start-tab-refusal", START_UNKNOWN_MESSAGE, code="unknown_outcome")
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
        ],
        tag,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tag}: malformed process tab id replayed the start POST")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"posts": 1, "attempt_frame_read": False, "tab_id": "123456789012345678901"}


@case(
    "ATT-15-attempt-frame-identity-refusal",
    "attempt start refuses an attempt frame that loads another page after one POST and reads no timer or page",
    "ATT-15",
)
def att_15_attempt_frame_identity_refusal(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    wrong_page_frame = (
        f'<iframe name="headerFrame" src="{escape(_timer_route(30), quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(_page_route(2, 30), quote=True)}"></iframe>'
    ).encode()
    _install_start_frame_routes(tc, frame_body=wrong_page_frame)
    tag = _assertion_label(tc, "start-frame-refusal", ASSERT_PARITY)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_protocol_error(tc, result, "start-frame-refusal", START_UNKNOWN_MESSAGE, code="unknown_outcome")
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
            ("GET", _attempt_frame_route(1, 30)),
        ],
        tag,
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError(f"{tag}: wrong attempt frame replayed the start POST")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"posts": 1, "timer_read": False, "page_read": False}


@case(
    "ATT-15-attempt-rpc-reply-validation",
    "attempt submit rejects an unexpected RPC reply after one finish and one RPC POST and sends no replay",
    "ATT-15",
)
def att_15_attempt_rpc_reply_validation(tc: Any) -> dict[str, Any]:
    page = body(
        questions(
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        )
    )
    cookies, secrets = start_active_attempt(tc, page)
    page_path = _page_route(1, 30)
    tag = _assertion_label(tc, "rpc-reply-invalid", ASSERT_PARITY)
    bad = json.dumps(
        {
            "ResponseType": 1,
            "IsResultMin": False,
            "Result": "parent.QuizDone(20,30,'0','0','0','gotoSv','')",
            "RedirectUrl": "",
            "MessageArea": {},
        }
    ).encode()
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=bad,
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(
        tc, result, tag, "Quiz submission could not be verified. Check the quiz's submissions before retrying."
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page_path),
            ("POST", FINISH_POST),
            ("GET", CONFIRM_GET),
            ("POST", RPC_POST),
        ],
        tag,
        cookies=cookies,
    )
    posts = [request for request in result.requests if request.method == "POST"]
    expected_post_paths = [
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l",
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2lfile",
    ]
    if [request.path for request in posts] != expected_post_paths:
        raise AssertionError(f"{tag}: unexpected POST sequence: {[request.path for request in posts]!r}")
    status = tc.run(status_argv(tc))
    status_tag = _assertion_label(tc, "rpc-reply-status", ASSERT_PARITY)
    if parse_success(tc, status, status_tag) != status_output(
        status="uncertain", page=1, operation="submit"
    ):
        raise AssertionError(f"{status_tag}: status mismatch")
    retry = tc.run(write_argv(tc, "submit"))
    retry_tag = _assertion_label(tc, "rpc-reply-retry", ASSERT_PARITY)
    assert_learner_failure(tc, retry, retry_tag, SUBMIT_UNVERIFIED_MESSAGE)
    assert_requests(retry, [("GET", WHOAMI_PATH)], retry_tag, cookies=cookies)
    assert_no_secrets_in_result(result, secrets, tag)
    return {"posts": 2, "no_replay": True, "status": "uncertain"}

