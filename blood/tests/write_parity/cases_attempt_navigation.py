"""Differential cases for learner attempt page changes (ATT-05 next, ATT-06 previous)."""
from __future__ import annotations

import copy
from html import unescape
import json
import re
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from auth_parity.harness import parse_json_document
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    TAB_ID,
    WHOAMI_PATH,
    _assert_refusal,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _multipart_fields,
    _page_route,
)
from write_parity.cases_attempt_page import (
    ENCODED_SCOPES,
    PAGE_PATH,
    POSTED_SCOPES,
    _blank,
    _checkboxes,
    _goself_route,
    _hidden_inputs,
    _learner_question,
    _radios,
    _rewrite_cursor,
    _segment,
    _start_cursor,
)
from write_parity.cases_attempt_timed import TIME_UP_MESSAGE
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    install_routes,
    json_reply,
    parse_success,
    text_reply,
)

CASES, case = case_registry()

SAVE_PATH = "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"
NEEDS_OPT_IN_MESSAGE = (
    "Refusing to change a graded attempt without --allow-real-graded-attempt. "
    "Pass --allow-real-graded-attempt to confirm this remote write."
)
NEEDS_YES_MESSAGE = (
    "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
)
LEARNER_BUTTONS = (
    '<button type="button" class="d2l-button d2l-hidden">Save All Responses</button>'
    '<button type="button" primary="" class="d2l-button">Submit Quiz</button>'
)
NEXT_BUTTON = '<button type="button" class="d2l-button" id="z_x">Next Page</button>'
PREVIOUS_BUTTON = (
    '<button type="button" class="d2l-button" id="z_y" style="float:left;">Previous Page</button>'
)
REFUSE_LEARNER_LAST_PAGE = "This is the last page. Submit the quiz instead."
REFUSE_LEARNER_FIRST_PAGE = (
    "There is no previous page: this is the first page, or the quiz does not allow moving back."
)
REFUSE_LEARNER_UNANSWERED = (
    "This page has unanswered questions. Answer them, or explicitly allow leaving them unanswered."
)
REFUSE_LEARNER_FORM = (
    "This quiz page is not one the CLI can send as a browser would, so nothing was sent. "
    "Answer it in Brightspace in a browser."
)
REFUSE_PAGE_PROTECTION = "Form protection could not be read from the quiz page. Nothing was sent."
ADVANCE_UNKNOWN_MESSAGE = (
    "Page change could not be verified. Run attempt start to reopen the attempt where Brightspace has it."
)
NEXT_POST = SAVE_PATH + "?cfql=0&fromQB=0&d2l_body_type=3&ou=10"
INLINE_PREVIOUS = (
    "var n=new D2L.NavInfo();n.action='Update';n.actionParam='2,{},{}';n.target='saveFrame';"
    r"n.navigation='\/d2l\/lms\/quizzing\/user\/attempt\/quiz_attempt_save_auto.d2l';"
    "Nav.Go(n, false, false);return false;"
)
RACE_SCRIPT_FALSE = (
    "<script>function GoNextPage(isFO, currPg, newPg, isPreviewFromQB) {\r\n"
    "\tconst isForwardOnlyDialogRaceConditionFlagEnabled = 'False' === 'True';\r\n}</script>"
)
RACE_SCRIPT_TRUE = (
    "<script>function GoNextPage(isFO, currPg, newPg, isPreviewFromQB) {\r\n"
    "\tconst isForwardOnlyDialogRaceConditionFlagEnabled = 'True' === 'True';\r\n}</script>"
)
SCOPES_JSON = '{"3":["grid"],"1":["pagenum"],"2":["lcs"]}'


def _bootstrap() -> str:
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return f'<script>const graph={{"1":{json.dumps(record)}}};</script>'


def _questions(
    *,
    page: int = 1,
    sc: tuple[str, ...] = (),
    ms: tuple[str, ...] = (),
    fb: tuple[str, str] = ("", ""),
    saved: tuple[str, str, str] = ("False", "False", "False"),
) -> str:
    options = (
        _segment("Two plus two is")
        + _blank(3, "601", fb[0])
        + _segment("and three plus three is")
        + _blank(3, "602", fb[1])
        + _segment("in total.")
    )
    return (
        _learner_question(1, _radios(1, ["o1", "o2"], checked=sc), saved=saved[0], page=page)
        + _learner_question(
            2,
            _checkboxes(2, ["o11", "o12", "o13"], checked=ms),
            saved=saved[1],
            page=page,
        )
        + _learner_question(3, options, prompt="", saved=saved[2], page=page)
    )


ANSWERED = _questions(sc=("o2",), ms=("o11", "o13"), fb=("four", "six"), saved=("True", "True", "True"))
SECOND = _questions(page=2, sc=("o1",))


def _saved_marks(content: str) -> dict[int, str]:
    ids = re.findall(r'object-id"><input type="hidden" value="(\d+)"', content)
    saved = re.findall(r'autosave-is-saved"><input type="hidden" value="(\w+)"', content)
    return {int(qid): "1" if value == "True" else "0" for qid, value in zip(ids, saved, strict=True)}


def _nav_body(
    content: str,
    *,
    page: int = 1,
    extra: str = LEARNER_BUTTONS,
    protected: bool = True,
    flags: dict[int, str] | None = None,
    count: str | None = None,
    race: str | None = "False",
    race_script: str | None = None,
    fetch: str | None = "false",
    state: str | None = None,
    page_id: int | None = 4242,
    next_handler: str | None = None,
    previous_handler: str | None = None,
    controls: dict[str, list[object]] | None = None,
    control_map: str | None = None,
    after: str = "",
) -> bytes:
    marks = dict.fromkeys(range(101, 105), "0") | _saved_marks(content) | (flags or {})
    cm0: dict[str, object] = {"hd_savedquestions": ["z_c", "Hidden", [], {}, 0, 1]}
    cm0.update({f"hdn_resp_{qid}": [f"z_r{qid}", "Hidden", [], {}, 0, 1] for qid in marks})
    if 'id="z_y"' in extra:
        script = previous_handler or f"GoPreviousPage({page - 1}, {page}, 0);;return false;"
        cm0["btn_previous"] = ["z_y", "Button", [script], {}, 0, 0]
    cm0.update(controls or {})
    cm1: dict[str, object] = {"lblatom": {"ctl_2": ["z_l", "RichText", [], {}, 0, 0]}}
    if 'id="z_x"' in extra:
        script = next_handler or f"GoNextPage(false, {page},{page + 1},0);;return false;"
        cm1["btn_next"] = {"ctl_1": ["z_x", "Button", [script], {}, 0, 0]}
    head = [
        ("d2l_action", ""),
        ("d2l_actionparam", ""),
        ("d2l_hitCode", ""),
        ("d2l_rf", ""),
        ("d2l_controlMapPrev", ""),
        ("ou", "10"),
        ("qi", "20"),
        ("ai", "30"),
        ("pg", str(page)),
        ("isprv", ""),
        ("drc", ""),
        ("impcf", ""),
        ("cft", ""),
        ("isFinalAutoSave", "false"),
        ("useNewFinalAutoSave", "true"),
        (
            "z_c",
            str(sum(value == "1" for value in marks.values())) if count is None else count,
        ),
        ("z_d", "4"),
        ("timeLimitFromQuiz", "30"),
    ]
    tail = [*((f"z_r{qid}", value) for qid, value in marks.items()), ("QuizTabId", "")]
    end = [
        (
            "d2l_controlMap",
            json.dumps([cm0, cm1]) if control_map is None else control_map,
        ),
        ("d2l_state", json.dumps([json.loads(SCOPES_JSON), []]) if state is None else state),
        ("d2l_referrer", "SESSION_SENTINEL"),
    ]
    scripts = ""
    if page_id is not None:
        scripts += (
            '<script>D2L.Serialization.JsonDeserializerMin.Deserialize('
            f'["abababababababababababababababab",{page_id},1,[]])</script>'
        )
    if fetch is not None:
        scripts += f"<script>var quizAttemptSaveFetchEnabled = {fetch};</script>"
    if race_script is not None:
        scripts += race_script
    elif race is not None:
        scripts += RACE_SCRIPT_FALSE if race == "False" else RACE_SCRIPT_TRUE
    page_html = (
        f"<form>{_hidden_inputs(head)}{content}{_hidden_inputs(tail)}{extra}"
        f"{_hidden_inputs(end)}</form>{scripts}{after}"
    )
    return page_html.encode() + (_bootstrap().encode() if protected else b"")


def _onload(*calls: str) -> bytes:
    lines = "".join(f"\r\n\t\t{call};" for call in calls)
    return (
        "<html><head><script>function d2l_Onload() {\r\n\tD2L.WebComponentsReady.then(function() {\r\n"
        "\t\tUI.OnPageLoad().Trigger();"
        + lines
        + "\r\n\t});\r\n}</script></head>"
        '<body onload="d2l_Onload();"></body></html>'
    ).encode()


def _reload_reply(target: int) -> bytes:
    return _onload(
        f"parent.infoFrame.DoReload({target})",
        f"parent.pageFrame.DoReload({target},'','true')",
    )


def _saved_reply() -> bytes:
    return _onload(
        "parent.infoFrame.UpdateSaved('101','')",
        "parent.pageFrame.UpdateSaved('101','', '','true')",
    )


def _nav_args(
    tc: Any,
    operation: str,
    *,
    json_output: bool = True,
    yes: bool = True,
    dry_run: bool = False,
    allow_unanswered: bool = False,
    allow_real: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", operation, "10", "20"]
    if allow_unanswered:
        argv.append("--allow-unanswered")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and allow_real and not dry_run:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def _install_nav_routes(
    tc: Any,
    current_body: bytes,
    target_body: bytes | None = None,
    *,
    target_page: int,
    post_reply: Any = None,
    target_reply: Any = None,
    whoami: int = 4242,
) -> None:
    current_text = current_body.decode("utf-8")
    target_text = "" if target_body is None else target_body.decode("utf-8")

    def page_route(request: Any) -> Any:
        pg = parse_qs(request.query, keep_blank_values=True).get("pg", [""])[0]
        if pg == str(target_page):
            if target_reply is not None:
                return target_reply
            return text_reply(target_text, content_type="text/html; charset=utf-8")
        return text_reply(current_text, content_type="text/html; charset=utf-8")

    routes = {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": whoami}),
        ("GET", PAGE_PATH): page_route,
        ("POST", SAVE_PATH): (
            post_reply
            if post_reply is not None
            else text_reply(
                _reload_reply(target_page).decode("utf-8"),
                content_type="text/html; charset=utf-8",
            )
        ),
    }
    install_routes(tc, routes)


def _page_state(page: int, from_page: int, from_change: str | None) -> dict[str, Any]:
    return {
        "page": page,
        "scopes": POSTED_SCOPES,
        "page_id": 4242,
        "from_page": from_page,
        "from_change": from_change,
    }


def _set_page_two(state: dict[str, Any]) -> None:
    state["page"] = 2
    state["page_state"] = _page_state(2, 1, None)


def _reset_cursor(tc: Any, path: Any, baseline: dict[str, Any]) -> None:
    def _restore(state: dict[str, Any]) -> None:
        state.clear()
        state.update(copy.deepcopy(baseline))

    _rewrite_cursor(tc, path, _restore)


def _checked_fields(fields: list[tuple[str, str]]) -> list[tuple[str, str]]:
    checked = []
    for name, value in fields:
        if name == "d2l_hitCode":
            if not (
                value.startswith("1234567890")
                and value.endswith("2")
                and value[10:-1].isdigit()
            ):
                raise AssertionError(f"unexpected hit code shape: {value!r}")
            value = "HIT"
        checked.append((name, value))
    return checked


def _assert_post_headers(tc: Any, result: Any, label: str, referer_path: str) -> None:
    posts = [request for request in result.requests if request.method == "POST"]
    if len(posts) != 1:
        raise AssertionError(f"{label}: expected one POST, got {len(posts)}")
    headers = posts[0].headers
    expected = {
        "origin": ORIGIN,
        "upgrade-insecure-requests": "1",
        "cache-control": "max-age=0",
        "referer": ORIGIN + referer_path,
    }
    for name, wanted in expected.items():
        if headers.get(name) != wanted:
            raise AssertionError(
                f"{label}: POST header {name!r} mismatch: {headers.get(name)!r} != {wanted!r}"
            )


def _assert_current_get_headers(
    tc: Any, result: Any, label: str, referer_path: str
) -> None:
    get = result.requests[1]
    headers = get.headers
    if headers.get("cache-control") != "max-age=0":
        raise AssertionError(f"{label}: page GET lacks Cache-Control max-age=0")
    if headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: page GET lacks Upgrade-Insecure-Requests")
    if headers.get("referer") != ORIGIN + referer_path:
        raise AssertionError(
            f"{label}: page GET Referer mismatch: {headers.get('referer')!r} != {ORIGIN + referer_path!r}"
        )


def _assert_one_ou(label: str, target: str) -> None:
    if len(re.findall(r"[?&]ou=", target)) != 1:
        raise AssertionError(f"{label}: expected exactly one ou= parameter in {target!r}")
    parsed = parse_qs(urlsplit(target).query, keep_blank_values=True)
    if parsed.get("ou") != ["10"]:
        raise AssertionError(f"{label}: unexpected ou parameter in {target!r}: {parsed.get('ou')!r}")


def _hidden_value(body: bytes, name: str) -> str:
    match = re.search(
        rf'<input type="hidden" name="{re.escape(name)}" value="([^"]*)"',
        body.decode("utf-8"),
    )
    if match is None:
        raise AssertionError(f"fixture body lacks hidden field {name!r}")
    return unescape(match.group(1))


def _assert_page_success(
    tc: Any,
    data: Any,
    label: str,
    *,
    page: int,
    has_next: bool,
    has_previous: bool,
) -> None:
    expected_subset = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "has_next_control": has_next,
        "has_previous_control": has_previous,
        "timer": None,
    }
    for key, wanted in expected_subset.items():
        if data.get(key) != wanted:
            raise AssertionError(f"{label}: page data {key!r} mismatch: {data.get(key)!r} != {wanted!r}")
    if not isinstance(data.get("questions"), list) or len(data["questions"]) != 3:
        raise AssertionError(f"{label}: unexpected questions payload: {data.get('questions')!r}")
    if set(data) != {
        "mode",
        "course_id",
        "quiz_id",
        "attempt_id",
        "page",
        "questions",
        "has_next_control",
        "has_previous_control",
        "timer",
    }:
        raise AssertionError(f"{label}: page data key set mismatch: {sorted(data)!r}")


def _assert_cursor_state(
    tc: Any, path: Any, label: str, expected: dict[str, Any]
) -> None:
    actual = _decrypt_cursor(tc, path)
    if actual != expected:
        raise AssertionError(f"{label}: cursor mismatch: {actual!r} != {expected!r}")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{label}: cursor is not private")


@case(
    "ATT-05-attempt-next-dry-run-help-cancel-guard",
    "attempt next help, dry-run JSON/human, non-TTY cancellation and native graded opt-in send no requests",
    "ATT-05",
)
def att_05_attempt_next_dry_run_help_cancel_guard(tc: Any) -> dict[str, Any]:
    empty_config = tc.config
    before_state = sorted(p.name for p in empty_config.iterdir()) if empty_config.exists() else []

    expected_doc = {
        "mode": "learner",
        "operation": "next",
        "course_id": 10,
        "quiz_id": 20,
        "dry_run": True,
        "options": {"allow_unanswered": False},
    }
    dry = tc.run(_nav_args(tc, "next", dry_run=True, yes=False, json_output=True))
    tag = _assertion_label(tc, "next-dry-run-json", ASSERT_PARITY)
    data = parse_success(tc, dry, tag)
    if data != expected_doc:
        raise AssertionError(f"{tag}: dry-run mismatch: {data!r}")
    if dry.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {dry.stderr[:400]!r}")
    if dry.requests:
        raise AssertionError(f"{tag}: dry-run made requests")
    assert_no_secrets_in_result(dry, {}, tag)

    dry_unanswered = tc.run(
        _nav_args(
            tc,
            "next",
            dry_run=True,
            yes=False,
            json_output=False,
            allow_unanswered=True,
        )
    )
    tag = _assertion_label(tc, "next-dry-run-human", ASSERT_PARITY)
    expect_exit(dry_unanswered, 0, tag)
    if dry_unanswered.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {dry_unanswered.stderr[:400]!r}")
    human_doc = parse_json_document(dry_unanswered.stdout)
    if human_doc != {
        **expected_doc,
        "options": {"allow_unanswered": True},
    }:
        raise AssertionError(f"{tag}: human dry-run mismatch: {human_doc!r}")
    if dry_unanswered.requests:
        raise AssertionError(f"{tag}: dry-run made requests")

    help_result = tc.run(["student", "attempt", "next", "--help"])
    tag = _assertion_label(tc, "next-help", ASSERT_PARITY)
    expect_exit(help_result, 0, tag)
    if help_result.stderr != "":
        raise AssertionError(f"{tag}: help wrote stderr: {help_result.stderr[:300]!r}")
    for token in ("Usage:", "--allow-unanswered", "--yes", "--dry-run", "--json", "--help"):
        if token not in help_result.stdout:
            raise AssertionError(f"{tag}: help lacks {token!r}")
    if tc.is_native and "--allow-real-graded-attempt" not in help_result.stdout:
        raise AssertionError(f"{tag}: native help lacks graded opt-in")
    if not tc.is_native and "--allow-real-graded-attempt" in help_result.stdout:
        raise AssertionError(f"{tag}: reference help unexpectedly lists native opt-in")
    if help_result.requests:
        raise AssertionError(f"{tag}: help made requests")

    for json_mode in (True, False):
        label = f"next-cancel-{'json' if json_mode else 'human'}"
        cancelled = tc.run(
            _nav_args(
                tc,
                "next",
                yes=False,
                json_output=json_mode,
                allow_real=False,
            )
        )
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        expect_exit(cancelled, 1, tag)
        if json_mode:
            doc = parse_json_document(cancelled.stdout)
            expected = (
                {
                    "ok": False,
                    "error": {"code": "cancelled", "message": NEEDS_YES_MESSAGE},
                    "details": {"cancelled": True},
                }
                if tc.is_native
                else {"cancelled": True}
            )
            if doc != expected:
                raise AssertionError(f"{tag}: cancel document mismatch: {doc!r} != {expected!r}")
        elif cancelled.stdout != "":
            raise AssertionError(f"{tag}: expected empty human stdout: {cancelled.stdout[:300]!r}")
        if cancelled.stderr != NEEDS_YES_MESSAGE + "\n":
            raise AssertionError(f"{tag}: stderr mismatch: {cancelled.stderr[:400]!r}")
        if cancelled.requests:
            raise AssertionError(f"{tag}: cancel made requests")
        assert_no_secrets_in_result(cancelled, {}, tag)

    if tc.is_native:
        label = "native-next-missing-opt-in"
        refused = tc.run(
            _nav_args(
                tc,
                "next",
                yes=True,
                json_output=True,
                allow_real=False,
            )
        )
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        expect_exit(refused, 1, tag)
        doc = parse_json_document(refused.stdout)
        expected = {
            "ok": False,
            "error": {"code": "refused", "message": NEEDS_OPT_IN_MESSAGE},
        }
        if doc != expected:
            raise AssertionError(f"{tag}: refusal mismatch: {doc!r} != {expected!r}")
        if refused.stderr != NEEDS_OPT_IN_MESSAGE + "\n":
            raise AssertionError(f"{tag}: stderr mismatch: {refused.stderr[:400]!r}")
        if refused.requests:
            raise AssertionError(f"{tag}: missing opt-in made requests")

    after_state = sorted(p.name for p in empty_config.iterdir()) if empty_config.exists() else []
    if after_state != before_state:
        raise AssertionError(f"offline next commands changed config: {after_state!r} != {before_state!r}")
    return {"dry_run": True, "help": True, "cancelled": True}


@case(
    "ATT-05-attempt-next-page-change",
    "attempt next posts the current page once with browser fields, verifies reload and readback, and commits page two",
    "ATT-05",
)
def att_05_attempt_next_page_change(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)
    current = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    _install_nav_routes(tc, current, target, target_page=2)
    result = tc.run(_nav_args(tc, "next"))
    tag = _assertion_label(tc, "next-success", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:400]!r}")
    _assert_page_success(tc, data, tag, page=2, has_next=False, has_previous=True)
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", _page_route(1, 30)),
        ("POST", NEXT_POST),
        ("GET", _goself_route(2, "0")),
    ]
    assert_requests(result, expected_requests, tag, cookies=cookies)
    _assert_current_get_headers(tc, result, tag, _attempt_frame_route(1, 30))
    _assert_post_headers(tc, result, tag, _page_route(1, 30))
    post = result.requests[2]
    fields = _checked_fields(_multipart_fields(post))
    values = dict(fields)
    expected_values = {
        "d2l_action": "Update",
        "d2l_actionparam": "2,2,1",
        "d2l_rf": "",
        "d2l_controlMapPrev": (
            '{"ID":{"hd_savedquestions":"z_c","hdn_resp_101":"z_r101","hdn_resp_102":"z_r102",'
            '"hdn_resp_103":"z_r103","hdn_resp_104":"z_r104"},'
            '"SID":{"lblatom":{"ctl_2":"z_l"},"btn_next":{"ctl_1":"z_x"}}}'
        ),
        "ou": "10",
        "qi": "20",
        "ai": "30",
        "pg": "1",
        "isprv": "",
        "drc": "",
        "impcf": "",
        "cft": "",
        "isFinalAutoSave": "false",
        "useNewFinalAutoSave": "true",
        "z_c": "3",
        "z_d": "4",
        "timeLimitFromQuiz": "30",
        "tAtom201_300": "o2",
        "tAtom202_300_o11": "1",
        "tAtom202_300_o13": "1",
        "tAtom203_300_601": "four",
        "tAtom203_300_602": "six",
        "z_r101": "1",
        "z_r102": "1",
        "z_r103": "1",
        "z_r104": "0",
        "QuizTabId": TAB_ID,
        "d2l_controlMap": _hidden_value(current, "d2l_controlMap"),
        "d2l_state": _hidden_value(current, "d2l_state"),
        "d2l_referrer": "SESSION_SENTINEL",
        "d2l_multiedit": '{"Controls":[]}',
        "d2l_stateScopes": POSTED_SCOPES,
        "d2l_stateGroups": "",
        "d2l_statePageId": "4242",
    }
    for key, wanted in expected_values.items():
        if values.get(key) != wanted:
            raise AssertionError(f"{tag}: POST field {key!r} mismatch: {values.get(key)!r} != {wanted!r}")
    if set(values) != set(expected_values) | {"d2l_hitCode"}:
        raise AssertionError(
            f"{tag}: surprising POST fields: {sorted(set(values) ^ (set(expected_values) | {'d2l_hitCode'}))!r}"
        )
    if fields[-4:] != [
        ("d2l_multiedit", '{"Controls":[]}'),
        ("d2l_stateScopes", POSTED_SCOPES),
        ("d2l_stateGroups", ""),
        ("d2l_statePageId", "4242"),
    ]:
        raise AssertionError(f"{tag}: appended POST fields mismatch: {fields[-4:]!r}")
    for target_path in (NEXT_POST, _goself_route(2, "0")):
        _assert_one_ou(tag, target_path)
    _assert_cursor_state(
        tc,
        path,
        tag,
        {
            **baseline,
            "status": "active",
            "operation": None,
            "page": 2,
            "page_state": _page_state(2, 1, None),
        },
    )
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": len(result.requests), "page": 2}


@case(
    "ATT-05-attempt-next-refusals",
    "attempt next refuses unanswered, last-page, mismatched or malformed handlers, missing protection and overlong GETs without posting",
    "ATT-05",
)
def att_05_attempt_next_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)

    def _refusal(label: str, body: bytes, message: str) -> None:
        _install_nav_routes(
            tc,
            body,
            _nav_body(_questions(page=2), page=2, extra=LEARNER_BUTTONS),
            target_page=2,
        )
        result = tc.run(_nav_args(tc, "next"))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_refusal(tc, result, tag, message)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method == "POST" for request in result.requests):
            raise AssertionError(f"{tag}: refusal posted a page change")
        if _decrypt_cursor(tc, path) != baseline:
            raise AssertionError(f"{tag}: refusal changed the cursor state")
        assert_no_secrets_in_result(result, secrets, tag)

    unanswered = _nav_body(_questions(), extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _refusal("next-unanswered", unanswered, REFUSE_LEARNER_UNANSWERED)
    last_page = _nav_body(ANSWERED, extra=LEARNER_BUTTONS)
    _refusal("next-last-page", last_page, REFUSE_LEARNER_LAST_PAGE)
    bad_handler = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON,
        next_handler="GoNextPage(false, 1,3,0);;return false;",
    )
    _refusal("next-skips-page", bad_handler, REFUSE_LEARNER_FORM)
    mismatch = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON,
        next_handler="GoNextPage(true, 1,2,0);;return false;",
    )
    _refusal("next-forward-only-mismatch", mismatch, REFUSE_LEARNER_FORM)
    missing_race = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON, race=None)
    _refusal("next-missing-race", missing_race, REFUSE_LEARNER_FORM)
    padded = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON,
        next_handler="GoNextPage(false, 1,2,00);;return false;",
    )
    _refusal("next-padded-fromQB", padded, REFUSE_LEARNER_FORM)
    extra_script = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON,
        next_handler="GoNextPage(false, 1,2,0);;return false;steal();",
    )
    _refusal("next-extra-script", extra_script, REFUSE_LEARNER_FORM)
    two_buttons = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON + '<button type="button" id="z_w">Next Page</button>',
    )
    _refusal("next-unmapped-button", two_buttons, REFUSE_LEARNER_FORM)
    missing_page_id = _nav_body(
        ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON, page_id=None
    )
    _refusal("next-missing-page-id", missing_page_id, REFUSE_LEARNER_FORM)
    unprotected = _nav_body(
        ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON, protected=False
    )
    _refusal("next-no-protection", unprotected, REFUSE_PAGE_PROTECTION)

    # Every page change URL must stay below the browser's GET limit.
    many_scopes = {
        "1": [f"{index:02d}" + "a" * 62 for index in range(32)],
    }
    long_state = json.dumps([many_scopes, []], separators=(",", ":"))
    long_url = _nav_body(
        ANSWERED,
        extra=LEARNER_BUTTONS + NEXT_BUTTON,
        state=long_state,
    )
    _refusal("next-overlong-target-url", long_url, REFUSE_LEARNER_FORM)

    return {"refusals": 12, "posted": 0}


@case(
    "ATT-05-attempt-next-forward-only-and-variants",
    "attempt next sends the browser's forward-only race query, preview flag, and deduplicated Next script",
    "ATT-05",
)
def att_05_attempt_next_variants(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)
    target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)

    def _success(
        label: str,
        *,
        current: bytes,
        post_path: str,
        expected_target_path: str,
        expected_page_state: dict[str, Any],
        baseline_override: dict[str, Any] | None = None,
    ) -> None:
        _reset_cursor(tc, path, baseline)
        if baseline_override is not None:
            _rewrite_cursor(tc, path, lambda state: state.update(baseline_override))
        _install_nav_routes(tc, current, target, target_page=2)
        result = tc.run(_nav_args(tc, "next", allow_unanswered=True))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        _assert_page_success(tc, data, tag, page=2, has_next=False, has_previous=True)
        expected_requests = [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", post_path),
            ("GET", expected_target_path),
        ]
        assert_requests(result, expected_requests, tag, cookies=cookies)
        _assert_post_headers(tc, result, tag, _page_route(1, 30))
        _assert_one_ou(tag, post_path)
        _assert_one_ou(tag, expected_target_path)
        _assert_cursor_state(
            tc,
            path,
            tag,
            {
                **baseline,
                **(baseline_override or {}),
                "status": "active",
                "operation": None,
                "page": 2,
                "page_state": expected_page_state,
            },
        )
        assert_no_secrets_in_result(result, secrets, tag)

    _success(
        "next-preview-fromQB",
        current=_nav_body(
            ANSWERED,
            extra=LEARNER_BUTTONS + NEXT_BUTTON,
            next_handler="GoNextPage(false, 1,2,5);;return false;",
        ),
        post_path=SAVE_PATH + "?cfql=0&fromQB=5&d2l_body_type=3&ou=10",
        expected_target_path=_goself_route(2, "0"),
        expected_page_state=_page_state(2, 1, None),
    )

    once = "GoNextPage(false, 1,2,0);;return false;"
    _success(
        "next-two-buttons-same-script",
        current=_nav_body(
            ANSWERED,
            extra=LEARNER_BUTTONS + NEXT_BUTTON + '<button type="button" id="z_w">Next Page</button>',
            controls={"btn_next2": ["z_w", "Button", [once], {}, 0, 0]},
        ),
        post_path=NEXT_POST,
        expected_target_path=_goself_route(2, "0"),
        expected_page_state=_page_state(2, 1, None),
    )

    for race, post_path in (
        ("False", SAVE_PATH + "?cfql=0&fromQB=undefined&d2l_body_type=3&ou=10"),
        ("True", SAVE_PATH + "?cfql=0&fromQB=0&isFONav=1&d2l_body_type=3&ou=10"),
    ):
        _success(
            f"next-forward-only-race-{race.lower()}",
            current=_nav_body(
                ANSWERED,
                extra=LEARNER_BUTTONS + NEXT_BUTTON,
                next_handler="GoNextPage(true, 1,2,0);;return false;",
                race_script=RACE_SCRIPT_FALSE if race == "False" else RACE_SCRIPT_TRUE,
            ),
            post_path=post_path,
            expected_target_path=_goself_route(2, "0"),
            expected_page_state=_page_state(2, 1, None),
            baseline_override={"forward_only": True},
        )

    return {"variants": 4, "single_ou": True}


@case(
    "ATT-05-attempt-next-unknown-outcome",
    "attempt next reports an unverified page change once, leaves the cursor uncertain and never retries",
    "ATT-05",
)
def att_05_attempt_next_unknown_outcome(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)
    current = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    good_target = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS)

    def _unknown(
        label: str,
        *,
        post_reply: Any = None,
        target_body: bytes | None = good_target,
        target_reply: Any = None,
        target_gets: int,
    ) -> None:
        _reset_cursor(tc, path, baseline)
        _install_nav_routes(
            tc,
            current,
            target_body,
            target_page=2,
            post_reply=post_reply,
            target_reply=target_reply,
        )
        result = tc.run(_nav_args(tc, "next"))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            tag,
            classification=ASSERT_PARITY,
            native_code="unknown_outcome",
            native_message=ADVANCE_UNKNOWN_MESSAGE,
            reference_message=ADVANCE_UNKNOWN_MESSAGE,
        )
        expected = [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30)), ("POST", NEXT_POST)]
        if target_gets:
            expected.append(("GET", _goself_route(2, "0")))
        assert_requests(result, expected, tag, cookies=cookies)
        _assert_cursor_state(
            tc,
            path,
            tag,
            {**baseline, "status": "uncertain", "operation": "next"},
        )
        assert_no_secrets_in_result(result, secrets, tag)

    _unknown(
        "next-post-server-error",
        post_reply=text_reply(_reload_reply(2).decode("utf-8"), status=500, content_type="text/html; charset=utf-8"),
        target_gets=0,
    )
    _unknown(
        "next-post-wrong-marker",
        post_reply=text_reply(_saved_reply().decode("utf-8"), content_type="text/html; charset=utf-8"),
        target_gets=0,
    )
    _unknown(
        "next-post-other-page-marker",
        post_reply=text_reply(_reload_reply(3).decode("utf-8"), content_type="text/html; charset=utf-8"),
        target_gets=0,
    )
    _unknown(
        "next-readback-invalid-page",
        target_body=current,
        target_gets=1,
    )
    _unknown(
        "next-readback-http-error",
        target_reply=text_reply("unavailable", status=500, content_type="text/html; charset=utf-8"),
        target_gets=1,
    )
    return {"unknown_cases": 5, "posts": 5}


@case(
    "ATT-05-attempt-next-time-up",
    "attempt next refuses an expired timer before any request and leaves the cursor unchanged",
    "ATT-05",
)
def att_05_attempt_next_time_up(tc: Any) -> dict[str, Any]:
    path, _cookies, secrets, _ = _start_cursor(tc)

    def _expire(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": time.time() - 10,
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    _rewrite_cursor(tc, path, _expire)
    before_raw = path.read_bytes()
    body = _nav_body(ANSWERED, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, body, _nav_body(SECOND, page=2), target_page=2)
    result = tc.run(_nav_args(tc, "next"))
    tag = _assertion_label(tc, "next-time-up", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        tag,
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: time-up made requests: {[(r.method, r.path) for r in result.requests]!r}")
    if path.read_bytes() != before_raw:
        raise AssertionError(f"{tag}: time-up changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": 0}


@case(
    "ATT-06-attempt-previous-page-change",
    "attempt previous retreats one page using the current goself URL, sends browser fields, verifies reload and commits page one",
    "ATT-06",
)
def att_06_attempt_previous_page_change(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    _rewrite_cursor(tc, path, _set_page_two)
    baseline = _decrypt_cursor(tc, path)
    current = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    target = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, current, target, target_page=1)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-success", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:400]!r}")
    _assert_page_success(tc, data, tag, page=1, has_next=True, has_previous=False)
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", _goself_route(2, "0")),
        ("POST", NEXT_POST),
        ("GET", _goself_route(1, "1")),
    ]
    assert_requests(result, expected_requests, tag, cookies=cookies)
    _assert_current_get_headers(tc, result, tag, _page_route(1, 30))
    _assert_post_headers(tc, result, tag, _goself_route(2, "0"))
    post = result.requests[2]
    fields = _checked_fields(_multipart_fields(post))
    values = dict(fields)
    if values.get("d2l_action") != "Update":
        raise AssertionError(f"{tag}: wrong action {values.get('d2l_action')!r}")
    if values.get("d2l_actionparam") != "2,1,2":
        raise AssertionError(f"{tag}: wrong previous actionparam {values.get('d2l_actionparam')!r}")
    if values.get("pg") != "2":
        raise AssertionError(f"{tag}: wrong pg {values.get('pg')!r}")
    if values.get("tAtom201_300") != "o1":
        raise AssertionError(f"{tag}: wrong radio value {values.get('tAtom201_300')!r}")
    if values.get("tAtom203_300_601") != "" or values.get("tAtom203_300_602") != "":
        raise AssertionError(f"{tag}: blank values were not sent as they stand")
    if values.get("z_c") != "0" or values.get("z_r101") != "0":
        raise AssertionError(f"{tag}: saved flags changed unexpectedly")
    if values.get("QuizTabId") != TAB_ID or values.get("d2l_referrer") != "SESSION_SENTINEL":
        raise AssertionError(f"{tag}: tab or protection field mismatch")
    if any(name.startswith("tAtom202_") for name in values):
        raise AssertionError(f"{tag}: unchecked checkbox unexpectedly posted")
    if fields[-4:] != [
        ("d2l_multiedit", '{"Controls":[]}'),
        ("d2l_stateScopes", POSTED_SCOPES),
        ("d2l_stateGroups", ""),
        ("d2l_statePageId", "4242"),
    ]:
        raise AssertionError(f"{tag}: appended previous fields mismatch: {fields[-4:]!r}")
    for target_path in (NEXT_POST, _goself_route(1, "1")):
        _assert_one_ou(tag, target_path)
    _assert_cursor_state(
        tc,
        path,
        tag,
        {
            **baseline,
            "status": "active",
            "operation": None,
            "page": 1,
            "page_state": _page_state(1, 2, "0"),
        },
    )
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": len(result.requests), "page": 1}


@case(
    "ATT-06-attempt-previous-dry-run-help-cancel-guard",
    "attempt previous help, dry-run JSON/human, non-TTY cancellation and native graded opt-in send no requests",
    "ATT-06",
)
def att_06_attempt_previous_dry_run_help_cancel_guard(tc: Any) -> dict[str, Any]:
    empty_config = tc.config
    before_state = sorted(p.name for p in empty_config.iterdir()) if empty_config.exists() else []

    expected_doc = {
        "mode": "learner",
        "operation": "previous",
        "course_id": 10,
        "quiz_id": 20,
        "dry_run": True,
        "options": {},
    }
    dry = tc.run(_nav_args(tc, "previous", dry_run=True, yes=False, json_output=True))
    tag = _assertion_label(tc, "previous-dry-run-json", ASSERT_PARITY)
    data = parse_success(tc, dry, tag)
    if data != expected_doc:
        raise AssertionError(f"{tag}: dry-run mismatch: {data!r}")
    if dry.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {dry.stderr[:400]!r}")
    if dry.requests:
        raise AssertionError(f"{tag}: dry-run made requests")
    assert_no_secrets_in_result(dry, {}, tag)

    dry_human = tc.run(
        _nav_args(tc, "previous", dry_run=True, yes=False, json_output=False)
    )
    tag = _assertion_label(tc, "previous-dry-run-human", ASSERT_PARITY)
    expect_exit(dry_human, 0, tag)
    if dry_human.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {dry_human.stderr[:400]!r}")
    human_doc = parse_json_document(dry_human.stdout)
    if human_doc != expected_doc:
        raise AssertionError(f"{tag}: human dry-run mismatch: {human_doc!r}")
    if dry_human.requests:
        raise AssertionError(f"{tag}: dry-run made requests")

    help_result = tc.run(["student", "attempt", "previous", "--help"])
    tag = _assertion_label(tc, "previous-help", ASSERT_PARITY)
    expect_exit(help_result, 0, tag)
    if help_result.stderr != "":
        raise AssertionError(f"{tag}: help wrote stderr: {help_result.stderr[:300]!r}")
    for token in ("Usage:", "--yes", "--dry-run", "--json", "--help"):
        if token not in help_result.stdout:
            raise AssertionError(f"{tag}: help lacks {token!r}")
    if "--allow-unanswered" in help_result.stdout:
        raise AssertionError(f"{tag}: previous help unexpectedly lists --allow-unanswered")
    if tc.is_native and "--allow-real-graded-attempt" not in help_result.stdout:
        raise AssertionError(f"{tag}: native help lacks graded opt-in")
    if not tc.is_native and "--allow-real-graded-attempt" in help_result.stdout:
        raise AssertionError(f"{tag}: reference help unexpectedly lists native opt-in")
    if help_result.requests:
        raise AssertionError(f"{tag}: help made requests")

    for json_mode in (True, False):
        label = f"previous-cancel-{'json' if json_mode else 'human'}"
        cancelled = tc.run(
            _nav_args(
                tc,
                "previous",
                yes=False,
                json_output=json_mode,
                allow_real=False,
            )
        )
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        expect_exit(cancelled, 1, tag)
        if json_mode:
            doc = parse_json_document(cancelled.stdout)
            expected = (
                {
                    "ok": False,
                    "error": {"code": "cancelled", "message": NEEDS_YES_MESSAGE},
                    "details": {"cancelled": True},
                }
                if tc.is_native
                else {"cancelled": True}
            )
            if doc != expected:
                raise AssertionError(f"{tag}: cancel document mismatch: {doc!r} != {expected!r}")
        elif cancelled.stdout != "":
            raise AssertionError(f"{tag}: expected empty human stdout: {cancelled.stdout[:300]!r}")
        if cancelled.stderr != NEEDS_YES_MESSAGE + "\n":
            raise AssertionError(f"{tag}: stderr mismatch: {cancelled.stderr[:400]!r}")
        if cancelled.requests:
            raise AssertionError(f"{tag}: cancel made requests")
        assert_no_secrets_in_result(cancelled, {}, tag)

    if tc.is_native:
        label = "native-previous-missing-opt-in"
        refused = tc.run(
            _nav_args(
                tc,
                "previous",
                yes=True,
                json_output=True,
                allow_real=False,
            )
        )
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        expect_exit(refused, 1, tag)
        doc = parse_json_document(refused.stdout)
        expected = {
            "ok": False,
            "error": {"code": "refused", "message": NEEDS_OPT_IN_MESSAGE},
        }
        if doc != expected:
            raise AssertionError(f"{tag}: refusal mismatch: {doc!r} != {expected!r}")
        if refused.stderr != NEEDS_OPT_IN_MESSAGE + "\n":
            raise AssertionError(f"{tag}: stderr mismatch: {refused.stderr[:400]!r}")
        if refused.requests:
            raise AssertionError(f"{tag}: missing opt-in made requests")

    after_state = sorted(p.name for p in empty_config.iterdir()) if empty_config.exists() else []
    if after_state != before_state:
        raise AssertionError(f"offline previous commands changed config: {after_state!r} != {before_state!r}")
    return {"dry_run": True, "help": True, "cancelled": True, "options": {}}


@case(
    "ATT-06-attempt-previous-empty-answers",
    "attempt previous sends an all-empty page as it stands and commits the previous page without an unanswered refusal",
    "ATT-06",
)
def att_06_attempt_previous_empty_answers(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    _rewrite_cursor(tc, path, _set_page_two)
    baseline = _decrypt_cursor(tc, path)
    current = _nav_body(_questions(page=2), page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    target = _nav_body(_questions(), page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, current, target, target_page=1)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-empty-answers", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:400]!r}")
    _assert_page_success(tc, data, tag, page=1, has_next=True, has_previous=False)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _goself_route(2, "0")),
            ("POST", NEXT_POST),
            ("GET", _goself_route(1, "1")),
        ],
        tag,
        cookies=cookies,
    )
    post = result.requests[2]
    fields = _checked_fields(_multipart_fields(post))
    values = dict(fields)
    if values.get("d2l_action") != "Update" or values.get("d2l_actionparam") != "2,1,2":
        raise AssertionError(f"{tag}: wrong previous action fields")
    if values.get("tAtom203_300_601") != "" or values.get("tAtom203_300_602") != "":
        raise AssertionError(f"{tag}: empty blank values were not sent as they stand")
    if any(name.startswith("tAtom201_") or name.startswith("tAtom202_") for name in values):
        raise AssertionError(f"{tag}: unchecked choices were unexpectedly posted")
    if values.get("z_c") != "0" or values.get("z_r101") != "0":
        raise AssertionError(f"{tag}: saved flags changed unexpectedly")
    _assert_one_ou(tag, NEXT_POST)
    _assert_cursor_state(
        tc,
        path,
        tag,
        {
            **baseline,
            "status": "active",
            "operation": None,
            "page": 1,
            "page_state": _page_state(1, 2, "0"),
        },
    )
    assert_no_secrets_in_result(result, secrets, tag)
    return {"empty_answers_sent": True, "page": 1}


@case(
    "ATT-06-attempt-previous-inline-handler",
    "attempt previous accepts the inline NavInfo handler and omits cfql/fromQB from the save URL",
    "ATT-06",
)
def att_06_attempt_previous_inline_handler(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    _rewrite_cursor(tc, path, _set_page_two)
    baseline = _decrypt_cursor(tc, path)
    handler = INLINE_PREVIOUS.format(1, 2)
    current = _nav_body(
        SECOND,
        page=2,
        extra=LEARNER_BUTTONS + PREVIOUS_BUTTON,
        previous_handler=handler,
    )
    target = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)
    _install_nav_routes(tc, current, target, target_page=1)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-inline", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    _assert_page_success(tc, data, tag, page=1, has_next=True, has_previous=False)
    post_path = SAVE_PATH + "?d2l_body_type=3&ou=10"
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _goself_route(2, "0")),
            ("POST", post_path),
            ("GET", _goself_route(1, "1")),
        ],
        tag,
        cookies=cookies,
    )
    _assert_one_ou(tag, post_path)
    _assert_cursor_state(
        tc,
        path,
        tag,
        {
            **baseline,
            "status": "active",
            "operation": None,
            "page": 1,
            "page_state": _page_state(1, 2, "0"),
        },
    )
    assert_no_secrets_in_result(result, secrets, tag)
    return {"inline": True, "single_ou": True}


@case(
    "ATT-06-attempt-previous-refusals",
    "attempt previous refuses first page, forward-only quizzes before page read, malformed handlers, missing protection and expired timers",
    "ATT-06",
)
def att_06_attempt_previous_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _decrypt_cursor(tc, path)

    # Page one has no previous page: whoami and the page read happen, then no POST.
    page_one = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    _install_nav_routes(tc, page_one, _nav_body(SECOND, page=2), target_page=2)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-first-page", ASSERT_PARITY)
    _assert_refusal(tc, result, tag, REFUSE_LEARNER_FIRST_PAGE)
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    if _decrypt_cursor(tc, path) != baseline:
        raise AssertionError(f"{tag}: first-page refusal changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)

    # Forward-only quizzes refuse before reading the page at all.
    def _forward_only(state: dict[str, Any]) -> None:
        _set_page_two(state)
        state["forward_only"] = True

    _rewrite_cursor(tc, path, _forward_only)
    folded_baseline = _decrypt_cursor(tc, path)
    current = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    _install_nav_routes(tc, current, _nav_body(ANSWERED, page=1), target_page=1)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-forward-only", ASSERT_PARITY)
    _assert_refusal(tc, result, tag, REFUSE_LEARNER_FIRST_PAGE)
    assert_requests(result, [("GET", WHOAMI_PATH)], tag, cookies=cookies)
    if _decrypt_cursor(tc, path) != folded_baseline:
        raise AssertionError(f"{tag}: forward-only refusal changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)

    # Reset to an ordinary page-two cursor for the remaining refusals.
    _reset_cursor(tc, path, baseline)
    _rewrite_cursor(tc, path, _set_page_two)
    page_two = _decrypt_cursor(tc, path)

    def _page_two_refusal(label: str, body: bytes, message: str) -> None:
        _install_nav_routes(tc, body, _nav_body(ANSWERED, page=1), target_page=1)
        result = tc.run(_nav_args(tc, "previous"))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_refusal(tc, result, tag, message)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _goself_route(2, "0"))],
            tag,
            cookies=cookies,
        )
        if _decrypt_cursor(tc, path) != page_two:
            raise AssertionError(f"{tag}: refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    _page_two_refusal(
        "previous-no-control",
        _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + NEXT_BUTTON),
        REFUSE_LEARNER_FIRST_PAGE,
    )
    _page_two_refusal(
        "previous-wrong-pages",
        _nav_body(
            SECOND,
            page=2,
            extra=LEARNER_BUTTONS + PREVIOUS_BUTTON,
            previous_handler="GoPreviousPage(2, 3, 0);;return false;",
        ),
        REFUSE_LEARNER_FORM,
    )
    _page_two_refusal(
        "previous-extra-script",
        _nav_body(
            SECOND,
            page=2,
            extra=LEARNER_BUTTONS + PREVIOUS_BUTTON,
            previous_handler="GoPreviousPage(1, 2, 0);;return false;steal();",
        ),
        REFUSE_LEARNER_FORM,
    )
    _page_two_refusal(
        "previous-inline-wrong-slashes",
        _nav_body(
            SECOND,
            page=2,
            extra=LEARNER_BUTTONS + PREVIOUS_BUTTON,
            previous_handler=(
                "var n=new D2L.NavInfo();n.action='Update';n.actionParam='2,1,2';n.target='saveFrame';"
                "n.navigation='/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l';"
                "Nav.Go(n, false, false);return false;"
            ),
        ),
        REFUSE_LEARNER_FORM,
    )
    _page_two_refusal(
        "previous-missing-protection",
        _nav_body(
            SECOND,
            page=2,
            extra=LEARNER_BUTTONS + PREVIOUS_BUTTON,
            protected=False,
        ),
        REFUSE_PAGE_PROTECTION,
    )

    # An expired timer refuses before any network request.
    _reset_cursor(tc, path, baseline)

    def _expire(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": time.time() - 10,
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    _rewrite_cursor(tc, path, _expire)
    expired_raw = path.read_bytes()
    _install_nav_routes(tc, current, _nav_body(ANSWERED, page=1), target_page=1)
    result = tc.run(_nav_args(tc, "previous"))
    tag = _assertion_label(tc, "previous-time-up", ASSERT_PARITY)
    _assert_start_error(
        tc,
        result,
        tag,
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if result.requests:
        raise AssertionError(f"{tag}: time-up previous made requests")
    if path.read_bytes() != expired_raw:
        raise AssertionError(f"{tag}: time-up previous changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"refusals": 8, "posted": 0}


@case(
    "ATT-06-attempt-previous-unknown-outcome",
    "attempt previous reports an unverified retreat once, leaves the cursor uncertain and never retries",
    "ATT-06",
)
def att_06_attempt_previous_unknown_outcome(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    _rewrite_cursor(tc, path, _set_page_two)
    baseline = _decrypt_cursor(tc, path)
    current = _nav_body(SECOND, page=2, extra=LEARNER_BUTTONS + PREVIOUS_BUTTON)
    good_target = _nav_body(ANSWERED, page=1, extra=LEARNER_BUTTONS + NEXT_BUTTON)

    def _unknown(
        label: str,
        *,
        post_reply: Any = None,
        target_body: bytes | None = good_target,
        target_reply: Any = None,
        target_gets: int,
    ) -> None:
        _reset_cursor(tc, path, baseline)
        _install_nav_routes(
            tc,
            current,
            target_body,
            target_page=1,
            post_reply=post_reply,
            target_reply=target_reply,
        )
        result = tc.run(_nav_args(tc, "previous"))
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            tag,
            classification=ASSERT_PARITY,
            native_code="unknown_outcome",
            native_message=ADVANCE_UNKNOWN_MESSAGE,
            reference_message=ADVANCE_UNKNOWN_MESSAGE,
        )
        expected = [("GET", WHOAMI_PATH), ("GET", _goself_route(2, "0")), ("POST", NEXT_POST)]
        if target_gets:
            expected.append(("GET", _goself_route(1, "1")))
        assert_requests(result, expected, tag, cookies=cookies)
        _assert_cursor_state(
            tc,
            path,
            tag,
            {**baseline, "status": "uncertain", "operation": "previous"},
        )
        assert_no_secrets_in_result(result, secrets, tag)

    _unknown(
        "previous-post-server-error",
        post_reply=text_reply(_reload_reply(1).decode("utf-8"), status=500, content_type="text/html; charset=utf-8"),
        target_gets=0,
    )
    _unknown(
        "previous-post-wrong-marker",
        post_reply=text_reply(_saved_reply().decode("utf-8"), content_type="text/html; charset=utf-8"),
        target_gets=0,
    )
    _unknown(
        "previous-readback-invalid-page",
        target_body=current,
        target_gets=1,
    )
    _unknown(
        "previous-readback-http-error",
        target_reply=text_reply("unavailable", status=500, content_type="text/html; charset=utf-8"),
        target_gets=1,
    )
    return {"unknown_cases": 4, "posts": 4}
