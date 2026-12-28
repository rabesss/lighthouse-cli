"""Differential cases for saving learner quiz answers and moving Next (ATT-04)."""
from __future__ import annotations

import copy
import fcntl
import json
import os
import re
import time
from html import escape
from typing import Any, Callable
from urllib.parse import parse_qs

from auth_parity.harness import DEFAULT_PASSPHRASE, Reply, parse_json_document
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    BUSY_LOCK_MESSAGE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _decrypt_cursor,
    _multipart_fields,
    _page_route,
    _timer_route,
)
from write_parity.cases_attempt_page import (
    ENCODED_SCOPES,
    NOT_OPEN_MESSAGE,
    OTHER_ACCOUNT_MESSAGE,
    POSTED_SCOPES,
    REOPEN_MESSAGE,
    SUBMITTED_MESSAGE,
    SUBMIT_UNVERIFIED_MESSAGE,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.cases_attempt_timed import TIME_UP_MESSAGE
from write_parity.support import (
    USAGE_MESSAGE,
    TtyAction,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    stderr_error_line,
    text_reply,
)

CASES, case = case_registry()

SAVE_PATH = "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"
AUTOSAVE_ROUTE = f"{SAVE_PATH}?d2l_body_type=3&ou=10&fromQB=0"
NEXT_POST_ROUTE = f"{SAVE_PATH}?cfql=0&fromQB=0&d2l_body_type=3&ou=10"
SAVE_UNKNOWN_MESSAGE = "Answer save could not be verified. Read the page before retrying."
ADVANCE_UNKNOWN_MESSAGE = (
    "Page change could not be verified. Run attempt start to reopen the attempt where Brightspace has it."
)
SAVE_UNVERIFIED_MESSAGE = (
    "The last answer save could not be verified. Run attempt page to read what Brightspace stored."
)
OLDER_CURSOR_MESSAGE = (
    "This attempt was opened by an older CLI version. Run attempt start to continue it."
)
ANSWERS_MESSAGE = (
    "Answers must be a JSON object mapping each question id to a choice id, a list of option ids, "
    'or a list of blank texts, e.g. {"101": "o2"}.'
)
GRADED_OPT_IN_MESSAGE = (
    "Refusing to change a graded attempt without --allow-real-graded-attempt. "
    "Pass --allow-real-graded-attempt to confirm this remote write."
)
NEEDS_YES_MESSAGE = "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
REFUSE_LEARNER_FORM = (
    "This quiz page is not one the CLI can send as a browser would, so nothing was sent. "
    "Answer it in Brightspace in a browser."
)
REFUSE_PAGE_PROTECTION = "Form protection could not be read from the quiz page. Nothing was sent."
REFUSE_LEARNER_UNSUPPORTED = (
    "This page has a question the CLI cannot answer yet, so its form cannot be sent. "
    "Answer this page and finish the attempt in Brightspace in a browser."
)
REFUSE_LEARNER_NOT_ON_PAGE = "That question is not on the current page."
REFUSE_NOT_A_CHOICE = "That choice is not an option for this question."
REFUSE_ANSWER_SHAPE = (
    "Answer a single-choice question with one choice id, a multi-select question with "
    "a list of option ids and a fill-in-the-blank question with one text per blank."
)
REFUSE_BLANK_TEXT = "Each blank takes one line of printable text of at most 1000 characters."
REFUSE_LEARNER_LAST_PAGE = "This is the last page. Submit the quiz instead."
REFUSE_LEARNER_UNANSWERED = (
    "This page has unanswered questions. Answer them, or explicitly allow leaving them unanswered."
)
REFERENCE_INVALID = "The saved quiz attempt checkpoint is invalid. Run attempt start to replace it."
CHECKPOINT_INVALID_MESSAGE = (
    "The saved quiz attempt record is invalid. No Brightspace request was sent. "
    "Keep the saved record and check the attempt in Brightspace before taking further action."
)

SCOPES = {"3": ["grid"], "1": ["pagenum"], "2": ["lcs"]}
STATE_JSON = json.dumps([SCOPES, []])
LEARNER_BUTTONS = (
    '<button type="button" class="d2l-button d2l-hidden">Save All Responses</button>'
    '<button type="button" primary="" class="d2l-button">Submit Quiz</button>'
)
NEXT = '<button type="button" class="d2l-button" id="z_x">Next Page</button>'


def _answer_args(
    tc: Any,
    answers: str,
    *,
    next_page: bool = False,
    allow_unanswered: bool = False,
    yes: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    allow_real: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    argv = ["student", "attempt", "answer", "10", "20", "--answers", answers]
    if next_page:
        argv.append("--next")
    if allow_unanswered:
        argv.append("--allow-unanswered")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if json_output:
        argv.append("--json")
    if tc.is_native and allow_real:
        argv.append("--allow-real-graded-attempt")
    argv.extend(extra)
    return argv


def _hidden_inputs(pairs: list[tuple[str, str]]) -> str:
    return "".join(
        f'<input type="hidden" name="{escape(key, quote=True)}" value="{escape(value, quote=True)}">'
        for key, value in pairs
    )


def _metadata(number: int, page: int, saved: str) -> str:
    values = {
        "object-id": str(100 + number),
        "autosave-question-num": str(number),
        "autosave-page": str(page),
        "autosave-tid": str(200 + number),
        "autosave-tvid": "300",
        "autosave-is-saved": saved,
    }
    return "".join(
        f'<div class="d2l-quiz-question-{key}"><input type="hidden" value="{escape(value, quote=True)}"></div>'
        for key, value in values.items()
    )


def _learner_question(
    number: int, options: str, *, prompt: str = "Pick the right answer.", saved: str = "False", page: int = 1
) -> str:
    lead = (
        f'<div><d2l-html-block html="{escape(prompt, quote=True)}"></d2l-html-block></div>'
        if prompt
        else ""
    )
    return (
        '<div class="d2l-quiz-question-autosave-container">'
        f"{_metadata(number, page, saved)}{lead}"
        f"<fieldset><legend>Question {number} options:</legend>{options}</fieldset></div>"
    )


def _radios(number: int, values: list[str], *, checked: tuple[str, ...] = ()) -> str:
    group = f"tAtom{200 + number}_300"
    return "<table>" + "".join(
        f'<tr><td><input type="radio" name="{group}" id="{group}_{value}_id" value="{value}"'
        f'{" checked" if value in checked else ""}></td>'
        f'<td><d2l-html-block html="&lt;p&gt;Answer {value}&lt;/p&gt;"></d2l-html-block></td></tr>'
        for value in values
    ) + "</table>"


def _checkboxes(number: int, options: list[str], *, checked: tuple[str, ...] = ()) -> str:
    group = f"tAtom{200 + number}_300"
    return "<table>" + "".join(
        f'<tr><td><input type="checkbox" name="{group}_{option}" id="{group}_{option}_id" value="1"'
        f'{" checked" if option in checked else ""}></td>'
        f'<td><label for="{group}_{option}_id">Option {option}</label></td></tr>'
        for option in options
    ) + "</table>"


def _segment(text: str) -> str:
    return f'<d2l-html-block html="{escape(text, quote=True)}" inline=""></d2l-html-block>'


def _blank(number: int, blank_id: str, value: str = "") -> str:
    return (
        f'<input type="text" name="tAtom{200 + number}_300_{blank_id}" title="Answer" '
        f'value="{escape(value, quote=True)}">'
    )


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
    )
    return (
        _learner_question(1, _radios(1, ["o1", "o2"], checked=sc), saved=saved[0], page=page)
        + _learner_question(2, _checkboxes(2, ["o11", "o12", "o13"], checked=ms), saved=saved[1], page=page)
        + _learner_question(3, options, prompt="", saved=saved[2], page=page)
    )


def _bootstrap() -> bytes:
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return f'<script>const graph={{"1":{json.dumps(record)}}};</script>'.encode()


def _saved_flags(content: str) -> dict[int, str]:
    ids = re.findall(r'object-id"><input type="hidden" value="(\d+)"', content)
    saved = re.findall(r'autosave-is-saved"><input type="hidden" value="(\w+)"', content)
    return {int(qid): "1" if value == "True" else "0" for qid, value in zip(ids, saved, strict=True)}


def _page_body(
    content: str,
    *,
    page: int = 1,
    extra: str = LEARNER_BUTTONS,
    protected: bool = True,
    flags: dict[int, str] | None = None,
    count: str | None = None,
    race: str | None = "False",
    fetch: str | None = "false",
    state: str | None = None,
    page_id: int | None = 4242,
    next_handler: str | None = None,
    previous_handler: str | None = None,
    controls: dict[str, list[object]] | None = None,
    control_map: str | None = None,
    after: str = "",
) -> bytes:
    marks = dict.fromkeys(range(101, 105), "0") | _saved_flags(content) | (flags or {})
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
        ("z_c", str(sum(value == "1" for value in marks.values())) if count is None else count),
        ("z_d", "4"),
        ("timeLimitFromQuiz", "30"),
    ]
    tail = [*((f"z_r{qid}", value) for qid, value in marks.items()), ("QuizTabId", "")]
    end = [
        ("d2l_controlMap", json.dumps([cm0, cm1]) if control_map is None else control_map),
        ("d2l_state", json.dumps([SCOPES, []]) if state is None else state),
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
    if race is not None:
        scripts += (
            "<script>function GoNextPage(isFO, currPg, newPg, isPreviewFromQB) {\r\n"
            f"\tconst isForwardOnlyDialogRaceConditionFlagEnabled = '{race}' === 'True';\r\n"
            "}</script>"
        )
    page_html = (
        f"<form>{_hidden_inputs(head)}{content}{_hidden_inputs(tail)}{extra}"
        f"{_hidden_inputs(end)}</form>{scripts}{after}"
    )
    return page_html.encode() + (_bootstrap() if protected else b"")


def _onload(*calls: str) -> bytes:
    lines = "".join(f"\r\n\t\t{call};" for call in calls)
    return (
        "<html><head><script>function d2l_Onload() {\r\n"
        "\tD2L.WebComponentsReady.then(function() {\r\n"
        "\t\tUI.OnPageLoad().Trigger();" + lines
        + "\r\n\t});\r\n}</script></head>"
        '<body onload="d2l_Onload();"></body></html>'
    ).encode()


def _saved_reply(saved: str, unsaved: str = "") -> bytes:
    return _onload(
        f"parent.infoFrame.UpdateSaved('{saved}','{unsaved}')",
        f"parent.pageFrame.UpdateSaved('{saved}','{unsaved}', '','true')",
    )


def _reload_reply(target: int) -> bytes:
    return _onload(
        f"parent.infoFrame.DoReload({target})",
        f"parent.pageFrame.DoReload({target},'','true')",
    )


def _control_map_prev(*, has_next: bool = False, has_prev: bool = False) -> str:
    cm0 = {"hd_savedquestions": "z_c"}
    cm0.update({f"hdn_resp_{qid}": f"z_r{qid}" for qid in range(101, 105)})
    if has_prev:
        cm0["btn_previous"] = "z_y"
    cm1: dict[str, Any] = {"lblatom": {"ctl_2": "z_l"}}
    if has_next:
        cm1["btn_next"] = {"ctl_1": "z_x"}
    return json.dumps({"ID": cm0, "SID": cm1}, separators=(",", ":"))


CONTROL_MAP = json.dumps(
    [
        {
            "hd_savedquestions": ["z_c", "Hidden", [], {}, 0, 1],
            **{f"hdn_resp_{qid}": [f"z_r{qid}", "Hidden", [], {}, 0, 1] for qid in range(101, 105)},
        },
        {"lblatom": {"ctl_2": ["z_l", "RichText", [], {}, 0, 0]}},
    ]
)


class _Page:
    def __init__(
        self,
        *,
        page: int = 1,
        sc: tuple[str, ...] = (),
        ms: tuple[str, ...] = (),
        fb: tuple[str, str] = ("", ""),
        saved: tuple[bool, bool, bool] = (False, False, False),
        extra: str = LEARNER_BUTTONS,
        protected: bool = True,
        flags: dict[int, str] | None = None,
        count: str | None = None,
        race: str = "False",
        fetch: str = "false",
        page_id: int | None = 4242,
        next_handler: str | None = None,
        after: str = "",
    ) -> None:
        self.page = page
        self.sc = sc
        self.ms = ms
        self.fb = fb
        self.saved = list(saved)
        self.extra = extra
        self.protected = protected
        self.flag_override = flags or {}
        self.count_override = count
        self.race = race
        self.fetch = fetch
        self.page_id = page_id
        self.next_handler = next_handler
        self.after = after
        self.posts: list[list[tuple[str, str]]] = []
        self.post_hook: Callable[[_Page, Any, int, tuple[str, ...], dict[str, str]], Reply | None] | None = None
        self.marker_mode = "normal"

    def saved_text(self, qid: int) -> str:
        return "True" if self.saved[qid - 101] else "False"

    def content(self) -> str:
        return _questions(
            page=self.page,
            sc=self.sc,
            ms=self.ms,
            fb=self.fb,
            saved=tuple(self.saved_text(qid) for qid in (101, 102, 103)),  # type: ignore[arg-type]
        )

    def body(self) -> bytes:
        return _page_body(
            self.content(),
            page=self.page,
            extra=self.extra,
            protected=self.protected,
            flags=self.flag_override or None,
            count=self.count_override,
            race=self.race,
            fetch=self.fetch,
            page_id=self.page_id,
            next_handler=self.next_handler,
            after=self.after,
        )

    def submitted_value(self, qid: int, fields: dict[str, str]) -> tuple[str, ...]:
        if qid == 101:
            choice = fields.get("tAtom201_300", "")
            return (choice,) if choice else ()
        if qid == 102:
            return tuple(opt for opt in ("o11", "o12", "o13") if f"tAtom202_300_{opt}" in fields)
        return (fields.get("tAtom203_300_601", ""), fields.get("tAtom203_300_602", ""))

    def apply_value(self, qid: int, value: tuple[str, ...]) -> None:
        if qid == 101:
            self.sc = value
        elif qid == 102:
            self.ms = value
        else:
            self.fb = (value[0], value[1]) if len(value) == 2 else ("", "")
        self.saved[qid - 101] = any(value)

    def handle_save(self, request: Any) -> Reply:
        fields = _multipart_fields(request)
        self.posts.append(fields)
        values = dict(fields)
        action = values.get("d2l_actionparam", "")
        parts = action.split(",")
        if len(parts) < 5 or parts[0] != "3":
            return text_reply("unexpected action", status=500)
        ordinal = int(parts[4])
        qid = 100 + ordinal
        value = self.submitted_value(qid, values)
        if self.post_hook is not None:
            override = self.post_hook(self, request, qid, value, values)
            if override is not None:
                return override
        self.apply_value(qid, value)
        if any(value):
            return text_reply(_saved_reply(str(qid)).decode("utf-8"), content_type="text/html; charset=utf-8")
        if self.marker_mode == "empty":
            return text_reply(_saved_reply("").decode("utf-8"), content_type="text/html; charset=utf-8")
        return text_reply(
            _saved_reply("", str(qid)).decode("utf-8"), content_type="text/html; charset=utf-8"
        )


def _install_answer_routes(
    tc: Any,
    page1: _Page,
    *,
    page2: _Page | None = None,
    page1_reply: Callable[[Any], Reply] | None = None,
    page2_reply: Callable[[Any], Reply] | None = None,
    whoami: int = 4242,
    whoami_reply: Any = None,
    change_post: Callable[[Any], Reply] | None = None,
    change_posts: list[list[tuple[str, str]]] | None = None,
) -> None:
    def page_route(request: Any) -> Reply:
        query = parse_qs(request.query, keep_blank_values=True)
        pg = int(query.get("pg", ["1"])[0])
        if pg == 2 and page2 is not None:
            if page2_reply is not None:
                return page2_reply(request)
            return text_reply(page2.body().decode("utf-8"), content_type="text/html; charset=utf-8")
        if page1_reply is not None:
            return page1_reply(request)
        return text_reply(page1.body().decode("utf-8"), content_type="text/html; charset=utf-8")

    def save_route(request: Any) -> Reply:
        query = parse_qs(request.query, keep_blank_values=True)
        if "cfql" in query:
            if change_posts is not None:
                change_posts.append(_multipart_fields(request))
            if change_post is not None:
                return change_post(request)
            return text_reply(
                _reload_reply(2).decode("utf-8"), content_type="text/html; charset=utf-8"
            )
        return page1.handle_save(request)

    actor_reply = whoami_reply if whoami_reply is not None else json_reply({"Identifier": whoami})
    routes = {
        ("GET", WHOAMI_PATH): actor_reply,
        ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"): page_route,
        ("POST", SAVE_PATH): save_route,
    }
    install_routes(tc, routes)


def _expected_page(
    page: _Page,
    *,
    has_next: bool = False,
    has_previous: bool = False,
    timer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sc = page.sc[0] if page.sc else None
    selected_ms = [opt for opt in ("o11", "o12", "o13") if opt in page.ms]
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page.page,
        "questions": [
            {
                "question_id": 101,
                "number": 1,
                "text": "Pick the right answer.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Answer o1"},
                    {"choice_id": "o2", "text": "Answer o2"},
                ],
                "selected_choice_ids": [sc] if sc else [],
                "blanks": [],
                "images": [],
                "saved": page.saved[0],
            },
            {
                "question_id": 102,
                "number": 2,
                "text": "Pick the right answer.",
                "kind": "multi-select",
                "supported": True,
                "choices": [
                    {"choice_id": "o11", "text": "Option o11"},
                    {"choice_id": "o12", "text": "Option o12"},
                    {"choice_id": "o13", "text": "Option o13"},
                ],
                "selected_choice_ids": selected_ms,
                "blanks": [],
                "images": [],
                "saved": page.saved[1],
            },
            {
                "question_id": 103,
                "number": 3,
                "text": "Two plus two is (blank 1) and three plus three is (blank 2)",
                "kind": "fill-blank",
                "supported": True,
                "choices": [],
                "selected_choice_ids": [],
                "blanks": [
                    {"blank_id": "601", "number": 1, "value": page.fb[0]},
                    {"blank_id": "602", "number": 2, "value": page.fb[1]},
                ],
                "images": [],
                "saved": page.saved[2],
            },
        ],
        "has_next_control": has_next,
        "has_previous_control": has_previous,
        "timer": timer,
    }


def _assert_answer_error(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    code: str | None = None,
) -> None:
    tagged = _assertion_label(tc, label, ASSERT_PARITY)
    expect_exit(result, 1, tagged)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"{tagged}: native failure envelope mismatch: {doc!r}")
        error = doc.get("error")
        if not isinstance(error, dict) or error.get("message") != message:
            raise AssertionError(f"{tagged}: native error mismatch: {doc!r}")
        if code is not None and error.get("code") != code:
            raise AssertionError(f"{tagged}: native error code mismatch: {error!r} != {code!r}")
    else:
        if not isinstance(doc, dict) or doc.get("error") != message:
            raise AssertionError(f"{tagged}: reference error mismatch: {doc!r}")
        if doc.get("mode") != "learner" or doc.get("course_id") != 10 or doc.get("quiz_id") != 20:
            raise AssertionError(f"{tagged}: reference error envelope mismatch: {doc!r}")
    if stderr_error_line(result) != message:
        raise AssertionError(
            f"{tagged}: stderr mismatch: {stderr_error_line(result)!r} != {message!r}"
        )


def _normalized_fields(fields: list[tuple[str, str]], *, first_code: int | None = None) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for key, value in fields:
        if key == "d2l_hitCode":
            if not re.fullmatch(r"1234567890[0-9]+", value):
                raise AssertionError(f"unexpected hit code {value!r}")
            if first_code is not None and not value.endswith(str(first_code)):
                raise AssertionError(f"hit code {value!r} does not end with counter {first_code}")
            value = "HIT"
        result.append((key, value))
    return result


def _assert_autosave_post(
    request: Any,
    expected_action: str,
    expected_fields: list[tuple[str, str]],
    label: str,
    *,
    counter: int,
    referer_path: str,
) -> None:
    if request.headers.get("origin") != ORIGIN:
        raise AssertionError(f"{label}: POST Origin mismatch: {request.headers.get('origin')!r}")
    if request.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: POST lacks Upgrade-Insecure-Requests")
    if request.headers.get("cache-control") != "max-age=0":
        raise AssertionError(f"{label}: POST lacks Cache-Control max-age=0")
    if request.headers.get("referer") != ORIGIN + referer_path:
        raise AssertionError(f"{label}: POST Referer mismatch: {request.headers.get('referer')!r}")
    if request.headers.get("x-csrf-token"):
        raise AssertionError(f"{label}: POST unexpectedly carried X-Csrf-Token")
    fields = _normalized_fields(_multipart_fields(request), first_code=counter)
    if dict(fields).get("d2l_actionparam") != expected_action:
        raise AssertionError(
            f"{label}: actionparam mismatch: {dict(fields).get('d2l_actionparam')!r} != {expected_action!r}"
        )
    if fields != expected_fields:
        raise AssertionError(f"{label}: multipart fields mismatch: {fields!r} != {expected_fields!r}")


@case(
    "ATT-04-answer-cli-help-parse-dry-run",
    "attempt answer help, option parsing, malformed answers and dry-run are offline and match both CLIs",
    "ATT-04",
)
def att_04_answer_cli_help_parse_dry_run(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    help_result = tc.run(["student", "attempt", "answer", "--help"])
    expect_exit(help_result, 0, "answer help")
    if help_result.stderr != "":
        raise AssertionError(f"answer help wrote stderr: {help_result.stderr[:300]!r}")
    flattened_help = " ".join(help_result.stdout.split())
    for fragment in (
        "Usage:",
        "--answers",
        "--next",
        "--allow-unanswered",
        "--yes",
        "--dry-run",
        "--json",
        "--help",
        "one request per changed answer",
        '{"101": "o2", "102": ["o5", "o7"], "103": ["4"]}',
    ):
        if fragment not in flattened_help:
            raise AssertionError(f"answer help lacks {fragment!r}: {help_result.stdout[:500]!r}")
    if tc.is_native:
        if "--allow-real-graded-attempt" not in help_result.stdout:
            raise AssertionError("native answer help lacks opt-in flag")
    elif "--allow-real-graded-attempt" in help_result.stdout:
        raise AssertionError("reference answer help unexpectedly lists native opt-in")
    if help_result.requests:
        raise AssertionError("answer help contacted the fixture")

    dry = tc.run(
        _answer_args(
            tc,
            '{"101": "o2", "102": ["o13", "o11"], "103": ["four", "six"]}',
            next_page=True,
            allow_unanswered=True,
            dry_run=True,
            json_output=True,
            allow_real=False,
        )
    )
    tag = _assertion_label(tc, "answer-dry-run", ASSERT_PARITY)
    data = parse_success(tc, dry, tag)
    expected = {
        "mode": "learner",
        "operation": "answer",
        "course_id": 10,
        "quiz_id": 20,
        "dry_run": True,
        "options": {
            "answers": {"101": "o2", "102": ["o13", "o11"], "103": ["four", "six"]},
            "advance": True,
            "allow_unanswered": True,
        },
    }
    if data != expected:
        raise AssertionError(f"{tag}: dry-run mismatch: {data!r} != {expected!r}")
    if dry.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {dry.stderr[:300]!r}")
    if dry.requests:
        raise AssertionError(f"{tag}: dry-run contacted the fixture")
    assert_no_secrets_in_result(dry, secrets, tag)

    malformed = [
        "",
        "[]",
        "{}",
        '{"101": 2}',
        '{"101": [["o1"]]}',
        '{"0": "o1"}',
        '{"0101": "o1"}',
        '{"101": "o1", "101": "o2"}',
        '{"1000000000000000000": "o1"}',
    ]
    for index, text in enumerate(malformed):
        for dry_run in (True, False):
            result = tc.run(
                _answer_args(tc, text, yes=True, dry_run=dry_run, json_output=True, allow_real=True)
            )
            _assert_answer_error(
                tc, result, f"malformed-{index}-dry-{dry_run}", ANSWERS_MESSAGE, code="validation"
            )
            if result.requests:
                raise AssertionError(f"malformed-{index}: contacted the fixture")
    assert_no_secrets_in_result(dry, secrets, "answer-cli")

    usage_cases = [
        ["student", "attempt", "answer", "10", "20"],
        ["student", "attempt", "answer", "0", "20", "--answers", '{"101": "o2"}'],
        ["student", "attempt", "answer", "10", "x", "--answers", '{"101": "o2"}'],
        ["student", "attempt", "answer", "10", "20", "--answers"],
        ["student", "attempt", "answer", "10", "20", "--answers", '{"101": "o2"}', "--bogus"],
        ["student", "attempt", "answer", "10", "20", "--answers", '{"101": "o2"}', "extra"],
    ]
    for index, argv in enumerate(usage_cases):
        result = tc.run(argv)
        tag = _assertion_label(tc, f"usage-{index}", ASSERT_PARITY)
        expect_exit(result, 2, tag)
        if result.stdout != "":
            raise AssertionError(f"{tag}: usage wrote stdout: {result.stdout[:300]!r}")
        if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
            raise AssertionError(f"{tag}: stderr lacks sanitized usage: {result.stderr[:400]!r}")
        if result.requests:
            raise AssertionError(f"{tag}: usage contacted the fixture")
    return {"help": True, "dry_run": data, "malformed": len(malformed), "usage": len(usage_cases)}


@case(
    "ATT-04-answer-save-multipart-readback",
    "attempt answer saves changed questions one at a time in page order, posting the exact browser form and verifying readback",
    "ATT-04",
)
def att_04_answer_save_multipart_readback(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    page = _Page(saved=(False, False, False))
    _install_answer_routes(tc, page)
    answers = '{"103": ["four", "six"], "101": "o2", "102": ["o13", "o11"]}'
    result = tc.run(_answer_args(tc, answers, yes=True, json_output=True))
    tag = _assertion_label(tc, "answer-save-multipart", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected_page = _expected_page(page)
    if data != expected_page:
        raise AssertionError(f"{tag}: page data mismatch: {data!r} != {expected_page!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        tag,
        cookies=cookies,
    )
    page_path = _page_route(1, 30)
    for request in result.requests[1:]:
        if request.headers.get("cookie") is None and request.cookies != cookies:
            raise AssertionError(f"{tag}: request cookies mismatch")
    for get_request in (result.requests[1], result.requests[3], result.requests[5], result.requests[7]):
        if get_request.headers.get("cache-control") != "max-age=0":
            raise AssertionError(f"{tag}: readback GET lacks Cache-Control max-age=0")
        if get_request.headers.get("upgrade-insecure-requests") != "1":
            raise AssertionError(f"{tag}: readback GET lacks Upgrade-Insecure-Requests")
        if get_request.headers.get("referer") != ORIGIN + "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l?qi=20&ai=30&isprv=&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0&cft=&d2l_body_type=1&ou=10":
            raise AssertionError(f"{tag}: readback GET Referer mismatch: {get_request.headers.get('referer')!r}")

    def head(
        action: str,
        prev: str,
        count: str,
        flags: tuple[str, str, str],
        controls: list[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        return [
            ("d2l_action", "Update"),
            ("d2l_actionparam", action),
            ("d2l_hitCode", "HIT"),
            ("d2l_rf", ""),
            ("d2l_controlMapPrev", prev),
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
            ("z_c", count),
            ("z_d", "4"),
            ("timeLimitFromQuiz", "30"),
            *controls,
            ("z_r101", flags[0]),
            ("z_r102", flags[1]),
            ("z_r103", flags[2]),
            ("z_r104", "0"),
            ("QuizTabId", TAB_ID),
            ("d2l_controlMap", CONTROL_MAP),
            ("d2l_state", STATE_JSON),
            ("d2l_referrer", "SESSION_SENTINEL"),
            ("d2l_multiedit", '{"Controls":[]}'),
            ("d2l_stateScopes", POSTED_SCOPES),
            ("d2l_stateGroups", ""),
            ("d2l_statePageId", "4242"),
        ]

    q3_empty = [("tAtom203_300_601", ""), ("tAtom203_300_602", "")]
    q3_filled = [("tAtom203_300_601", "four"), ("tAtom203_300_602", "six")]
    prev = _control_map_prev()
    _assert_autosave_post(
        result.requests[2],
        "3,1,201,300,1",
        head(
            "3,1,201,300,1",
            prev,
            "0",
            ("0", "0", "0"),
            [("tAtom201_300", "o2"), *q3_empty],
        ),
        f"{tag}-post101",
        counter=2,
        referer_path=page_path,
    )
    _assert_autosave_post(
        result.requests[4],
        "3,1,202,300,2",
        head(
            "3,1,202,300,2",
            prev,
            "1",
            ("1", "0", "0"),
            [
                ("tAtom201_300", "o2"),
                ("tAtom202_300_o11", "1"),
                ("tAtom202_300_o13", "1"),
                *q3_empty,
            ],
        ),
        f"{tag}-post102",
        counter=3,
        referer_path=page_path,
    )
    _assert_autosave_post(
        result.requests[6],
        "3,1,203,300,3",
        head(
            "3,1,203,300,3",
            prev,
            "2",
            ("1", "1", "0"),
            [
                ("tAtom201_300", "o2"),
                ("tAtom202_300_o11", "1"),
                ("tAtom202_300_o13", "1"),
                *q3_filled,
            ],
        ),
        f"{tag}-post103",
        counter=4,
        referer_path=page_path,
    )
    state = _decrypt_cursor(tc, path)
    expected_state = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": 1,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    if state != expected_state:
        raise AssertionError(f"{tag}: cursor state mismatch: {state!r} != {expected_state!r}")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: cursor mode changed")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": 8, "posts": 3, "page": data, "cursor": state}


@case(
    "ATT-04-answer-unchanged-cleared-and-saved-flags",
    "attempt answer skips unchanged saved answers, saves changed or unsaved answers, and clears answers with accepted markers",
    "ATT-04",
)
def att_04_answer_unchanged_cleared_and_saved_flags(tc: Any) -> dict[str, Any]:
    _path, cookies, secrets, _ = _start_cursor(tc)
    page = _Page(
        sc=("o2",),
        ms=("o11", "o13"),
        fb=("four", "six"),
        saved=(True, True, True),
    )
    _install_answer_routes(tc, page)
    repeat = tc.run(
        _answer_args(tc, '{"101": "o2", "102": ["o11", "o13"], "103": ["four", "six"]}', yes=True, json_output=True)
    )
    repeat_tag = _assertion_label(tc, "answer-repeat", ASSERT_PARITY)
    data = parse_success(tc, repeat, repeat_tag)
    if data != _expected_page(page):
        raise AssertionError(f"{repeat_tag}: repeat page mismatch: {data!r}")
    assert_requests(
        repeat,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        repeat_tag,
        cookies=cookies,
    )
    if page.posts:
        raise AssertionError(f"{repeat_tag}: unchanged saved answers were POSTed")

    changed = _Page(
        sc=("o2",),
        ms=("o11", "o13"),
        fb=("four", "six"),
        saved=(True, True, True),
    )
    _install_answer_routes(tc, changed)
    one = tc.run(_answer_args(tc, '{"101": "o1"}', yes=True, json_output=True))
    one_tag = _assertion_label(tc, "answer-one-changed", ASSERT_PARITY)
    one_data = parse_success(tc, one, one_tag)
    if one_data != _expected_page(changed):
        raise AssertionError(f"{one_tag}: changed page mismatch: {one_data!r}")
    assert_requests(
        one,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        one_tag,
        cookies=cookies,
    )
    fields = _normalized_fields(changed.posts[0], first_code=2)
    expected_fields = dict(fields)
    if (
        expected_fields.get("d2l_actionparam") != "3,1,201,300,1"
        or expected_fields.get("z_c") != "3"
        or expected_fields.get("z_r101") != "1"
        or expected_fields.get("tAtom201_300") != "o1"
        or expected_fields.get("tAtom202_300_o11") != "1"
        or expected_fields.get("tAtom202_300_o13") != "1"
        or expected_fields.get("tAtom203_300_601") != "four"
        or expected_fields.get("tAtom203_300_602") != "six"
    ):
        raise AssertionError(f"{one_tag}: changed POST field mismatch: {fields!r}")

    unsaved = _Page(sc=("o2",), ms=(), fb=("", ""), saved=(False, False, False))
    _install_answer_routes(tc, unsaved)
    resend = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
    resend_tag = _assertion_label(tc, "answer-unsaved-same-value", ASSERT_PARITY)
    resend_data = parse_success(tc, resend, resend_tag)
    if resend_data != _expected_page(unsaved) or len(unsaved.posts) != 1:
        raise AssertionError(
            f"{resend_tag}: unsaved page was not posted once: posts={len(unsaved.posts)}, data={resend_data!r}"
        )

    cleared = _Page(
        sc=("o2",),
        ms=("o12",),
        fb=("four", "six"),
        saved=(True, True, True),
    )
    _install_answer_routes(tc, cleared)
    clear_result = tc.run(
        _answer_args(tc, '{"103": ["", ""], "102": []}', yes=True, json_output=True)
    )
    clear_tag = _assertion_label(tc, "answer-cleared", ASSERT_PARITY)
    clear_data = parse_success(tc, clear_result, clear_tag)
    if clear_data != _expected_page(cleared):
        raise AssertionError(f"{clear_tag}: cleared page mismatch: {clear_data!r}")
    assert_requests(
        clear_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
        ],
        clear_tag,
        cookies=cookies,
    )
    if [dict(_multipart_fields(req))["d2l_actionparam"] for req in (clear_result.requests[2], clear_result.requests[4])] != [
        "3,1,202,300,2",
        "3,1,203,300,3",
    ]:
        raise AssertionError(f"{clear_tag}: cleared save order mismatch")
    if cleared.saved != [True, False, False]:
        raise AssertionError(f"{clear_tag}: server saved flags did not clear: {cleared.saved!r}")

    empty_marker = _Page(ms=("o12",), saved=(False, False, False))
    empty_marker.marker_mode = "empty"
    _install_answer_routes(tc, empty_marker)
    empty_result = tc.run(_answer_args(tc, '{"102": []}', yes=True, json_output=True))
    empty_tag = _assertion_label(tc, "answer-empty-marker", ASSERT_PARITY)
    empty_data = parse_success(tc, empty_result, empty_tag)
    if empty_data != _expected_page(empty_marker):
        raise AssertionError(f"{empty_tag}: empty marker page mismatch: {empty_data!r}")
    assert_no_secrets_in_result(repeat, secrets, repeat_tag)
    return {"repeat_posts": 0, "changed_posts": 1, "clear_order": [102, 103], "empty_marker": True}


@case(
    "ATT-04-answer-semantic-refusals",
    "attempt answer refuses unsupported pages and invalid answers before any POST and restores the active cursor",
    "ATT-04",
)
def att_04_answer_semantic_refusals(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    variants: list[tuple[str, _Page | bytes, str, str]] = [
        ("not-on-page", _Page(), '{"999": "o1"}', REFUSE_LEARNER_NOT_ON_PAGE),
        ("not-choice", _Page(), '{"101": "o9"}', REFUSE_NOT_A_CHOICE),
        ("single-shape", _Page(), '{"101": ["o1"]}', REFUSE_ANSWER_SHAPE),
        ("multi-string", _Page(), '{"102": "o11"}', REFUSE_ANSWER_SHAPE),
        ("multi-duplicate", _Page(), '{"102": ["o11", "o11"]}', REFUSE_ANSWER_SHAPE),
        ("blank-shape", _Page(), '{"103": ["four"]}', REFUSE_ANSWER_SHAPE),
        ("blank-control", _Page(), '{"103": ["a\\tb", "x"]}', REFUSE_BLANK_TEXT),
    ]
    unsupported = _Page()
    unsupported_content = unsupported.content() + _learner_question(
        4, _radios(4, ["o1", "o2"]), prompt='Which? <img src="x.png">'
    )
    variants.append(
        ("unsupported-question", _page_body(unsupported_content), '{"101": "o2"}', REFUSE_LEARNER_UNSUPPORTED)
    )
    variants.append(("invalid-flags", _Page(flags={104: "2"}), '{"101": "o2"}', REFUSE_LEARNER_FORM))
    variants.append(("fetch-enabled", _Page(fetch="true"), '{"101": "o2"}', REFUSE_LEARNER_FORM))
    variants.append(
        ("missing-protection", _Page(protected=False), '{"101": "o2"}', REFUSE_PAGE_PROTECTION)
    )
    for name, page_like, answers, message in variants:
        if isinstance(page_like, _Page):
            _install_answer_routes(tc, page_like)
        else:
            install_routes(
                tc,
                {
                    ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
                    ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"): text_reply(
                        page_like.decode("utf-8"), content_type="text/html; charset=utf-8"
                    ),
                },
            )
        result = tc.run(_answer_args(tc, answers, yes=True, json_output=True))
        tag = _assertion_label(tc, f"refusal-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"refusal-{name}", message, code="refused")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: semantic refusal sent a POST")
        state = _decrypt_cursor(tc, path)
        if state.get("status") != "active" or state.get("operation") is not None:
            raise AssertionError(f"{tag}: refusal left cursor non-active: {state!r}")
        assert_no_secrets_in_result(result, secrets, tag)
    return {"variants": [name for name, *_ in variants], "posts": 0}


@case(
    "ATT-04-answer-cursor-and-lock-gates",
    "attempt answer refuses absent, submitted, uncertain, other-account, older, expired and locked cursors without posting answers",
    "ATT-04",
)
def att_04_answer_cursor_and_lock_gates(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    page = _Page()
    _install_answer_routes(tc, page)
    absent_path = tc.config / "learner-10-20.json"
    absent = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
    absent_tag = _assertion_label(tc, "gate-absent", ASSERT_PARITY)
    _assert_answer_error(tc, absent, "gate-absent", NOT_OPEN_MESSAGE, code="refused")
    if absent.requests or absent_path.exists():
        raise AssertionError(f"{absent_tag}: absent gate contacted fixture or wrote cursor")

    path, cookies, _secrets, _ = _start_cursor(tc)
    canonical = copy.deepcopy(_decrypt_cursor(tc, path))

    def gate(
        label: str,
        mutate: Callable[[dict[str, Any]], None],
        message: str,
        *,
        code: str = "refused",
        whoami: int = 4242,
        expected_requests: list[tuple[str, str]] | None = None,
    ) -> None:
        def reset_and_mutate(state: dict[str, Any]) -> None:
            state.clear()
            state.update(copy.deepcopy(canonical))
            mutate(state)

        _rewrite_cursor(tc, path, reset_and_mutate)
        before_raw = path.read_bytes()
        before_state = _decrypt_cursor(tc, path)
        _install_answer_routes(tc, _Page(), whoami=whoami)
        result = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
        tag = _assertion_label(tc, f"gate-{label}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"gate-{label}", message, code=code)
        expected = expected_requests if expected_requests is not None else [("GET", WHOAMI_PATH)]
        assert_requests(result, expected, tag, cookies=cookies)
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: gate sent a POST")
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: gate changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    def _status(value: str, operation: str | None) -> Callable[[dict[str, Any]], None]:
        def mutate(state: dict[str, Any]) -> None:
            state["status"] = value
            state["operation"] = operation

        return mutate

    gate("submitted", _status("submitted", None), SUBMITTED_MESSAGE)
    gate("uncertain-answer", _status("uncertain", "answer"), SAVE_UNVERIFIED_MESSAGE)
    gate("uncertain-submit", _status("uncertain", "submit"), SUBMIT_UNVERIFIED_MESSAGE)
    gate("uncertain-next", _status("uncertain", "next"), REOPEN_MESSAGE)
    gate("other-account", lambda state: None, OTHER_ACCOUNT_MESSAGE, whoami=9999)

    def _older(state: dict[str, Any]) -> None:
        state.pop("tab_id", None)
        state.pop("frame_page", None)
        state.pop("show_incorrect_only", None)
        state.pop("page_state", None)

    gate("older-cursor", _older, OLDER_CURSOR_MESSAGE)

    def _expired(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": float(int(time.time()) - 10),
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    gate(
        "time-up",
        _expired,
        TIME_UP_MESSAGE,
        code="validation",
        expected_requests=[],
    )

    def _active(state: dict[str, Any]) -> None:
        state.clear()
        state.update(copy.deepcopy(canonical))

    _rewrite_cursor(tc, path, _active)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    lock_path = tc.config / "learner-10-20.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
    locked_tag = _assertion_label(tc, "gate-busy-lock", ASSERT_PARITY)
    _assert_answer_error(tc, locked, "gate-busy-lock", BUSY_LOCK_MESSAGE, code="refused")
    if locked.requests:
        raise AssertionError(f"{locked_tag}: busy lock contacted fixture")
    if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
        raise AssertionError(f"{locked_tag}: busy lock changed cursor")
    return {"gates": 7, "requests_after_gates": 0, "busy_lock": True}


@case(
    "ATT-04-answer-unknown-no-replay",
    "attempt answer leaves the cursor uncertain and never replays after POST, marker or readback failures",
    "ATT-04",
)
def att_04_answer_unknown_no_replay(tc: Any) -> dict[str, Any]:
    outcomes: list[str] = []
    for variant in ("http-500", "wrong-marker", "malformed-marker", "readback-mismatch", "readback-500"):
        cursor_file = tc.config / "learner-10-20.json"
        if cursor_file.exists():
            cursor_file.unlink()
        path, cookies, secrets, _ = _start_cursor(tc)
        before_state = _decrypt_cursor(tc, path)
        page = _Page()
        readback_started = {"value": False}
        if variant == "http-500":
            def hook(_page: _Page, _req: Any, _qid: int, _value: tuple[str, ...], _fields: dict[str, str]) -> Reply:
                return text_reply("server error", status=500)
            page.post_hook = hook
        elif variant == "wrong-marker":
            def hook(_page: _Page, _req: Any, _qid: int, _value: tuple[str, ...], _fields: dict[str, str]) -> Reply:
                return text_reply(
                    _saved_reply("999").decode("utf-8"), content_type="text/html; charset=utf-8"
                )
            page.post_hook = hook
        elif variant == "malformed-marker":
            def hook(_page: _Page, _req: Any, _qid: int, _value: tuple[str, ...], _fields: dict[str, str]) -> Reply:
                return text_reply("<html>no marker</html>", content_type="text/html; charset=utf-8")
            page.post_hook = hook
        elif variant == "readback-mismatch":
            page.post_hook = None
        else:
            page.post_hook = None

        def page1_reply(request: Any, *, page: _Page = page, variant: str = variant, flag: dict[str, bool] = readback_started) -> Reply:
            if request.method == "GET" and page.posts:
                flag["value"] = True
                if variant == "readback-500":
                    return text_reply("readback error", status=500)
                wrong = _Page()
                return text_reply(wrong.body().decode("utf-8"), content_type="text/html; charset=utf-8")
            return text_reply(page.body().decode("utf-8"), content_type="text/html; charset=utf-8")

        _install_answer_routes(tc, page, page1_reply=page1_reply)
        result = tc.run(_answer_args(tc, '{"101": "o2"}', yes=True, json_output=True))
        tag = _assertion_label(tc, f"unknown-{variant}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"unknown-{variant}", SAVE_UNKNOWN_MESSAGE, code="unknown_outcome")
        expected = [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
        ]
        if variant in ("readback-mismatch", "readback-500"):
            expected.append(("GET", _page_route(1, 30)))
        assert_requests(result, expected, tag, cookies=cookies)
        posts = [request for request in result.requests if request.method == "POST"]
        if len(posts) != 1:
            raise AssertionError(f"{tag}: expected exactly one POST, got {len(posts)}")
        state = _decrypt_cursor(tc, path)
        expected_state = {**before_state, "status": "uncertain", "operation": "answer"}
        if state != expected_state:
            raise AssertionError(f"{tag}: uncertain cursor mismatch: {state!r} != {expected_state!r}")
        assert_no_secrets_in_result(result, secrets, tag)
        outcomes.append(variant)
    return {"variants": outcomes, "posts_each": 1, "replayed": False}


@case(
    "ATT-04-answer-next-saves-and-moves",
    "attempt answer --next saves changed answers, prechecks Next, posts the page change and reports the next page",
    "ATT-04",
)
def att_04_answer_next_saves_and_moves(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    page1 = _Page(extra=LEARNER_BUTTONS + NEXT)
    page2 = _Page(
        page=2,
        sc=("o1",),
        ms=("o12",),
        fb=("five", "seven"),
        saved=(True, False, True),
        extra="",
    )
    change_posts: list[list[tuple[str, str]]] = []
    _install_answer_routes(tc, page1, page2=page2, change_posts=change_posts)
    result = tc.run(
        _answer_args(
            tc,
            '{"101": "o2", "102": ["o11", "o13"], "103": ["four", "six"]}',
            next_page=True,
            yes=True,
            json_output=True,
        )
    )
    tag = _assertion_label(tc, "answer-next", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected_page = _expected_page(page2)
    if data != expected_page:
        raise AssertionError(f"{tag}: next page data mismatch: {data!r} != {expected_page!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
    target_path = (
        "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
        f"?ou=10&isprv=&impcf=&pg=2&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
        f"&showIncorrectOnly=true&cft=&d2l_body_type=3&d2l_stateScopes={ENCODED_SCOPES}"
        "&d2l_stateGroups=&d2l_statePageId=4242&d2l_change=0"
    )
    assert_requests(
        result,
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
            ("GET", target_path),
        ],
        tag,
        cookies=cookies,
    )
    if len(page1.posts) != 3 or len(change_posts) != 1:
        raise AssertionError(
            f"{tag}: unexpected saved/change post counts: {len(page1.posts)}, {len(change_posts)}"
        )
    change_fields = _normalized_fields(change_posts[0], first_code=5)
    expected_change = dict(change_fields)
    if (
        expected_change.get("d2l_actionparam") != "2,2,1"
        or expected_change.get("tAtom201_300") != "o2"
        or expected_change.get("tAtom202_300_o11") != "1"
        or expected_change.get("tAtom202_300_o13") != "1"
        or expected_change.get("tAtom203_300_601") != "four"
        or expected_change.get("tAtom203_300_602") != "six"
        or expected_change.get("z_c") != "3"
        or expected_change.get("z_r101") != "1"
        or expected_change.get("z_r102") != "1"
        or expected_change.get("z_r103") != "1"
        or expected_change.get("d2l_controlMapPrev") != _control_map_prev(has_next=True)
    ):
        raise AssertionError(f"{tag}: page-change fields mismatch: {change_fields!r}")
    change_request = result.requests[8]
    if change_request.headers.get("origin") != ORIGIN:
        raise AssertionError(f"{tag}: page-change Origin mismatch")
    if change_request.headers.get("referer") != ORIGIN + _page_route(1, 30):
        raise AssertionError(f"{tag}: page-change Referer mismatch")
    target_get = result.requests[9]
    if target_get.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{tag}: target page GET lacks Upgrade-Insecure-Requests")
    if target_get.headers.get("cache-control") is not None:
        raise AssertionError(f"{tag}: target page GET unexpectedly sent Cache-Control")
    if target_get.headers.get("referer") != ORIGIN + _page_route(1, 30):
        raise AssertionError(
            f"{tag}: target page GET Referer mismatch: {target_get.headers.get('referer')!r}"
        )
    state = _decrypt_cursor(tc, path)
    expected_state = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": 2,
        "timer": None,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": {
            "page": 2,
            "scopes": POSTED_SCOPES,
            "page_id": 4242,
            "from_page": 1,
            "from_change": None,
        },
    }
    if state != expected_state:
        raise AssertionError(f"{tag}: cursor after next mismatch: {state!r} != {expected_state!r}")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: cursor mode changed")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": 10, "saves": 3, "page": data, "cursor": state}


@case(
    "ATT-04-answer-next-refusals-and-unknown",
    "attempt answer --next refuses invalid pages/unanswered questions before saving and keeps saved answers on unknown page change",
    "ATT-04",
)
def att_04_answer_next_refusals_and_unknown(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    canonical = copy.deepcopy(_decrypt_cursor(tc, path))

    def reset_cursor() -> None:
        def restore(state: dict[str, Any]) -> None:
            state.clear()
            state.update(copy.deepcopy(canonical))

        _rewrite_cursor(tc, path, restore)

    def run_case(
        name: str,
        page: _Page,
        argv_answers: str,
        *,
        message: str,
        code: str,
        allow_unanswered: bool = False,
        page2: _Page | None = None,
        change_post: Callable[[Any], Reply] | None = None,
        page2_reply: Callable[[Any], Reply] | None = None,
    ) -> Any:
        reset_cursor()
        state_before = _decrypt_cursor(tc, path)
        _install_answer_routes(
            tc, page, page2=page2, change_post=change_post, page2_reply=page2_reply
        )
        result = tc.run(
            _answer_args(
                tc,
                argv_answers,
                next_page=True,
                allow_unanswered=allow_unanswered,
                yes=True,
                json_output=True,
            )
        )
        tag = _assertion_label(tc, f"next-refusal-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"next-refusal-{name}", message, code=code)
        if any("quiz_attempt_page_auto" in request.path and request.method == "POST" for request in result.requests):
            raise AssertionError(f"{tag}: page GET was posted")
        assert_no_secrets_in_result(result, secrets, tag)
        return result, state_before

    # --next on a page with no Next control refuses before any save.
    no_next = _Page()
    result, state_before = run_case(
        "last-page", no_next, '{"101": "o2"}', message=REFUSE_LEARNER_LAST_PAGE, code="refused"
    )
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        _assertion_label(tc, "next-refusal-last-page", ASSERT_PARITY),
        cookies=cookies,
    )
    if _decrypt_cursor(tc, path) != state_before:
        raise AssertionError("next-refusal-last-page: cursor changed")

    # Invalid Next handler refuses before answers are validated or posted.
    bad_handler = _Page(extra=LEARNER_BUTTONS + NEXT, next_handler="GoNextPage(false, 1, 3,0);;return false;")
    result, _ = run_case(
        "bad-handler",
        bad_handler,
        '{"101": "o9"}',
        message=REFUSE_LEARNER_FORM,
        code="refused",
    )
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        _assertion_label(tc, "next-refusal-bad-handler", ASSERT_PARITY),
        cookies=cookies,
    )

    # Unanswered questions stop --next before any POST.
    unanswered = _Page(extra=LEARNER_BUTTONS + NEXT)
    result, _ = run_case(
        "unanswered",
        unanswered,
        '{"101": "o2"}',
        message=REFUSE_LEARNER_UNANSWERED,
        code="refused",
    )
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        _assertion_label(tc, "next-refusal-unanswered", ASSERT_PARITY),
        cookies=cookies,
    )
    if unanswered.posts:
        raise AssertionError("next-refusal-unanswered: unanswered refusal posted")

    # Invalid semantic answer on --next is also checked before any save.
    invalid_semantic = _Page(extra=LEARNER_BUTTONS + NEXT)
    result, _ = run_case(
        "semantic",
        invalid_semantic,
        '{"101": "o9"}',
        message=REFUSE_NOT_A_CHOICE,
        code="refused",
    )
    if invalid_semantic.posts:
        raise AssertionError("next-refusal-semantic: semantic refusal posted")

    # --allow-unanswered saves the changed answer, posts Next and loads page 2.
    allowed = _Page(extra=LEARNER_BUTTONS + NEXT)
    page2 = _Page(page=2, sc=("o1",), extra="")
    allowed_changes: list[list[tuple[str, str]]] = []
    _install_answer_routes(tc, allowed, page2=page2, change_posts=allowed_changes)
    allowed_result = tc.run(
        _answer_args(
            tc,
            '{"101": "o2"}',
            next_page=True,
            allow_unanswered=True,
            yes=True,
            json_output=True,
        )
    )
    allowed_tag = _assertion_label(tc, "next-allow-unanswered", ASSERT_PARITY)
    allowed_data = parse_success(tc, allowed_result, allowed_tag)
    if allowed_data != _expected_page(page2) or len(allowed.posts) != 1 or len(allowed_changes) != 1:
        raise AssertionError(
            f"{allowed_tag}: allowed next mismatch: data={allowed_data!r}, posts={len(allowed.posts)}, changes={len(allowed_changes)}"
        )
    assert_requests(
        allowed_result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST_ROUTE),
            (
                "GET",
                "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
                f"?ou=10&isprv=&impcf=&pg=2&qi=20&ai=30&dnb=0&cfql=0&fromQB=0"
                f"&showIncorrectOnly=true&cft=&d2l_body_type=3&d2l_stateScopes={ENCODED_SCOPES}"
                "&d2l_stateGroups=&d2l_statePageId=4242&d2l_change=0",
            ),
        ],
        allowed_tag,
        cookies=cookies,
    )
    if dict(_normalized_fields(allowed_changes[0], first_code=3)).get("d2l_actionparam") != "2,2,1":
        raise AssertionError(f"{allowed_tag}: page change action mismatch")

    # A failed Next after a successful save leaves the cursor uncertain with operation next.
    reset_cursor()
    before_unknown = _decrypt_cursor(tc, path)
    fail_page = _Page(extra=LEARNER_BUTTONS + NEXT)
    _install_answer_routes(
        tc,
        fail_page,
        change_post=lambda _request: text_reply("server error", status=500),
    )
    failed_next = tc.run(
        _answer_args(
            tc,
            '{"101": "o2"}',
            next_page=True,
            allow_unanswered=True,
            yes=True,
            json_output=True,
        )
    )
    failed_tag = _assertion_label(tc, "next-unknown-after-save", ASSERT_PARITY)
    _assert_answer_error(
        tc, failed_next, "next-unknown-after-save", ADVANCE_UNKNOWN_MESSAGE, code="unknown_outcome"
    )
    assert_requests(
        failed_next,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1, 30)),
            ("POST", AUTOSAVE_ROUTE),
            ("GET", _page_route(1, 30)),
            ("POST", NEXT_POST_ROUTE),
        ],
        failed_tag,
        cookies=cookies,
    )
    if len(fail_page.posts) != 1:
        raise AssertionError(f"{failed_tag}: save replay count {len(fail_page.posts)}")
    failed_state = _decrypt_cursor(tc, path)
    expected_failed = {**before_unknown, "status": "uncertain", "operation": "next"}
    if failed_state != expected_failed:
        raise AssertionError(
            f"{failed_tag}: cursor state mismatch: {failed_state!r} != {expected_failed!r}"
        )

    # A malformed target page after a successful Next reply is unknown and leaves operation next.
    reset_cursor()
    bad_target = _Page(extra=LEARNER_BUTTONS + NEXT)
    bad_page2 = _Page(page=2, extra="")
    _install_answer_routes(
        tc,
        bad_target,
        page2=bad_page2,
        page2_reply=lambda _request: text_reply(
            "<html>not a page</html>", content_type="text/html; charset=utf-8"
        ),
    )
    bad_readback = tc.run(
        _answer_args(
            tc,
            '{"101": "o2"}',
            next_page=True,
            allow_unanswered=True,
            yes=True,
            json_output=True,
        )
    )
    bad_tag = _assertion_label(tc, "next-unknown-target", ASSERT_PARITY)
    _assert_answer_error(
        tc, bad_readback, "next-unknown-target", ADVANCE_UNKNOWN_MESSAGE, code="unknown_outcome"
    )
    if len(bad_target.posts) != 1:
        raise AssertionError(f"{bad_tag}: save replay count {len(bad_target.posts)}")
    if _decrypt_cursor(tc, path).get("operation") != "next":
        raise AssertionError(f"{bad_tag}: cursor did not keep operation next")
    assert_no_secrets_in_result(failed_next, secrets, failed_tag)
    return {
        "refusals": ["last-page", "bad-handler", "unanswered", "semantic"],
        "allow_unanswered": True,
        "unknown_after_save": True,
        "unknown_target": True,
    }


@case(
    "ATT-04-answer-confirmation-gates",
    "attempt answer requires --yes in non-interactive mode and, on a TTY, confirms only after the graded-attempt opt-in",
    "ATT-04",
)
def att_04_answer_confirmation_gates(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    page = _Page()
    _install_answer_routes(tc, page)
    cancelled = tc.run(_answer_args(tc, '{"101": "o2"}', json_output=True))
    tag = _assertion_label(tc, "answer-cancelled", ASSERT_PARITY)
    expect_exit(cancelled, 1, tag)
    doc = parse_json_document(cancelled.stdout)
    if tc.is_native:
        expected = {
            "ok": False,
            "error": {"code": "cancelled", "message": NEEDS_YES_MESSAGE},
            "details": {"cancelled": True},
        }
    else:
        expected = {"cancelled": True}
    if doc != expected:
        raise AssertionError(f"{tag}: cancel document mismatch: {doc!r} != {expected!r}")
    if cancelled.stderr != NEEDS_YES_MESSAGE + "\n":
        raise AssertionError(f"{tag}: stderr mismatch: {cancelled.stderr[:300]!r}")
    if cancelled.requests:
        raise AssertionError(f"{tag}: cancelled answer contacted fixture")

    if tc.is_native:
        no_opt_in = tc.run(
            _answer_args(tc, '{"101": "o2"}', yes=True, json_output=True, allow_real=False)
        )
        _assert_answer_error(tc, no_opt_in, "no-opt-in", GRADED_OPT_IN_MESSAGE, code="refused")
        if no_opt_in.requests:
            raise AssertionError("no-opt-in: contacted fixture")

    prompt = "Run attempt answer for course 10, quiz 20?"
    declined = run_scripted_tty(
        tc,
        _answer_args(tc, '{"101": "o2"}', json_output=True, allow_real=True),
        actions=[TtyAction(prompt, "n\n", stream="stderr")],
        timeout=20.0,
    )
    decline_tag = _assertion_label(tc, "answer-tty-decline", ASSERT_PARITY)
    expect_exit(declined, 1, decline_tag)
    decline_doc = parse_json_document(declined.stdout)
    if tc.is_native:
        expected_decline = {
            "ok": False,
            "error": {"code": "cancelled", "message": NEEDS_YES_MESSAGE},
            "details": {"cancelled": True},
        }
        expected_stderr = prompt + " [y/N]: " + NEEDS_YES_MESSAGE + "\n"
    else:
        expected_decline = {"cancelled": True}
        expected_stderr = prompt + " [y/N]:" + NEEDS_YES_MESSAGE + "\n"
    if decline_doc != expected_decline:
        raise AssertionError(f"{decline_tag}: decline document mismatch: {decline_doc!r}")
    if declined.stderr != expected_stderr:
        raise AssertionError(
            f"{decline_tag}: decline stderr mismatch: {declined.stderr!r} != {expected_stderr!r}"
        )
    if declined.requests:
        raise AssertionError(f"{decline_tag}: declined answer contacted fixture")

    _start_cursor(tc)
    _install_answer_routes(tc, page)
    accepted = run_scripted_tty(
        tc,
        _answer_args(tc, '{"101": "o2"}', json_output=True, allow_real=True),
        actions=[TtyAction(prompt, "y\n", stream="stderr")],
        timeout=20.0,
    )
    accept_tag = _assertion_label(tc, "answer-tty-accept", ASSERT_PARITY)
    data = parse_success(tc, accepted, accept_tag)
    if data != _expected_page(page) or len(page.posts) != 1:
        raise AssertionError(f"{accept_tag}: accepted answer mismatch: {data!r}, posts={len(page.posts)}")
    assert_no_secrets_in_result(accepted, secrets, accept_tag)
    return {"non_interactive_cancel": True, "opt_in": True, "tty_decline": True, "tty_accept": True}


@case(
    "ATT-04-answer-blank-printable-matrix",
    "attempt answer refuses nonprintable blank Unicode before saving and accepts combining marks, emoji and trims outer spaces",
    "ATT-04",
)
def att_04_answer_blank_printable_matrix(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))

    def reset_cursor() -> None:
        def restore(state: dict[str, Any]) -> None:
            state.clear()
            state.update(copy.deepcopy(baseline))

        _rewrite_cursor(tc, path, restore)

    rejected = [
        ("soft-hyphen-00ad", "a\u00adb"),
        ("private-use-e000", "a\ue000b"),
        ("unassigned-0378", "a\u0378b"),
        ("noncharacter-fdd0", "a\ufdd0b"),
        ("arabic-number-sign-0600", "a\u0600b"),
        ("mongolian-vowel-separator-180e", "a\u180eb"),
        ("private-use-plane15-f0000", "a\U000f0000b"),
        ("zero-width-space-200b", "a\u200bb"),
        ("word-joiner-2060", "a\u2060b"),
        ("no-break-space-00a0", "a\u00a0b"),
        ("line-separator-2028", "a\u2028b"),
    ]
    for name, value in rejected:
        reset_cursor()
        page = _Page()
        _install_answer_routes(tc, page)
        result = tc.run(
            _answer_args(tc, json.dumps({"103": [value, "x"]}), yes=True, json_output=True)
        )
        tag = _assertion_label(tc, f"blank-refuse-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"blank-refuse-{name}", REFUSE_BLANK_TEXT, code="refused")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if page.posts or any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: rejected blank sent a POST")
        if _decrypt_cursor(tc, path) != baseline:
            raise AssertionError(f"{tag}: rejected blank changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)

    accepted = [
        ("combining-acute-0301", "e\u0301", "e\u0301"),
        ("emoji-1f642", "\U0001f642", "\U0001f642"),
        ("outer-spaces-trimmed", "  four  ", "four"),
    ]
    for name, value, stored in accepted:
        reset_cursor()
        page = _Page()
        _install_answer_routes(tc, page)
        result = tc.run(
            _answer_args(tc, json.dumps({"103": [value, "x"]}), yes=True, json_output=True)
        )
        tag = _assertion_label(tc, f"blank-accept-{name}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        if data != _expected_page(page):
            raise AssertionError(
                f"{tag}: saved page mismatch: {data!r} != {_expected_page(page)!r}"
            )
        if result.stderr != "":
            raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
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
            raise AssertionError(f"{tag}: expected one save POST, got {len(page.posts)}")
        fields = dict(page.posts[0])
        if (
            fields.get("d2l_actionparam") != "3,1,203,300,3"
            or fields.get("tAtom203_300_601") != stored
            or fields.get("tAtom203_300_602") != "x"
        ):
            raise AssertionError(f"{tag}: posted blank mismatch: {fields!r}")
        if page.fb != (stored, "x"):
            raise AssertionError(f"{tag}: stored page answer mismatch: {page.fb!r}")
        if _decrypt_cursor(tc, path) != baseline:
            raise AssertionError(f"{tag}: accepted answer changed cursor state")
        assert_no_secrets_in_result(result, secrets, tag)
    return {
        "rejected": [name for name, _ in rejected],
        "accepted": [name for name, _, _ in accepted],
        "posts": 1,
    }


@case(
    "ATT-04-answer-next-validation-before-protection",
    "attempt answer --next on an unprotected page reports Next and answer refusals before protection while still refusing a valid move for missing protection",
    "ATT-04",
)
def att_04_answer_next_validation_before_protection(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = copy.deepcopy(_decrypt_cursor(tc, path))

    def reset_cursor() -> None:
        def restore(state: dict[str, Any]) -> None:
            state.clear()
            state.update(copy.deepcopy(baseline))

        _rewrite_cursor(tc, path, restore)

    unsupported = _Page(protected=False, extra=LEARNER_BUTTONS + NEXT)
    unsupported_content = unsupported.content() + _learner_question(
        4, _radios(4, ["o1", "o2"]), prompt='Which? <img src="x.png">'
    )
    variants: list[tuple[str, Any, str, str]] = [
        ("last-page", _Page(protected=False), '{"101": "o2"}', REFUSE_LEARNER_LAST_PAGE),
        (
            "bad-handler",
            _Page(
                protected=False,
                extra=LEARNER_BUTTONS + NEXT,
                next_handler="GoNextPage(false, 1,3,0);;return false;",
            ),
            '{"101": "o2"}',
            REFUSE_LEARNER_FORM,
        ),
        (
            "not-on-page",
            _Page(protected=False, extra=LEARNER_BUTTONS + NEXT),
            '{"999": "o1"}',
            REFUSE_LEARNER_NOT_ON_PAGE,
        ),
        (
            "not-choice",
            _Page(protected=False, extra=LEARNER_BUTTONS + NEXT),
            '{"101": "o9"}',
            REFUSE_NOT_A_CHOICE,
        ),
        (
            "unanswered",
            _Page(protected=False, extra=LEARNER_BUTTONS + NEXT),
            '{"101": "o2"}',
            REFUSE_LEARNER_UNANSWERED,
        ),
        (
            "unsupported-question",
            _page_body(
                unsupported_content,
                protected=False,
                extra=LEARNER_BUTTONS + NEXT,
            ),
            '{"101": "o2"}',
            REFUSE_LEARNER_UNSUPPORTED,
        ),
        (
            "fully-answered-control",
            _Page(
                protected=False,
                extra=LEARNER_BUTTONS + NEXT,
                sc=("o2",),
                ms=("o11",),
                fb=("four", "six"),
                saved=(True, True, True),
            ),
            '{"101": "o2"}',
            REFUSE_PAGE_PROTECTION,
        ),
    ]
    checked: list[str] = []
    for name, page_like, answers, message in variants:
        reset_cursor()
        page_obj: _Page | None = None
        if isinstance(page_like, _Page):
            page_obj = page_like
            _install_answer_routes(tc, page_obj)
        else:

            def page_reply(_request: Any, body: bytes = page_like) -> Reply:
                return text_reply(body.decode("utf-8"), content_type="text/html; charset=utf-8")

            _install_answer_routes(tc, _Page(), page1_reply=page_reply)
        result = tc.run(
            _answer_args(tc, answers, next_page=True, yes=True, json_output=True)
        )
        tag = _assertion_label(tc, f"next-order-{name}", ASSERT_PARITY)
        _assert_answer_error(tc, result, f"next-order-{name}", message, code="refused")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if any(request.method != "GET" for request in result.requests):
            raise AssertionError(f"{tag}: unprotected --next refusal sent a POST")
        if page_obj is not None and page_obj.posts:
            raise AssertionError(f"{tag}: save post happened before refusal")
        if _decrypt_cursor(tc, path) != baseline:
            raise AssertionError(f"{tag}: refusal changed the cursor")
        assert_no_secrets_in_result(result, secrets, tag)
        checked.append(name)
    return {"variants": checked, "requests_each": 2, "posts": 0}
