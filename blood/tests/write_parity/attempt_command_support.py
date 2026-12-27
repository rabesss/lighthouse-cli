"""Synthetic learner-attempt workflow helpers for focused command comparisons.

Only build synthetic local fixture pages and assert CLI results; no application
logic lives here.  The helpers mirror the reference protocol captured by the
19-step synthetic workflow probe so each command module can run alone.
"""
from __future__ import annotations

import json
import re
from collections import deque
from html import escape
from typing import Any
from urllib.parse import parse_qsl

from auth_parity.harness import Reply, parse_json_document
from read_parity.support import ORIGIN, expect_exit, install_routes, json_reply, text_reply
from write_parity.cases_attempt import (
    QUIZ_SETTINGS,
    TAB_ID,
    WHOAMI_PATH,
    _attempt_frame_route,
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
    _blank,
    _checkboxes,
    _learner_question,
    _radios,
    _segment,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    parse_success,
    seed_cookies,
    stderr_error_line,
)

LEARNER_BUTTONS = (
    '<button type="button" class="d2l-button d2l-hidden">Save All Responses</button>'
    '<button type="button" primary="" class="d2l-button">Submit Quiz</button>'
)
NEXT = '<button type="button" class="d2l-button" id="z_x">Next Page</button>'
PREVIOUS = '<button type="button" class="d2l-button" id="z_y" style="float:left;">Previous Page</button>'
SCOPES = {"3": ["grid"], "1": ["pagenum"], "2": ["lcs"]}
ENCODED_SCOPES = (
    "%7B%221%22%3A%5B%22pagenum%22%5D,%222%22%3A%5B%22lcs%22%5D,"
    "%223%22%3A%5B%22grid%22%5D%7D"
)
ATTEMPT_ROUTE = "/d2l/lms/quizzing/user/attempt/"
SAVE_ROUTE = ATTEMPT_ROUTE + "quiz_attempt_save_auto.d2l"
SAVE_PATH = SAVE_ROUTE
CONFIRM_PATH = ATTEMPT_ROUTE + "quiz_confirm_submit_auto.d2l"
RPC_PATH = ATTEMPT_ROUTE + "quiz_attempt_iframe_auto.d2lfile"
LISTING_PATH = "/d2l/lms/quizzing/user/quiz_submissions.d2l"
RECEIPT_PATH = "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l"

AUTOSAVE_POST = SAVE_PATH + "?d2l_body_type=3&ou=10&fromQB=0"
NEXT_POST = SAVE_PATH + "?cfql=0&fromQB=0&d2l_body_type=3&ou=10"
PREVIOUS_POST = NEXT_POST
FINISH_POST = SAVE_PATH + "?dnb=0&cfql=0&fromQB=0&d2l_body_type=3&ou=10"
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
LISTING_GET = LISTING_PATH + "?ou=10&qi=20"
RECEIPT_GET = (
    RECEIPT_PATH
    + "?qi=20&ai=30&isInPopup=0&isTimeUp=0&isprv=0&dnb=0&cfql=0"
    + "&cft=&fromQB=0&d2l_body_type=1&ou=10"
)


def confirm_get(attempt_id: int = 30, page: int = 1) -> str:
    return (
        CONFIRM_PATH
        + f"?qi=20&ai={attempt_id}&isprv=&drc=&impcf=&dnb=0&cfql=0&btlp={page}&fromQB=0"
        + "&cft=&d2l_body_type=3&ou=10"
    )


def rpc_post(attempt_id: int = 30, frame_page: int = 1) -> str:
    return (
        RPC_PATH
        + f"?qi=20&ai={attempt_id}&isprv=&dnb=0&drc=&pg={frame_page}&cfql=0&rldbsv=1&fromQB=0"
        + "&cft=&d2l_body_type=1&ou=10&d2l_rh=rpc&d2l_rt=call"
    )


def receipt_get(attempt_id: int = 30) -> str:
    return (
        RECEIPT_PATH
        + f"?qi=20&ai={attempt_id}&isInPopup=0&isTimeUp=0&isprv=0&dnb=0&cfql=0"
        + "&cft=&fromQB=0&d2l_body_type=1&ou=10"
    )

SAVE_UNVERIFIED_MESSAGE = (
    "The last answer save could not be verified. Run attempt page to read what Brightspace stored."
)
SAVE_UNKNOWN_MESSAGE = "Answer save could not be verified. Read the page before retrying."
ADVANCE_UNKNOWN_MESSAGE = (
    "Page change could not be verified. Run attempt start to reopen the attempt where Brightspace has it."
)
REOPEN_MESSAGE = (
    "The last change could not be verified. Run attempt start to reopen the attempt where Brightspace has it."
)
REFUSE_LEARNER_FIRST_PAGE = (
    "There is no previous page: this is the first page, or the quiz does not allow moving back."
)
REFUSE_LEARNER_LAST_PAGE = "This is the last page. Submit the quiz instead."
REFUSE_LEARNER_NOT_LAST_PAGE = "Move to the last page before submitting."
REFUSE_LEARNER_UNANSWERED = (
    "This page has unanswered questions. Answer them, or explicitly allow leaving them unanswered."
)
REFUSE_QUIZ_UNANSWERED = (
    "The quiz has unanswered questions, so it was not submitted. "
    "Answer them, or explicitly allow submitting with unanswered questions."
)
NOT_OPEN_MESSAGE = "No attempt of this quiz is open in the CLI. Run attempt start."
NOT_SUBMITTED_MESSAGE = (
    "This attempt is still in progress, so it has not been submitted. "
    "Run attempt start to continue it."
)


def goself(page: int, change: str, show: str = "true", *, attempt_id: int = 30) -> str:
    return (
        ATTEMPT_ROUTE
        + f"quiz_attempt_page_auto.d2l?ou=10&isprv=&impcf=&pg={page}&qi=20&ai={attempt_id}&dnb=0&cfql=0"
        + f"&fromQB=0&showIncorrectOnly={show}&cft=&d2l_body_type=3&d2l_stateScopes={ENCODED_SCOPES}"
        + f"&d2l_stateGroups=&d2l_statePageId=4242&d2l_change={change}"
    )


def saved_flags(content: str) -> dict[int, str]:
    ids = re.findall(r'object-id"><input type="hidden" value="(\d+)"', content)
    saved = re.findall(r'autosave-is-saved"><input type="hidden" value="(\w+)"', content)
    return {int(qid): "1" if value == "True" else "0" for qid, value in zip(ids, saved, strict=True)}


def hidden_inputs(pairs: list[tuple[str, str]]) -> str:
    return "".join(
        f'<input type="hidden" name="{key}" value="{escape(value, quote=True)}">'
        for key, value in pairs
    )


def questions(
    *,
    page: int = 1,
    sc: tuple[str, ...] = (),
    ms: tuple[str, ...] = (),
    fb: tuple[str, str] = ("", ""),
    saved: tuple[str, str, str] = ("False", "False", "False"),
    only: str | None = None,
) -> str:
    options = (
        _segment("Two plus two is")
        + _blank(3, "601", fb[0])
        + _segment("and three plus three is")
        + _blank(3, "602", fb[1])
    )
    parts = {
        "1": _learner_question(1, _radios(1, ["o1", "o2"], checked=sc), saved=saved[0], page=page),
        "2": _learner_question(2, _checkboxes(2, ["o11", "o12", "o13"], checked=ms), saved=saved[1], page=page),
        "3": _learner_question(3, options, prompt="", saved=saved[2], page=page),
    }
    if only == "1-2":
        return parts["1"] + parts["2"]
    if only == "3":
        return parts["3"]
    return parts["1"] + parts["2"] + parts["3"]


def body(
    content: str,
    *,
    page: int = 1,
    extra: str = LEARNER_BUTTONS,
    flags: dict[int, str] | None = None,
    count: str | None = None,
    race: str | None = "False",
    fetch: str | None = "false",
    state: str | None = None,
    page_id: int | None = 4242,
    next_handler: str | None = None,
    previous_handler: str | None = None,
    controls: dict[str, list[object]] | None = None,
    attempt_id: int = 30,
) -> bytes:
    marks = dict.fromkeys(range(101, 105), "0") | saved_flags(content) | (flags or {})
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
        ("ai", str(attempt_id)),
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
        ("d2l_controlMap", json.dumps([cm0, cm1])),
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
            f"\tconst isForwardOnlyDialogRaceConditionFlagEnabled = '{race}' === 'True';\r\n}}</script>"
        )
    page_html = (
        f"<form>{hidden_inputs(head)}{content}{hidden_inputs(tail)}{extra}{hidden_inputs(end)}</form>{scripts}"
    )
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return page_html.encode() + f'<script>const graph={{"1":{json.dumps(record)}}};</script>'.encode()


def onload(*calls: str) -> bytes:
    lines = "".join(f"\r\n\t\t{call};" for call in calls)
    return (
        "<html><head><script>function d2l_Onload() {\r\n\tD2L.WebComponentsReady.then(function() {\r\n"
        "\t\tUI.OnPageLoad().Trigger();" + lines + "\r\n\t});\r\n}</script></head>"
        '<body onload="d2l_Onload();"></body></html>'
    ).encode()


def saved_reply(saved: str, unsaved: str = "") -> bytes:
    return onload(
        f"parent.infoFrame.UpdateSaved('{saved}','{unsaved}')",
        f"parent.pageFrame.UpdateSaved('{saved}','{unsaved}', '','true')",
    )


def reload_reply(target: int) -> bytes:
    return onload(
        f"parent.infoFrame.DoReload({target})",
        f"parent.pageFrame.DoReload({target},'','true')",
    )


def finished_reply(attempt_id: int, page: int, saved: str) -> bytes:
    return onload(
        f"parent.infoFrame.UpdateSaved('{saved}','')",
        f"DoConfirmSubmitAuto(20,{attempt_id},{page},'',0)",
    )


FINISHED = finished_reply(30, 1, "101,102,103")
FINISHED2 = finished_reply(30, 2, "103")


def confirmation() -> bytes:
    return (
        '<form><input type="hidden" name="d2l_referrer" value="SESSION_SENTINEL">\n'
        '    <input type="hidden" name="HDN_isRldbUse" value="False">'
        '<input type="hidden" name="HDN_isUsingRldb" value="0">\n'
        '    <button type="button" primary="">Submit Quiz</button>'
        '<button type="button">Back to Questions</button></form>'
    ).encode()


def reply(attempt_id: int = 30) -> bytes:
    result = f"parent.QuizDone(20,{attempt_id},'0','0', '0', 'gotoSv' , '');"
    return (
        "while(true){}"
        + json.dumps(
            {
                "ResponseType": 0,
                "IsResultMin": False,
                "Result": result,
                "RedirectUrl": "",
                "MessageArea": {},
            }
        )
    ).encode()


RECEIPT = b"<h1>Quiz</h1><h2>Your work has been saved and submitted</h2><p>Written: Oct 3, 2026</p>"


def listing(*, in_progress: bool = False, attempt_id: int = 30, attempt_number: int = 1) -> bytes:
    href = (
        "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l?isprv=&amp;"
        f"qi=20&amp;ai={attempt_id}&amp;isInPopup=0"
        "&amp;cfql=0&amp;fromQB=0&amp;fromSubmissionsList=1&amp;ou=10"
    )
    if in_progress:
        cell = '<td class="d_gn"><div>In progress</div></td>'
    else:
        grade = "<label>6</label><label> / </label><label>25</label><label> - </label><label>24 %</label>"
        cell = f'<td class="d_gn"><div class="dco d2l-d2l-grades-score">{grade}</div></td>'
    row = (
        f'<tr><td><a class="d2l-link" href="{href}">Attempt {attempt_number}</a></td>'
        f"{cell}</tr>"
    )
    return f"<table><tr><th>Attempt</th><th>Grade</th></tr>{row}</table>".encode()


def _queued(items: list[bytes]) -> Any:
    queue = deque(items)

    def handler(_request: Any) -> Reply:
        if not queue:
            return Reply.json(500, {"Message": "unexpected extra request"})
        return Reply(body=queue.popleft())

    return handler


def start_routes(
    tc: Any,
    page_body: bytes,
    *,
    page: int = 1,
    attempt_id: int = 30,
    resume: bool = False,
) -> None:
    """Install the synthetic start/continue flow that lands on ``page``."""
    summary = (
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        )
        if resume
        else _summary_page()
    )
    query = f"ou=10&qi=20&isprv=&fromQB=0&inProgress={1 if resume else 0}"
    outer = f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"
    inner = f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"
    process = f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"
    frame = _attempt_frame_route(page, attempt_id)
    timer = _timer_route(attempt_id)
    learner_page = _page_route(page, attempt_id)
    routes = _start_routes(summary)
    routes[("POST", "/d2l/lms/quizzing/user/quiz_summary.d2l")] = Reply(
        status=302, headers={"Location": outer}
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        f'<iframe src="{escape(inner, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = text_reply(
        f'<iframe name="hiddenFrame" src="{escape(process, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = text_reply(
        _process_page(attempt_id=attempt_id, page=page, tab_id=TAB_ID).decode(),
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(learner_page, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        _timer_header(attempt_id=attempt_id).decode(), content_type="text/html; charset=utf-8"
    )
    routes[("GET", PAGE_PATH)] = text_reply(
        page_body.decode(), content_type="text/html; charset=utf-8"
    )
    install_routes(tc, routes)


def start_active_attempt(
    tc: Any,
    page_body: bytes,
    *,
    page: int = 1,
    attempt_id: int = 30,
    resume: bool = False,
) -> tuple[dict[str, str], dict[str, str]]:
    cookies, secrets = seed_cookies(tc)
    start_routes(tc, page_body, page=page, attempt_id=attempt_id, resume=resume)
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    label = f"start-{page}-{'resume' if resume else 'fresh'}"
    data = parse_success(tc, result, label)
    if data.get("attempt_id") != attempt_id or data.get("page") != page:
        raise AssertionError(f"{label}: unexpected start data: {data!r}")
    if data.get("resumed") is not resume:
        raise AssertionError(f"{label}: resumed flag mismatch: {data!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected start stderr: {result.stderr[:300]!r}")
    return cookies, secrets


def workflow_routes(
    tc: Any,
    *,
    pages: list[bytes] | tuple[bytes, ...] = (),
    posts: list[bytes] | tuple[bytes, ...] = (),
    confirmation_body: bytes | None = None,
    rpc_body: bytes | None = None,
    listing_body: bytes | None = None,
    receipt_body: bytes | None = None,
    extra: dict[tuple[str, str], Any] | None = None,
) -> None:
    routes: dict[tuple[str, str], Any] = {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": 4242}),
    }
    if pages:
        routes[("GET", PAGE_PATH)] = _queued(list(pages))
    if posts:
        routes[("POST", SAVE_PATH)] = _queued(list(posts))
    if confirmation_body is not None:
        routes[("GET", CONFIRM_PATH)] = text_reply(
            confirmation_body.decode(), content_type="text/html; charset=utf-8"
        )
    if rpc_body is not None:
        routes[("POST", RPC_PATH)] = Reply(
            status=200, headers={"Content-Type": "application/json"}, body=rpc_body
        )
    if listing_body is not None:
        routes[("GET", LISTING_PATH)] = text_reply(
            listing_body.decode(), content_type="text/html; charset=utf-8"
        )
    if receipt_body is not None:
        routes[("GET", RECEIPT_PATH)] = text_reply(
            receipt_body.decode(), content_type="text/html; charset=utf-8"
        )
    if extra:
        routes.update(extra)
    install_routes(tc, routes)


def answer_argv(
    tc: Any,
    answers: Any,
    *,
    advance: bool = False,
    allow_unanswered: bool = False,
    yes: bool = True,
    dry_run: bool = False,
    json_output: bool = True,
    allow_real_native: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    raw = answers if isinstance(answers, str) else json.dumps(answers, separators=(",", ":"))
    argv = ["student", "attempt", "answer", "10", "20", "--answers", raw]
    if advance:
        argv.append("--next")
    if allow_unanswered:
        argv.append("--allow-unanswered")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and allow_real_native and not dry_run:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def write_argv(
    tc: Any,
    action: str,
    *,
    allow_unanswered: bool = False,
    yes: bool = True,
    dry_run: bool = False,
    json_output: bool = True,
    allow_real_native: bool = True,
    extra: tuple[str, ...] = (),
) -> list[str]:
    if action not in ("next", "previous", "submit"):
        raise ValueError(f"unexpected write action: {action}")
    argv = ["student", "attempt", action, "10", "20"]
    if allow_unanswered:
        if action == "previous":
            raise ValueError("previous does not accept --allow-unanswered")
        argv.append("--allow-unanswered")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and allow_real_native and not dry_run:
        argv.append("--allow-real-graded-attempt")
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def verify_argv(tc: Any, *, json_output: bool = True, extra: tuple[str, ...] = ()) -> list[str]:
    argv = ["student", "attempt", "verify", "10", "20"]
    if json_output:
        argv.append("--json")
    argv.extend(extra)
    return argv


def status_argv(tc: Any, *, json_output: bool = True) -> list[str]:
    argv = ["student", "attempt", "status", "10", "20"]
    if json_output:
        argv.append("--json")
    return argv


def page_argv(tc: Any, *, json_output: bool = True) -> list[str]:
    argv = ["student", "attempt", "page", "10", "20"]
    if json_output:
        argv.append("--json")
    return argv


def assert_learner_failure(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    native_codes: tuple[str, ...] | str | None = None,
    native_details: Any = None,
    reference_extra: dict[str, Any] | None = None,
) -> Any:
    expect_exit(result, 1, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        keys = set(doc) if isinstance(doc, dict) else set()
        if keys not in ({"ok", "error"}, {"ok", "error", "details"}):
            raise AssertionError(f"{label}: native failure envelope keys mismatch: {sorted(keys)!r}")
        if doc.get("ok") is not False:
            raise AssertionError(f"{label}: native failure lacks ok=false: {doc!r}")
        err = doc.get("error")
        if not isinstance(err, dict) or set(err) != {"code", "message"}:
            raise AssertionError(f"{label}: native failure error object mismatch: {err!r}")
        code = err.get("code")
        actual_message = err.get("message")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
            raise AssertionError(f"{label}: native failure has invalid code: {code!r}")
        if native_codes is not None:
            allowed = (native_codes,) if isinstance(native_codes, str) else native_codes
            if code not in allowed:
                raise AssertionError(f"{label}: native failure code {code!r} not in {allowed!r}")
        if actual_message != message:
            raise AssertionError(
                f"{label}: native failure message mismatch: {actual_message!r} != {message!r}"
            )
        if "details" in doc and doc["details"] != native_details:
            raise AssertionError(f"{label}: native failure details mismatch: {doc['details']!r}")
        if native_details is not None and "details" not in doc:
            raise AssertionError(f"{label}: native failure lacks details: {doc!r}")
    else:
        expected = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": message,
            **(reference_extra or {}),
        }
        if doc != expected:
            raise AssertionError(f"{label}: reference failure mismatch: {doc!r} != {expected!r}")
    if stderr_error_line(result) != message:
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
    return doc


def question_data(
    qid: int,
    *,
    selected: tuple[str, ...] = (),
    blanks: tuple[str, str] = ("", ""),
    saved: bool = False,
) -> dict[str, Any]:
    if qid == 101:
        return {
            "question_id": 101,
            "number": 1,
            "text": "Pick the right answer.",
            "kind": "single-choice",
            "supported": True,
            "choices": [
                {"choice_id": "o1", "text": "Option o1"},
                {"choice_id": "o2", "text": "Option o2"},
            ],
            "selected_choice_ids": list(selected),
            "blanks": [],
            "images": [],
            "saved": saved,
        }
    if qid == 102:
        return {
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
            "selected_choice_ids": list(selected),
            "blanks": [],
            "images": [],
            "saved": saved,
        }
    if qid == 103:
        return {
            "question_id": 103,
            "number": 3,
            "text": "Two plus two is (blank 1) and three plus three is (blank 2)",
            "kind": "fill-blank",
            "supported": True,
            "choices": [],
            "selected_choice_ids": [],
            "blanks": [
                {"blank_id": "601", "number": 1, "value": blanks[0]},
                {"blank_id": "602", "number": 2, "value": blanks[1]},
            ],
            "images": [],
            "saved": saved,
        }
    raise ValueError(f"unexpected synthetic question id: {qid}")


def page_output(
    questions_list: list[dict[str, Any]],
    *,
    page: int = 1,
    has_next: bool = False,
    has_previous: bool = False,
    attempt_id: int = 30,
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": attempt_id,
        "page": page,
        "questions": questions_list,
        "has_next_control": has_next,
        "has_previous_control": has_previous,
        "timer": None,
    }


def receipt_output(
    *, attempt_id: int = 30, attempt_number: int = 1, score: float = 6.0, out_of: float = 25.0, percent: float = 24.0
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": attempt_id,
        "submitted": True,
        "attempt_number": attempt_number,
        "score": score,
        "out_of": out_of,
        "percent": percent,
    }


def status_output(
    *,
    status: str,
    attempt_id: int | None = 30,
    page: int | None = 1,
    operation: str | None = None,
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "status": status,
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": attempt_id,
        "page": page,
        "operation": operation,
        "timer": None,
    }


def assert_form_headers(request: Any, label: str, *, referer: str) -> None:
    if request.headers.get("origin") != ORIGIN:
        raise AssertionError(f"{label}: Origin mismatch: {request.headers.get('origin')!r}")
    if request.headers.get("referer") != ORIGIN + referer:
        raise AssertionError(f"{label}: Referer mismatch: {request.headers.get('referer')!r}")
    if request.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: missing Upgrade-Insecure-Requests")
    if request.headers.get("cache-control") != "max-age=0":
        raise AssertionError(f"{label}: missing Cache-Control max-age=0")


def assert_page_headers(
    request: Any, label: str, *, referer: str | None, reload: bool
) -> None:
    expected_referer = None if referer is None else ORIGIN + referer
    if request.headers.get("referer") != expected_referer:
        raise AssertionError(
            f"{label}: Referer mismatch: {request.headers.get('referer')!r} != {expected_referer!r}"
        )
    if request.headers.get("upgrade-insecure-requests") != "1":
        raise AssertionError(f"{label}: missing Upgrade-Insecure-Requests")
    expected_cache = "max-age=0" if reload else None
    if request.headers.get("cache-control") != expected_cache:
        raise AssertionError(
            f"{label}: Cache-Control mismatch: {request.headers.get('cache-control')!r} != {expected_cache!r}"
        )


def assert_save_fields(
    request: Any,
    label: str,
    *,
    actionparam: str,
    values: dict[str, str],
    absent: tuple[str, ...] = (),
    referer: str,
    flags: dict[str, str],
) -> dict[str, str]:
    assert_form_headers(request, label, referer=referer)
    fields = dict(_multipart_fields(request))
    expected = {
        "d2l_action": "Update",
        "d2l_actionparam": actionparam,
        "QuizTabId": TAB_ID,
        "d2l_referrer": "SESSION_SENTINEL",
        **values,
        **flags,
    }
    for key, value in expected.items():
        if fields.get(key) != value:
            raise AssertionError(f"{label}: field {key!r} mismatch: {fields.get(key)!r} != {value!r}")
    for key in absent:
        if key in fields:
            raise AssertionError(f"{label}: unexpected posted field {key!r}")
    hitcode = fields.get("d2l_hitCode", "")
    if not hitcode.startswith("1234567890"):
        raise AssertionError(f"{label}: hit code does not carry the page seed: {hitcode!r}")
    return fields


def assert_rpc_body(request: Any, label: str, *, attempt_id: int = 30) -> None:
    content_type = request.headers.get("content-type", "")
    if content_type != "application/x-www-form-urlencoded":
        raise AssertionError(f"{label}: unexpected RPC Content-Type: {content_type!r}")
    fields = dict(parse_qsl(request.body.decode("utf-8"), keep_blank_values=True))
    if fields.get("d2l_rf") != "ProcessQuizSubmission":
        raise AssertionError(f"{label}: RPC d2l_rf mismatch: {fields.get('d2l_rf')!r}")
    if fields.get("d2l_action") != "rpc":
        raise AssertionError(f"{label}: RPC d2l_action mismatch: {fields.get('d2l_action')!r}")
    if fields.get("d2l_referrer") != "SESSION_SENTINEL":
        raise AssertionError(f"{label}: RPC d2l_referrer mismatch")
    params = json.loads(fields.get("params", ""))
    if params != {
        "param1": "20",
        "param2": str(attempt_id),
        "param3": False,
        "param4": True,
        "param5": True,
        "param6": False,
        "param7": "",
    }:
        raise AssertionError(f"{label}: RPC params mismatch: {params!r}")
    if not fields.get("d2l_hitcode", "").startswith("1234567890"):
        raise AssertionError(
            f"{label}: RPC hit code does not carry the page seed: {fields.get('d2l_hitcode')!r}"
        )


__all__ = [
    "ADVANCE_UNKNOWN_MESSAGE",
    "AUTOSAVE_POST",
    "REFUSE_LEARNER_FIRST_PAGE",
    "REFUSE_LEARNER_LAST_PAGE",
    "REFUSE_LEARNER_NOT_LAST_PAGE",
    "REFUSE_LEARNER_UNANSWERED",
    "REFUSE_QUIZ_UNANSWERED",
    "CONFIRM_GET",
    "CONFIRM_PATH",
    "ENCODED_SCOPES",
    "FINISHED",
    "FINISHED2",
    "FINISH_POST",
    "LEARNER_BUTTONS",
    "LISTING_GET",
    "LISTING_PATH",
    "NEXT",
    "NEXT_POST",
    "NOT_OPEN_MESSAGE",
    "NOT_SUBMITTED_MESSAGE",
    "ORIGIN",
    "PAGE_PATH",
    "PREVIOUS",
    "PREVIOUS_POST",
    "RECEIPT",
    "REOPEN_MESSAGE",
    "RECEIPT_GET",
    "RECEIPT_PATH",
    "RPC_PATH",
    "RPC_POST",
    "SAVE_PATH",
    "SAVE_UNKNOWN_MESSAGE",
    "SAVE_UNVERIFIED_MESSAGE",
    "TAB_ID",
    "WHOAMI_PATH",
    "_blank",
    "_checkboxes",
    "_learner_question",
    "_radios",
    "_segment",
    "answer_argv",
    "assert_form_headers",
    "assert_learner_failure",
    "assert_no_secrets_in_result",
    "assert_page_headers",
    "assert_requests",
    "assert_rpc_body",
    "assert_save_fields",
    "body",
    "confirm_get",
    "confirmation",
    "finished_reply",
    "goself",
    "listing",
    "page_argv",
    "page_output",
    "parse_success",
    "question_data",
    "questions",
    "receipt_get",
    "receipt_output",
    "reload_reply",
    "reply",
    "rpc_post",
    "saved_reply",
    "start_active_attempt",
    "status_argv",
    "status_output",
    "verify_argv",
    "workflow_routes",
    "write_argv",
]
