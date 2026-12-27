"""Focused two-sided comparisons for learner attempt submit (ATT-07).

These tests use only the synthetic local fixture and check finish, confirmation,
RPC submission, receipt verification, gates, errors and cursor states against
the Python reference.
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
from auth_parity.harness import DEFAULT_PASSPHRASE
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from write_parity.cases_attempt import (
    CHECKPOINT_INVALID_MESSAGE,
    CHECKPOINT_UNREADABLE_MESSAGE,
    QUIZ_SETTINGS,
    TAB_ID,
    WHOAMI_PATH,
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
    OTHER_ACCOUNT_MESSAGE,
    PAGE_PATH,
    SUBMITTED_MESSAGE,
    SUBMIT_UNVERIFIED_MESSAGE,
    _blank,
    _checkboxes,
    _learner_question,
    _radios,
    _segment,
)
from write_parity.support import (
    USAGE_MESSAGE,
    TtyAction,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    expect_exit,
    json_reply,
    install_routes,
    parse_success,
    run_scripted_tty,
    seed_cookies,
    stderr_error_line,
    text_reply,
    tree_state,
)

from write_parity.cases_attempt_timed import TIME_UP_MESSAGE

CASES, case = case_registry()
CURSOR_NAME = "learner-10-20.json"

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


def goself(page: int, change: str, show: str = "true") -> str:
    return (
        ATTEMPT_ROUTE
        + f"quiz_attempt_page_auto.d2l?ou=10&isprv=&impcf=&pg={page}&qi=20&ai=30&dnb=0&cfql=0"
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


FINISHED = onload(
    "parent.infoFrame.UpdateSaved('101,102,103','')",
    "DoConfirmSubmitAuto(20,30,1,'',0)",
)
FINISHED2 = onload(
    "parent.infoFrame.UpdateSaved('103','')",
    "DoConfirmSubmitAuto(20,30,2,'',0)",
)


def confirmation(
    *,
    unanswered: tuple[tuple[int, int, int], ...] = (),
    count: int | None = None,
    attempt_id: int = 30,
    referrer: str = "SESSION_SENTINEL",
    secure_browser: str = "0",
    rldb_use: str = "False",
    extra: str = "",
) -> bytes:
    links = "".join(
        f'<a href="#" onclick="if( Events !== undefined ) {{ Events.ClickQuestion.Raise(0,{page},20,{attempt_id},\'q{qid}\'); }} return false;">'
        f"Question {number}</a>"
        for page, qid, number in unanswered
    )
    total = len(unanswered) if count is None else count
    warning = f"<p>You have {total} unanswered question{'' if total == 1 else 's'}.</p>" if total else ""
    return f'''<form><input type="hidden" name="d2l_referrer" value="{referrer}">
    <input type="hidden" name="HDN_isRldbUse" value="{rldb_use}"><input type="hidden" name="HDN_isUsingRldb" value="{secure_browser}">
    {warning}{links}<button type="button" primary="">Submit Quiz</button><button type="button">Back to Questions</button>{extra}</form>'''.encode()


def reply(result: str = "parent.QuizDone(20,30,'0','0', '0', 'gotoSv' , '');", **changes: Any) -> bytes:
    payload = {
        "ResponseType": 0,
        "IsResultMin": False,
        "Result": result,
        "RedirectUrl": "",
        "MessageArea": {},
        **changes,
    }
    return ("while(true){}" + json.dumps(payload)).encode()


def rpc_reply_raw(body: bytes, status: int = 200) -> Reply:
    return Reply(status=status, headers={"Content-Type": "application/json"}, body=body)

RECEIPT = b"<h1>Quiz</h1><h2>Your work has been saved and submitted</h2><p>Written: Oct 3, 2026</p>"


def listing(
    *,
    in_progress: bool = False,
    attempt_id: int = 30,
    state: str = "",
    grade: str | None = "<label>6</label><label> / </label><label>25</label><label> - </label><label>24 %</label>",
    rows: int = 1,
    number_text: str = "Attempt 1",
) -> bytes:
    href = (
        "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l?isprv=&amp;qi=20&amp;ai="
        f"{attempt_id}&amp;isInPopup=0&amp;cfql=0&amp;fromQB=0&amp;fromSubmissionsList=1&amp;ou=10"
    )
    if in_progress:
        cell = '<td class="d_gn"><div>In progress</div></td>'
    elif grade is None:
        cell = ""
    else:
        cell = f'<td class="d_gn"><div class="dco d2l-d2l-grades-score">{grade}</div></td>'
    row = f'<tr><td><a class="d2l-link" href="{href}">{number_text}</a>{state}</td>{cell}</tr>'
    return f"<table><tr><th>Attempt</th><th>Grade</th></tr>{row * rows}</table>".encode()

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
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "questions": questions_list,
        "has_next_control": has_next,
        "has_previous_control": has_previous,
        "timer": None,
    }


def receipt_output() -> dict[str, Any]:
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


def assert_rpc_body(request: Any, label: str) -> None:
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
        "param2": "30",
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


def _saved_page(*, page: int = 1) -> bytes:
    return body(
        questions(
            page=page,
            sc=("o2",),
            ms=("o11", "o13"),
            fb=("four", "six"),
            saved=("True", "True", "True"),
        ),
        page=page,
    )


def _rewrite_cursor(tc: Any, path: Any, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


def _restore_cursor(path: Any, raw: bytes) -> None:
    path.write_bytes(raw)
    path.chmod(0o600)


def _cursor_path(tc: Any) -> Any:
    return tc.config / CURSOR_NAME


def _assert_unknown_submit(tc: Any, result: Any, label: str, requests: int) -> None:
    assert_learner_failure(
        tc,
        result,
        label,
        "Quiz submission could not be verified. Check the quiz's submissions before retrying.",
        native_codes="unknown_outcome",
    )
    if len(result.requests) != requests:
        raise AssertionError(
            f"{label}: expected {requests} requests, got {len(result.requests)}: "
            f"{[(r.method, r.path) for r in result.requests]!r}"
        )


def _assert_uncertain_cursor(tc: Any, path: Any, label: str) -> None:
    state = _decrypt_cursor(tc, path)
    if (state.get("status"), state.get("operation")) != ("uncertain", "submit"):
        raise AssertionError(f"{label}: cursor not uncertain submit: {state!r}")


@case(
    "ATT-07-submit-help-gates-dry-run",
    "attempt submit help, parent listing, usage, opt-in gate, cancellation and dry-run",
    "ATT-07",
)
def att_07_submit_help_gates_dry_run(tc: Any) -> dict[str, Any]:
    NEEDS_YES = "Operation cancelled. Use --yes for non-interactive quiz attempt changes."
    NEEDS_OPT_IN = (
        "Refusing to change a graded attempt without --allow-real-graded-attempt. "
        "Pass --allow-real-graded-attempt to confirm this remote write."
    )
    checks = 0

    parent = tc.run(["student", "attempt", "--help"])
    expect_exit(parent, 0, "parent-help")
    if "submit" not in parent.stdout or "Usage:" not in parent.stdout:
        raise AssertionError(f"parent-help: submit missing from listing: {parent.stdout[:600]!r}")
    checks += 1

    leaf = tc.run(["student", "attempt", "submit", "--help"])
    expect_exit(leaf, 0, "leaf-help")
    for token in ("Usage:", "SUBMIT_COURSE_ID_QUIZ_ID") if False else ("Usage:", "--allow-unanswered", "--yes", "--dry-run", "--json", "--help"):
        if token not in leaf.stdout:
            raise AssertionError(f"leaf-help: missing {token!r}: {leaf.stdout[:800]!r}")
    if tc.is_native:
        for token in (
            "This remote write requires --allow-real-graded-attempt. --dry-run prints\n  the plan without opening credentials or making network requests.",
            "--allow-real-graded-attempt  Required opt-in for a real graded attempt change.",
        ):
            if token not in leaf.stdout:
                raise AssertionError(f"leaf-help: native help missing {token!r}")
    elif "--allow-real-graded-attempt" in leaf.stdout:
        raise AssertionError("leaf-help: reference help unexpectedly lists native opt-in")
    checks += 1

    for label, argv, json_mode in (
        ("usage-unknown-flag", ["student", "attempt", "submit", "10", "20", "--bogus"], False),
        ("usage-unknown-flag-json", ["student", "attempt", "submit", "10", "20", "--bogus", "--json"], True),
        ("usage-bad-id", ["student", "attempt", "submit", "x", "20"], False),
        ("usage-missing-quiz", ["student", "attempt", "submit", "10"], False),
        ("usage-equals-flag", ["student", "attempt", "submit", "10", "20", "--allow-unanswered=1"], False),
    ):
        result = tc.run(argv)
        expect_exit(result, 1 if json_mode else 2, label)
        if "Usage:" not in result.stderr or USAGE_MESSAGE not in result.stderr:
            raise AssertionError(f"{label}: missing usage diagnostics: {result.stderr[:400]!r}")
        if json_mode:
            doc = parse_json_document(result.stdout)
            expected = (
                {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
                if tc.is_native
                else {"error": USAGE_MESSAGE}
            )
            if doc != expected:
                raise AssertionError(f"{label}: usage JSON mismatch: {doc!r} != {expected!r}")
        elif result.stdout != "":
            raise AssertionError(f"{label}: usage wrote stdout: {result.stdout[:300]!r}")
        checks += 1

    before_dry = tree_state(tc.config)
    for allow_unanswered in (False, True):
        for json_mode in (True, False):
            label = f"dry-run-{allow_unanswered}-{json_mode}"
            argv = ["student", "attempt", "submit", "10", "20", "--dry-run"]
            if allow_unanswered:
                argv.append("--allow-unanswered")
            if json_mode:
                argv.append("--json")
            if tc.is_native:
                argv.append("--allow-real-graded-attempt")
            result = tc.run(argv)
            expect_exit(result, 0, label)
            if result.requests:
                raise AssertionError(f"{label}: dry-run contacted fixture: {result.requests!r}")
            if result.stderr != "":
                raise AssertionError(f"{label}: dry-run stderr: {result.stderr[:300]!r}")
            expected = {
                "mode": "learner",
                "operation": "submit",
                "course_id": 10,
                "quiz_id": 20,
                "dry_run": True,
                "options": {"allow_unanswered": allow_unanswered},
            }
            data = parse_success(tc, result, label) if json_mode else parse_json_document(result.stdout)
            if data != expected:
                raise AssertionError(f"{label}: dry-run mismatch: {data!r} != {expected!r}")
            checks += 1

    # Non-TTY without --yes is cancelled before the opt-in check and before any request.
    for json_mode in (True, False):
        label = f"cancel-nontty-{json_mode}"
        argv = ["student", "attempt", "submit", "10", "20"]
        if tc.is_native:
            argv.append("--allow-real-graded-attempt")
        if json_mode:
            argv.append("--json")
        result = tc.run(argv)
        expect_exit(result, 1, label)
        if result.requests:
            raise AssertionError(f"{label}: cancellation contacted fixture")
        if result.stderr != NEEDS_YES + "\n":
            raise AssertionError(f"{label}: cancel stderr mismatch: {result.stderr!r}")
        if json_mode:
            doc = parse_json_document(result.stdout)
            expected = (
                {"ok": False, "error": {"code": "cancelled", "message": NEEDS_YES}, "details": {"cancelled": True}}
                if tc.is_native
                else {"cancelled": True}
            )
            if doc != expected:
                raise AssertionError(f"{label}: cancel JSON mismatch: {doc!r} != {expected!r}")
        elif result.stdout != "":
            raise AssertionError(f"{label}: human cancel wrote stdout: {result.stdout[:200]!r}")
        checks += 1

    # --yes without the native opt-in is refused; reference has no such flag.
    if tc.is_native:
        label = "missing-opt-in"
        result = tc.run(["student", "attempt", "submit", "10", "20", "--yes", "--json"])
        expect_exit(result, 1, label)
        if result.requests:
            raise AssertionError(f"{label}: opt-in refusal contacted fixture")
        doc = parse_json_document(result.stdout)
        expected = {"ok": False, "error": {"code": "refused", "message": NEEDS_OPT_IN}}
        if doc != expected:
            raise AssertionError(f"{label}: opt-in JSON mismatch: {doc!r} != {expected!r}")
        if result.stderr != NEEDS_OPT_IN + "\n":
            raise AssertionError(f"{label}: opt-in stderr mismatch: {result.stderr!r}")
        checks += 1

    after_dry = tree_state(tc.config)
    if after_dry != before_dry:
        raise AssertionError(f"dry-run/gate untouched config changed: {before_dry!r} -> {after_dry!r}")
    return {"checks": checks}


@case(
    "ATT-07-submit-happy-path",
    "attempt submit saves finish, confirms, posts RPC and verifies receipt and status",
    "ATT-07",
)
def att_07_submit_happy_path(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    label = "submit-happy"
    page_path = _page_route(1, 30)
    frame = _attempt_frame_route(1, 30)
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit"))
    data = parse_success(tc, result, label)
    expected = receipt_output()
    if data != expected:
        raise AssertionError(f"{label}: receipt mismatch: {data!r} != {expected!r}")
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:400]!r}")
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
        label,
        cookies=cookies,
    )
    assert_page_headers(result.requests[1], f"{label}-page", referer=frame, reload=True)
    assert_save_fields(
        result.requests[2],
        f"{label}-finish",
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
    assert_page_headers(result.requests[3], f"{label}-confirm", referer=FINISH_POST, reload=False)
    rpc = result.requests[4]
    if rpc.headers.get("origin") != ORIGIN or rpc.headers.get("referer") != ORIGIN + frame:
        raise AssertionError(f"{label}: RPC Origin/Referer mismatch: {rpc.headers!r}")
    assert_rpc_body(rpc, f"{label}-rpc")
    assert_page_headers(result.requests[5], f"{label}-listing", referer=None, reload=True)
    assert_page_headers(result.requests[6], f"{label}-receipt", referer=frame, reload=False)
    assert_no_secrets_in_result(result, secrets, label)

    status = tc.run(status_argv(tc))
    status_data = parse_success(tc, status, f"{label}-status")
    if status_data != status_output(status="submitted", page=1, operation=None):
        raise AssertionError(f"{label}: status mismatch: {status_data!r}")
    if status.requests:
        raise AssertionError(f"{label}: status contacted fixture")
    return {"checks": 9}


@case(
    "ATT-07-submit-later-page",
    "attempt submit from page two posts from its own page URL while using the page-one frame",
    "ATT-07",
)
def att_07_submit_later_page(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    start_active_attempt(tc, page)
    path = _cursor_path(tc)

    def _later(state: dict[str, Any]) -> None:
        state["page"] = 2
        state["frame_page"] = 1
        state["show_incorrect_only"] = "true"
        state["page_state"] = {
            "page": 2,
            "scopes": '{"1":["pagenum"],"2":["lcs"],"3":["grid"]}',
            "page_id": 4242,
            "from_page": 1,
            "from_change": None,
        }

    _rewrite_cursor(tc, path, _later)
    label = "submit-later-page"
    page2 = _saved_page(page=2)
    page2_path = goself(2, "0")
    frame = _attempt_frame_route(1, 30)
    workflow_routes(
        tc,
        pages=[page2],
        posts=[FINISHED2],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit"))
    data = parse_success(tc, result, label)
    if data != receipt_output():
        raise AssertionError(f"{label}: receipt mismatch: {data!r}")
    confirm_get = CONFIRM_GET.replace("&btlp=1&", "&btlp=2&")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", page2_path),
            ("POST", FINISH_POST),
            ("GET", confirm_get),
            ("POST", RPC_POST),
            ("GET", LISTING_GET),
            ("GET", RECEIPT_GET),
        ],
        label,
    )
    assert_page_headers(result.requests[1], f"{label}-page2", referer=_page_route(1, 30), reload=True)
    assert_save_fields(
        result.requests[2],
        f"{label}-finish",
        actionparam="5,2",
        values={
            "tAtom201_300": "o2",
            "tAtom202_300_o11": "1",
            "tAtom202_300_o13": "1",
            "tAtom203_300_601": "four",
            "tAtom203_300_602": "six",
        },
        absent=("tAtom202_300_o12",),
        referer=page2_path,
        flags={"z_c": "3", "z_r101": "1", "z_r102": "1", "z_r103": "1", "z_r104": "0"},
    )
    assert_page_headers(result.requests[3], f"{label}-confirm", referer=FINISH_POST, reload=False)
    assert_page_headers(result.requests[6], f"{label}-receipt", referer=frame, reload=False)
    return {"checks": 4}


@case(
    "ATT-07-submit-unanswered-refusal-and-override",
    "attempt submit refuses unanswered questions unless allowed and sends rldb false when empty",
    "ATT-07",
)
def att_07_submit_unanswered_refusal_and_override(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    raw = path.read_bytes()
    raw_state = _decrypt_cursor(tc, path)
    label = "unanswered-refusal"
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(unanswered=((1, 102, 2),)),
    )
    result = tc.run(write_argv(tc, "submit"))
    expect_exit(result, 1, label)
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30)), ("POST", FINISH_POST), ("GET", CONFIRM_GET)],
        label,
        cookies=cookies,
    )
    doc = parse_json_document(result.stdout)
    unanswered = [{"page": 1, "question_id": 102, "number": 2}]
    if tc.is_native:
        expected = {
            "ok": False,
            "error": {"code": "refused", "message": REFUSE_QUIZ_UNANSWERED},
            "details": {"unanswered": unanswered},
        }
        if doc != expected:
            raise AssertionError(f"{label}: native unanswered doc mismatch: {doc!r} != {expected!r}")
    else:
        expected = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "error": REFUSE_QUIZ_UNANSWERED,
            "unanswered": unanswered,
        }
        if doc != expected:
            raise AssertionError(f"{label}: reference unanswered doc mismatch: {doc!r} != {expected!r}")
    if stderr_error_line(result) != REFUSE_QUIZ_UNANSWERED + " Question 2 (page 1) is unanswered.":
        raise AssertionError(f"{label}: stderr mismatch: {result.stderr!r}")
    restored = _decrypt_cursor(tc, path)
    if restored.get("status") != "active" or restored != raw_state:
        raise AssertionError(
            f"{label}: unanswered refusal did not keep active cursor: {restored!r} != {raw_state!r}"
        )
    assert_no_secrets_in_result(result, secrets, label)

    label = "unanswered-override-rldb-false"
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(unanswered=((1, 102, 2),), rldb_use=""),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    result = tc.run(write_argv(tc, "submit", allow_unanswered=True))
    data = parse_success(tc, result, label)
    if data != receipt_output():
        raise AssertionError(f"{label}: receipt mismatch: {data!r}")
    fields = dict(parse_qsl(result.requests[4].body.decode("utf-8"), keep_blank_values=True))
    params = json.loads(fields["params"])
    if params["param5"] is not False:
        raise AssertionError(f"{label}: expected param5 false: {params!r}")
    if len(result.requests) != 7:
        raise AssertionError(f"{label}: expected 7 requests: {[(r.method, r.path) for r in result.requests]!r}")
    return {"checks": 4}


@case(
    "ATT-07-submit-prechecks",
    "attempt submit refuses absent, time-up, other-account, submitted, uncertain, older and next-page cursors",
    "ATT-07",
)
def att_07_submit_prechecks(tc: Any) -> dict[str, Any]:
    checks = 0
    # Absent cursor: no requests.
    label = "absent"
    result = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(tc, result, label, NOT_OPEN_MESSAGE, native_codes="refused")
    if result.requests:
        raise AssertionError(f"{label}: absent submit contacted fixture")
    checks += 1

    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    raw = path.read_bytes()

    def _precheck(label: str, mutate: Any, message: str, requests_paths: list[tuple[str, str]], code: str | None = None) -> None:
        nonlocal checks
        _restore_cursor(path, raw)
        _rewrite_cursor(tc, path, mutate)
        mutated = path.read_bytes()
        if requests_paths:
            if label == "has-next":
                workflow_routes(tc, pages=[body(questions(sc=("o2",), ms=("o11", "o13"), fb=("four", "six")), extra=LEARNER_BUTTONS + NEXT)])
            else:
                workflow_routes(tc)
        result = tc.run(write_argv(tc, "submit"))
        assert_learner_failure(
            tc,
            result,
            label,
            message,
            native_codes=code,
        )
        assert_requests(result, requests_paths, label, cookies=cookies)
        if path.read_bytes() != mutated:
            raise AssertionError(f"{label}: refusal changed cursor")
        assert_no_secrets_in_result(result, secrets, label)
        checks += 1

    def _time_up(state: dict[str, Any]) -> None:
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": __import__("time").time() - 10.0,
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    _precheck("time-up", _time_up, TIME_UP_MESSAGE, [], "validation")

    def _wrong_actor(state: dict[str, Any]) -> None:
        state["actor_id"] = 999

    _precheck("wrong-actor", _wrong_actor, OTHER_ACCOUNT_MESSAGE, [("GET", WHOAMI_PATH)], "refused")

    def _submitted(state: dict[str, Any]) -> None:
        state["status"] = "submitted"
        state["operation"] = None

    _precheck("submitted", _submitted, SUBMITTED_MESSAGE, [("GET", WHOAMI_PATH)], "refused")

    def _uncertain(op: str, message: str, label: str) -> None:
        def mutate(state: dict[str, Any]) -> None:
            state["status"] = "uncertain"
            state["operation"] = op
        _precheck(label, mutate, message, [("GET", WHOAMI_PATH)], "refused")

    _uncertain("submit", SUBMIT_UNVERIFIED_MESSAGE, "uncertain-submit")
    _uncertain("answer", SAVE_UNVERIFIED_MESSAGE, "uncertain-answer")
    _uncertain("next", REOPEN_MESSAGE, "uncertain-next")

    def _older(state: dict[str, Any]) -> None:
        for key in ("tab_id", "frame_page", "show_incorrect_only", "page_state"):
            state.pop(key, None)
        state.pop("forward_only", None)

    _precheck(
        "older-cursor",
        _older,
        "This attempt was opened by an older CLI version. Run attempt start to continue it.",
        [("GET", WHOAMI_PATH)],
        "refused",
    )

    # Has Next control refusal occurs after reading the page, before finish POST.
    _restore_cursor(path, raw)
    workflow_routes(tc, pages=[body(questions(sc=("o2",), ms=("o11", "o13"), fb=("four", "six")), extra=LEARNER_BUTTONS + NEXT)])
    before_next = _decrypt_cursor(tc, path)
    result = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(tc, result, "has-next", REFUSE_LEARNER_NOT_LAST_PAGE, native_codes="refused")
    assert_requests(result, [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))], "has-next", cookies=cookies)
    after_next = _decrypt_cursor(tc, path)
    if after_next != before_next or after_next.get("status") != "active":
        raise AssertionError(f"has-next: refusal changed cursor: {after_next!r} != {before_next!r}")
    checks += 1

    # Unreadable checkpoint: no requests, storage error.
    _restore_cursor(path, raw)
    path.write_text("not a sealed checkpoint", encoding="utf-8")
    path.chmod(0o600)
    before_bad = path.read_bytes()
    result = tc.run(write_argv(tc, "submit"))
    reference_invalid = "The saved quiz attempt checkpoint is invalid. Run attempt start to replace it."
    assert_learner_failure(
        tc,
        result,
        "unreadable",
        CHECKPOINT_UNREADABLE_MESSAGE if tc.is_native else reference_invalid,
        native_codes="storage",
    )
    if result.requests or path.read_bytes() != before_bad:
        raise AssertionError("unreadable: changed state or contacted fixture")
    checks += 1
    return {"checks": checks}


@case(
    "ATT-07-submit-unknown-failures",
    "attempt submit keeps uncertain cursor on unexpected finish, confirmation, RPC, listing and receipt results",
    "ATT-07",
)
def att_07_submit_unknown_failures(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    raw = path.read_bytes()
    checks = 0

    def _fail(
        label: str,
        *,
        posts: list[bytes] | tuple[bytes, ...] | None = None,
        confirmation_body: bytes | None = None,
        rpc_body: bytes | None = None,
        listing_body: bytes | None = None,
        receipt_body: bytes | None = None,
        extra: dict[tuple[str, str], Any] | None = None,
        requests: int,
    ) -> None:
        nonlocal checks
        _restore_cursor(path, raw)
        workflow_routes(
            tc,
            pages=[page],
            posts=[FINISHED] if posts is None else posts,
            confirmation_body=confirmation() if confirmation_body is None else confirmation_body,
            rpc_body=reply() if rpc_body is None else rpc_body,
            listing_body=listing() if listing_body is None else listing_body,
            receipt_body=RECEIPT if receipt_body is None else receipt_body,
            extra=extra,
        )
        result = tc.run(write_argv(tc, "submit"))
        _assert_unknown_submit(tc, result, label, requests)
        _assert_uncertain_cursor(tc, path, label)
        assert_no_secrets_in_result(result, secrets, label)
        checks += 1

    _fail(
        "finish-unknown-qid",
        posts=[onload("parent.infoFrame.UpdateSaved('101,104','')", "DoConfirmSubmitAuto(20,30,1,'',0)")],
        requests=3,
    )
    _fail(
        "finish-wrong-page",
        posts=[onload("parent.infoFrame.UpdateSaved('101','')", "DoConfirmSubmitAuto(20,30,2,'',0)")],
        requests=3,
    )
    _fail(
        "finish-reload-reply",
        posts=[reload_reply(1)],
        requests=3,
    )
    _fail(
        "finish-500",
        extra={("POST", SAVE_PATH): Reply(status=500, headers={"Content-Type": "text/html"}, body=b"error")},
        requests=3,
    )

    confirmation_invalid = (
        ("confirm-checkbox", confirmation(extra='<input type="checkbox" name="attemptCanBeGraded">')),
        ("confirm-secure-browser", confirmation(secure_browser="1")),
        ("confirm-referrer", confirmation(referrer="OTHER_SESSION")),
        ("confirm-disabled-button", confirmation().replace(b'primary="">Submit Quiz', b"disabled>Submit Quiz")),
        ("confirm-aria-disabled", confirmation().replace(b'primary="">Submit Quiz', b'primary="" aria-disabled="true">Submit Quiz')),
        ("confirm-hidden-button", confirmation().replace(b'primary="">Submit Quiz', b'primary="" class="d2l-hidden">Submit Quiz')),
        (
            "confirm-fieldset-disabled",
            confirmation().replace(
                b'<button type="button" primary="">Submit Quiz</button>',
                b'<fieldset disabled><button type="button" primary="">Submit Quiz</button></fieldset>',
            ),
        ),
        (
            "confirm-disabled-plus-hidden",
            confirmation().replace(
                b'primary="">Submit Quiz</button>',
                b'disabled>Submit Quiz</button><button type="button" hidden>Submit Quiz</button>',
            ),
        ),
        ("confirm-count-mismatch", confirmation(count=1)),
        ("confirm-count-mismatch-with-link", confirmation(unanswered=((1, 102, 2),), count=2)),
        ("confirm-bad-attempt-link", confirmation(unanswered=((1, 102, 2),), attempt_id=31)),
        ("confirm-bad-question-label", confirmation(unanswered=((1, 102, 2),)).replace(b"Question 2", b"Question two")),
        ("confirm-bad-return-false", confirmation(unanswered=((1, 102, 2),)).replace(b"return false;", b"steal(); return false;")),
    )
    for label, body_bytes in confirmation_invalid:
        _fail(label, confirmation_body=body_bytes, requests=4)

    rpc_invalid = (
        ("rpc-preview", reply(result="parent.QuizDone(20,30,'1','0','0','gotoSv','')")),
        ("rpc-wrong-attempt", reply(result="parent.QuizDone(20,31,'0','0','0','gotoSv','')")),
        ("rpc-extra-call", reply(result="parent.QuizDone(20,30,'0','0','0','gotoSv','');evil()")),
        ("rpc-response-type", reply(ResponseType=1)),
        ("rpc-min-result", reply(IsResultMin=True)),
        ("rpc-redirect", reply(RedirectUrl="/somewhere")),
        ("rpc-missing-result", b'{"ResponseType":0,"IsResultMin":false,"RedirectUrl":""}'),
        ("rpc-non-json", b"not json at all"),
    )
    for label, rpc_bytes in rpc_invalid:
        _fail(label, rpc_body=rpc_bytes, requests=5)
    _fail(
        "rpc-oversize",
        extra={("POST", RPC_PATH): Reply(status=200, headers={"Content-Type": "text/html"}, body=b"x" * 65537)},
        requests=5,
    )
    _fail(
        "rpc-500",
        extra={("POST", RPC_PATH): Reply(status=500, headers={"Content-Type": "application/json"}, body=reply())},
        requests=5,
    )
    _fail(
        "rpc-auth-expiry",
        extra={("POST", RPC_PATH): Reply(status=403, headers={"Content-Type": "text/html"}, body=b"expired")},
        requests=5,
    )

    _fail("listing-in-progress", listing_body=listing(in_progress=True), requests=6)
    _fail("listing-in-progress-state", listing_body=listing(state="<label> (In progress)</label>"), requests=6)
    _fail("listing-state-casefold", listing_body=listing(state="<label> (IN PROGRESS)</label>"), requests=6)
    _fail("listing-wrong-attempt", listing_body=listing(attempt_id=31), requests=6)
    _fail("listing-duplicate-rows", listing_body=listing(rows=2), requests=6)

    _fail(
        "receipt-bad-heading",
        receipt_body=b"<h2>Quiz Submission Confirmation</h2>",
        requests=7,
    )
    _fail(
        "receipt-still-in-progress",
        receipt_body=RECEIPT + b"<p>This attempt is still in progress.</p>",
        requests=7,
    )
    _fail(
        "receipt-still-in-progress-casefold",
        receipt_body=RECEIPT + b"<p>This attempt is Still In Progress.</p>",
        requests=7,
    )

    # After an unknown outcome, submit refuses with SUBMIT_UNVERIFIED without paging again.
    _restore_cursor(path, raw)
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(ResponseType=1),
        listing_body=listing(),
        receipt_body=RECEIPT,
    )
    first = tc.run(write_argv(tc, "submit"))
    _assert_unknown_submit(tc, first, "settle-first", 5)
    _assert_uncertain_cursor(tc, path, "settle-first")
    workflow_routes(tc)
    second = tc.run(write_argv(tc, "submit"))
    assert_learner_failure(
        tc,
        second,
        "settle-second",
        SUBMIT_UNVERIFIED_MESSAGE,
        native_codes="refused",
    )
    assert_requests(second, [("GET", WHOAMI_PATH)], "settle-second", cookies=cookies)
    _assert_uncertain_cursor(tc, path, "settle-second")
    checks += 1

    # Auth expiry on the page-save POST is unknown too, with the page request included.
    _restore_cursor(path, raw)
    workflow_routes(
        tc,
        pages=[page],
        posts=[FINISHED],
        confirmation_body=confirmation(),
        rpc_body=reply(),
        listing_body=listing(),
        receipt_body=RECEIPT,
        extra={("POST", SAVE_PATH): Reply(status=403, headers={"Content-Type": "text/html"}, body=b"expired")},
    )
    result = tc.run(write_argv(tc, "submit"))
    _assert_unknown_submit(tc, result, "finish-auth-expiry", 3)
    _assert_uncertain_cursor(tc, path, "finish-auth-expiry")
    checks += 1
    return {"checks": checks}


@case(
    "ATT-07-submit-status-unicode",
    "attempt submit reuses Python-compatible status normalization and keeps unknown cursors without replay",
    "ATT-07",
)
def att_07_submit_status_unicode(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    cookies, secrets = start_active_attempt(tc, page)
    path = _cursor_path(tc)
    raw = path.read_bytes()
    checks = 0

    def _run(
        label: str,
        listing_body: bytes,
        receipt_body: bytes,
        *,
        expected: str,
        requests: int,
    ) -> None:
        nonlocal checks
        _restore_cursor(path, raw)
        workflow_routes(
            tc,
            pages=[page],
            posts=[FINISHED],
            confirmation_body=confirmation(),
            rpc_body=reply(),
            listing_body=listing_body,
            receipt_body=receipt_body,
        )
        result = tc.run(write_argv(tc, "submit"))
        if expected == "submitted":
            data = parse_success(tc, result, label)
            wanted = {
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
            if data != wanted:
                raise AssertionError(f"{label}: submitted result mismatch: {data!r}")
            if len(result.requests) != requests:
                raise AssertionError(
                    f"{label}: expected {requests} requests, got {len(result.requests)}"
                )
            state = _decrypt_cursor(tc, path)
            if state.get("status") != "submitted":
                raise AssertionError(f"{label}: cursor not submitted: {state!r}")
            assert_no_secrets_in_result(result, secrets, label)
        else:
            _assert_unknown_submit(tc, result, label, requests)
            _assert_uncertain_cursor(tc, path, label)
            assert_no_secrets_in_result(result, secrets, label)
            workflow_routes(tc)
            second = tc.run(write_argv(tc, "submit"))
            second_label = f"{label}-no-replay"
            assert_learner_failure(
                tc,
                second,
                second_label,
                SUBMIT_UNVERIFIED_MESSAGE,
                native_codes="refused",
            )
            assert_requests(second, [("GET", WHOAMI_PATH)], second_label, cookies=cookies)
            _assert_uncertain_cursor(tc, path, second_label)
            assert_no_secrets_in_result(second, secrets, second_label)
        checks += 1

    for cp in (0x1C, 0x1D, 0x1E, 0x1F):
        _run(
            f"listing-separator-{cp:02x}",
            listing(state=f"<div>In{chr(cp)}Progress</div>"),
            RECEIPT,
            expected="unknown",
            requests=6,
        )
    for label, state in (
        ("listing-sharp-s", "<div>In Progre\u00df</div>"),
        ("listing-capital-sharp-s", "<div>IN PROGRE\u1e9e</div>"),
        ("listing-long-s", "<div>In Progre\u017f\u017f</div>"),
        ("listing-ascii-in-progress", "<div>In Progress</div>"),
        ("listing-nbsp-in-progress", "<div>In\u00a0Progress</div>"),
    ):
        _run(
            label,
            listing(state=state),
            RECEIPT,
            expected="unknown",
            requests=6,
        )
    for label, extra in (
        ("receipt-sharp-s", "<p>Still In Progre\u00df</p>"),
        ("receipt-capital-sharp-s", "<p>STILL IN PROGRE\u1e9e</p>"),
        ("receipt-mixed-nodes", "<p>Still <b>In</b> Progre\u00df</p>"),
        ("receipt-ascii-in-progress", "<p>Still in progress</p>"),
    ):
        _run(
            label,
            listing(),
            RECEIPT + extra.encode(),
            expected="unknown",
            requests=7,
        )
    for label, extra in (
        ("receipt-x1c-inside", "<p>Still\x1cIn\x1cProgress</p>"),
        ("receipt-nbsp-inside", "<p>Still In\u00a0Progress</p>"),
    ):
        _run(
            label,
            listing(),
            RECEIPT + extra.encode(),
            expected="submitted",
            requests=7,
        )
    _run("control-submitted", listing(), RECEIPT, expected="submitted", requests=7)
    return {"checks": checks}


@case(
    "ATT-07-submit-grade-percent-matrix",
    "attempt submit reports score, out_of and percent only as the listing shows them",
    "ATT-07",
)
def att_07_submit_grade_percent_matrix(tc: Any) -> dict[str, Any]:
    page = _saved_page()
    start_active_attempt(tc, page)
    path = _cursor_path(tc)
    raw = path.read_bytes()
    checks = 0
    cases: list[tuple[str, str | None, tuple[float | None, float | None], float | None]] = [
        (
            "default",
            "<label>6</label><label> / </label><label>25</label><label> - </label><label>24 %</label>",
            (6.0, 25.0),
            24.0,
        ),
        (
            "percent-after-slash-dash",
            "<label>/ </label><label> - </label><label>88.89 %</label>",
            (None, None),
            88.89,
        ),
        ("percent-alone", "<label>88.89 %</label>", (None, None), 88.89),
        ("percent-decimal-comma", "<label>88,89 %</label>", (None, None), 88.89),
        ("blank-cell", "", (None, None), None),
        ("no-cell", None, (None, None), None),
        ("pending", "<label>Pending Evaluation</label>", (None, None), None),
        (
            "extra-text-after-percent",
            "<label>6</label><label> / </label><label>25</label><label> - </label><label>24 %</label><label>(rescored)</label>",
            (6.0, 25.0),
            None,
        ),
        ("signed-negative", "<label> - </label><label>-5 %</label>", (None, None), None),
        ("signed-negative-alone", "<label>-5 %</label>", (None, None), None),
        ("stray-dash", "<label>-</label><label>5 %</label>", (None, None), None),
    ]
    for label, grade, points, percent in cases:
        _restore_cursor(path, raw)
        workflow_routes(
            tc,
            pages=[page],
            posts=[FINISHED],
            confirmation_body=confirmation(),
            rpc_body=reply(),
            listing_body=listing(grade=grade),
            receipt_body=RECEIPT,
        )
        result = tc.run(write_argv(tc, "submit"))
        data = parse_success(tc, result, f"grade-{label}")
        expected = {
            "mode": "learner",
            "course_id": 10,
            "quiz_id": 20,
            "attempt_id": 30,
            "submitted": True,
            "attempt_number": 1,
            "score": points[0],
            "out_of": points[1],
            "percent": percent,
        }
        if data != expected:
            raise AssertionError(f"grade-{label}: mismatch: {data!r} != {expected!r}")
        if len(result.requests) != 7:
            raise AssertionError(f"grade-{label}: expected 7 requests: {len(result.requests)}")
        checks += 1
    return {"checks": checks}
