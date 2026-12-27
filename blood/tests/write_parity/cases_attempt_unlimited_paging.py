"""Two-sided learner start checks for unlimited attempts, paging and forward-only (ATT-01)."""
from __future__ import annotations

from html import escape
from typing import Any

from auth_parity.harness import Reply
from read_parity.support import ORIGIN
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    QUIZ_DETAIL_PATH,
    QUIZ_SETTINGS,
    SUMMARY_PATH,
    SUMMARY_ROUTE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _attempt_frame_route,
    _learner_page,
    _page_route,
    _process_page,
    _start_routes,
    _summary_page,
    _timer_header,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_safety import (
    FRESH_INTENT,
    _assert_cursor_file,
    _assert_cursor_sealed,
    _assert_lock_busy,
    _assert_lock_free,
    _observe_at_post,
)
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    parse_success,
    request_targets,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()

START_UNKNOWN_MESSAGE = (
    "Quiz start could not be verified. Read the quiz state before starting again."
)

VISIBLE_CONTROLS = (
    '<button type="button">Next Page</button>'
    '<button type="button">Previous Page</button>'
)
HIDDEN_CONTROLS = (
    '<button type="button" hidden>Next Page</button>'
    '<button type="button" class="d2l-hidden">Previous Page</button>'
    '<button type="button" style="display: none">Next Page</button>'
    '<button type="button" style="visibility: hidden">Previous Page</button>'
    "<div hidden><button type=\"button\">Next Page</button>"
    '<button type="button">Previous Page</button></div>'
)
DISABLED_CONTROLS = (
    '<button type="button" disabled>Next Page</button>'
    '<button type="button" aria-disabled="true">Previous Page</button>'
    '<button type="button" inert>Next Page</button>'
    "<fieldset disabled><button type=\"button\">Previous Page</button></fieldset>"
    '<div inert><button type="button">Next Page</button></div>'
)
TEMPLATE_CONTROLS = (
    "<template><button type=\"button\">Next Page</button>"
    '<button type="button">Previous Page</button></template>'
)
QUESTION_CONTROLS = (
    '<button type="button">Next Page</button>'
    '<button type="button">Previous Page</button>'
)


def _install_flow(
    tc: Any,
    summary: bytes,
    *,
    settings: dict[str, Any] | None = None,
    page: int = 1,
    attempt_id: int = 30,
    resume: bool = False,
    process_tab_id: str | None = TAB_ID,
    timer_header: bytes | None = None,
    learner_page: bytes | None = None,
    on_process: Any = None,
) -> dict[str, str]:
    query = f"ou=10&qi=20&isprv=&fromQB=0&inProgress={1 if resume else 0}"
    outer = f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"
    inner = f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"
    process = f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"
    frame = _attempt_frame_route(page, attempt_id)
    timer = _timer_route(attempt_id)
    page_path = _page_route(page, attempt_id)
    routes = _start_routes(summary, settings=settings)
    routes[("POST", SUMMARY_ROUTE)] = Reply(status=302, headers={"Location": outer})
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        f'<iframe src="{escape(inner, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = text_reply(
        f'<iframe name="hiddenFrame" src="{escape(process, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )

    def _process(_request: Any) -> Reply:
        if on_process is not None:
            on_process()
        return text_reply(
            _process_page(attempt_id=attempt_id, page=page, tab_id=process_tab_id).decode(),
            content_type="text/html; charset=utf-8",
        )

    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = _process
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(page_path, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        (
            _timer_header(attempt_id=attempt_id)
            if timer_header is None
            else timer_header
        ).decode(),
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l")] = text_reply(
        (
            _learner_page(
                page=page,
                attempt_id=attempt_id,
                question_id=101 if page == 1 else 101 + page,
                ordinal=page,
            )
            if learner_page is None
            else learner_page
        ).decode(),
        content_type="text/html; charset=utf-8",
    )
    install_routes(tc, routes)
    return {
        "post": f"{SUMMARY_ROUTE}?qi=20&ou=10&cfql=0&inProgress={'true' if resume else 'false'}",
        "outer": outer,
        "inner": inner,
        "process": process,
        "frame": frame,
        "timer": timer,
        "learner_page": page_path,
    }


def _learner_page_with_controls(
    *,
    page: int = 1,
    attempt_id: int = 30,
    question_id: int = 101,
    ordinal: int = 1,
    form_controls: str = "",
    question_controls: str = "",
) -> bytes:
    html = _learner_page(
        page=page,
        attempt_id=attempt_id,
        question_id=question_id,
        ordinal=ordinal,
    ).decode()
    if question_controls:
        close = "</fieldset></div></form>"
        if close not in html:
            raise AssertionError("learner page helper: fieldset question close not found")
        html = html.replace(close, f"</fieldset>{question_controls}</div></form>", 1)
    if form_controls:
        html = html.replace("</form>", f"{form_controls}</form>", 1)
    return html.encode()


def _timer_header_show_false(attempt_id: int = 30) -> bytes:
    text = _timer_header(attempt_id=attempt_id).decode()
    marker = "QuizAttemptViewState.showIncorrectOnly = true;"
    if marker not in text:
        raise AssertionError("timer header helper: showIncorrectOnly marker missing")
    return text.replace(marker, "QuizAttemptViewState.showIncorrectOnly = false;", 1).encode()


def _expected_data(
    *,
    page: int = 1,
    question_id: int | None = None,
    number: int | None = None,
    resumed: bool = False,
    forward_only: bool = False,
    attempts_allowed: int | None = 2,
    has_next: bool = False,
    has_previous: bool = False,
) -> dict[str, Any]:
    if question_id is None:
        question_id = 101 if page == 1 else 101 + page
    if number is None:
        number = page
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": page,
        "questions": [
            {
                "question_id": question_id,
                "number": number,
                "text": "Pick the right answer.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Answer o1"},
                    {"choice_id": "o2", "text": "Answer o2"},
                ],
                "selected_choice_ids": [],
                "blanks": [],
                "images": [],
                "saved": False,
            }
        ],
        "has_next_control": has_next,
        "has_previous_control": has_previous,
        "resumed": resumed,
        "quiz": {
            "name": "Week 3",
            "forward_only": forward_only,
            "attempts_allowed": attempts_allowed,
            "time_limit_minutes": None,
        },
        "timer": None,
    }


def _expected_requests(paths: dict[str, str]) -> list[tuple[str, str]]:
    return [
        ("GET", WHOAMI_PATH),
        ("GET", QUIZ_DETAIL_PATH),
        ("GET", SUMMARY_PATH),
        ("POST", paths["post"]),
        ("GET", paths["outer"]),
        ("GET", paths["inner"]),
        ("GET", paths["process"]),
        ("GET", paths["frame"]),
        ("GET", paths["timer"]),
        ("GET", paths["learner_page"]),
    ]


def _active_cursor(
    *,
    page: int = 1,
    forward_only: bool = False,
    show_incorrect_only: str = "true",
) -> dict[str, Any]:
    return {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "active",
        "operation": None,
        "attempt_id": 30,
        "page": page,
        "timer": None,
        "forward_only": forward_only,
        "tab_id": TAB_ID,
        "frame_page": page,
        "show_incorrect_only": show_incorrect_only,
        "page_state": None,
    }


def _run_positive_start(
    tc: Any,
    cookies: dict[str, str],
    secrets: dict[str, str],
    *,
    label: str,
    summary: bytes,
    settings: dict[str, Any],
    expected: dict[str, Any],
    expected_cursor: dict[str, Any],
    learner_page: bytes | None = None,
    timer_header: bytes | None = None,
    page: int = 1,
    resume: bool = False,
    process_tab_id: str | None = TAB_ID,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    paths = _install_flow(
        tc,
        summary,
        settings=settings,
        page=page,
        resume=resume,
        process_tab_id=process_tab_id,
        learner_page=learner_page,
        timer_header=timer_header,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    if result.exit_code != 0:
        raise AssertionError(
            f"{label}: unexpected exit {result.exit_code}: "
            f"{result.stdout[:500]!r} {result.stderr[:500]!r}"
        )
    if result.stderr != "":
        raise AssertionError(f"{label}: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, label)
    if data != expected:
        raise AssertionError(f"{label}: start data mismatch: {data!r} != {expected!r}")
    assert_requests(result, _expected_requests(paths), label, cookies=cookies)
    cursor = _assert_cursor_file(tc, cookies, expected_cursor, f"{label}-cursor")
    lock = _assert_lock_free(tc, label)
    assert_no_secrets_in_result(result, secrets, label)
    return (
        data,
        {"mode": cursor["mode"], "state": cursor["state"], "lock": lock},
        request_targets(result),
    )


def _control_case(tc: Any, *, label: str, form_controls: str) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    page = _learner_page_with_controls(form_controls=form_controls)
    data, cursor, requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label=label,
        summary=_summary_page(),
        settings=QUIZ_SETTINGS,
        expected=_expected_data(has_next=False, has_previous=False),
        expected_cursor=_active_cursor(),
        learner_page=page,
    )
    return {
        "has_next_control": data["has_next_control"],
        "has_previous_control": data["has_previous_control"],
        "requests": requests,
        "cursor": cursor,
    }


@case(
    "ATT-01-attempt-start-unlimited-attempts",
    "unlimited attempts without a count start normally and report no attempt limit",
    "ATT-01",
)
def att_01_attempt_start_unlimited_attempts(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    attempts = {"IsUnlimited": True}
    settings = {**QUIZ_SETTINGS, "AttemptsAllowed": attempts}
    data, cursor, requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="unlimited-missing-count",
        summary=_summary_page(),
        settings=settings,
        expected=_expected_data(attempts_allowed=None),
        expected_cursor=_active_cursor(),
    )
    return {
        "attempts_allowed": data["quiz"]["attempts_allowed"],
        "settings_attempts": attempts,
        "requests": requests,
        "cursor": cursor,
    }


@case(
    "ATT-01-attempt-start-unlimited-attempts-ignores-count",
    "unlimited attempts ignore a present attempt count and report no attempt limit",
    "ATT-01",
)
def att_01_attempt_start_unlimited_attempts_ignores_count(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    attempts = {"IsUnlimited": True, "NumberOfAttemptsAllowed": 2}
    settings = {**QUIZ_SETTINGS, "AttemptsAllowed": attempts}
    data, cursor, requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="unlimited-present-count",
        summary=_summary_page(),
        settings=settings,
        expected=_expected_data(attempts_allowed=None),
        expected_cursor=_active_cursor(),
    )
    return {
        "attempts_allowed": data["quiz"]["attempts_allowed"],
        "settings_attempts": attempts,
        "requests": requests,
        "cursor": cursor,
    }


@case(
    "ATT-01-attempt-start-forward-only-page-three-controls",
    "forward-only start and page-three continue carry the setting and visible page controls",
    "ATT-01",
)
def att_01_attempt_start_forward_only_page_three_controls(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    settings = {**QUIZ_SETTINGS, "PreventMovingBackwards": True}
    first_data, first_cursor, first_requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="forward-only-fresh",
        summary=_summary_page(),
        settings=settings,
        expected=_expected_data(forward_only=True),
        expected_cursor=_active_cursor(forward_only=True),
    )
    continue_summary = _summary_page(
        start="false",
        resume="true",
        button="Continue Quiz...",
        progress="(Attempt 1 in progress)",
    )
    learner_page = _learner_page_with_controls(
        page=3,
        question_id=104,
        ordinal=3,
        form_controls=VISIBLE_CONTROLS,
    )
    second_data, second_cursor, second_requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="forward-only-page-three",
        summary=continue_summary,
        settings=settings,
        page=3,
        resume=True,
        process_tab_id=None,
        expected=_expected_data(
            page=3,
            resumed=True,
            forward_only=True,
            has_next=True,
            has_previous=True,
        ),
        expected_cursor=_active_cursor(page=3, forward_only=True),
        learner_page=learner_page,
    )
    return {
        "first": {
            "page": first_data["page"],
            "forward_only": first_data["quiz"]["forward_only"],
            "requests": first_requests,
            "cursor": first_cursor["state"],
        },
        "second": {
            "page": second_data["page"],
            "resumed": second_data["resumed"],
            "forward_only": second_data["quiz"]["forward_only"],
            "has_next_control": second_data["has_next_control"],
            "has_previous_control": second_data["has_previous_control"],
            "requests": second_requests,
            "cursor": second_cursor["state"],
        },
    }


@case(
    "ATT-01-attempt-start-hidden-page-controls",
    "hidden Next Page and Previous Page buttons are not reported as controls",
    "ATT-01",
)
def att_01_attempt_start_hidden_page_controls(tc: Any) -> dict[str, Any]:
    return _control_case(tc, label="hidden-controls", form_controls=HIDDEN_CONTROLS)


@case(
    "ATT-01-attempt-start-disabled-page-controls",
    "disabled Next Page and Previous Page buttons are not reported as controls",
    "ATT-01",
)
def att_01_attempt_start_disabled_page_controls(tc: Any) -> dict[str, Any]:
    return _control_case(tc, label="disabled-controls", form_controls=DISABLED_CONTROLS)


@case(
    "ATT-01-attempt-start-template-page-controls",
    "template-contained Next Page and Previous Page buttons are not reported as controls",
    "ATT-01",
)
def att_01_attempt_start_template_page_controls(tc: Any) -> dict[str, Any]:
    return _control_case(tc, label="template-controls", form_controls=TEMPLATE_CONTROLS)


@case(
    "ATT-01-attempt-start-question-page-controls",
    "question-contained Next Page and Previous Page buttons are not reported as controls",
    "ATT-01",
)
def att_01_attempt_start_question_page_controls(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    page = _learner_page_with_controls(question_controls=QUESTION_CONTROLS)
    data, cursor, requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="question-controls",
        summary=_summary_page(),
        settings=QUIZ_SETTINGS,
        expected=_expected_data(has_next=False, has_previous=False),
        expected_cursor=_active_cursor(),
        learner_page=page,
    )
    return {
        "has_next_control": data["has_next_control"],
        "has_previous_control": data["has_previous_control"],
        "requests": requests,
        "cursor": cursor,
    }


@case(
    "ATT-01-attempt-start-fresh-page-two-unknown",
    "a new attempt whose process page names page two stays unknown and reads no page",
    "ATT-01",
)
def att_01_attempt_start_fresh_page_two_unknown(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    observed_process: dict[str, Any] = {}

    def _observe() -> None:
        _observe_at_post(tc, observed_process)

    paths = _install_flow(
        tc,
        _summary_page(),
        settings=QUIZ_SETTINGS,
        page=2,
        resume=False,
        process_tab_id=TAB_ID,
        on_process=_observe,
    )
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_start_error(
        tc,
        result,
        "fresh-page-two",
        classification=ASSERT_PARITY,
        native_code="unknown_outcome",
        native_message=START_UNKNOWN_MESSAGE,
        reference_message=START_UNKNOWN_MESSAGE,
    )
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", paths["post"]),
            ("GET", paths["outer"]),
            ("GET", paths["inner"]),
            ("GET", paths["process"]),
        ],
        "fresh-page-two",
        cookies=cookies,
    )
    if sum(1 for request in result.requests if request.method == "POST") != 1:
        raise AssertionError("fresh-page-two: start POST was replayed")
    _assert_cursor_sealed(
        observed_process.get("cursor", {}),
        FRESH_INTENT,
        cookies,
        "fresh-page-two-process",
    )
    _assert_lock_busy(observed_process.get("lock", {}), "fresh-page-two-process")
    after = _assert_cursor_file(tc, cookies, FRESH_INTENT, "fresh-page-two-after")
    if after["raw"] != observed_process["cursor"]["raw"]:
        raise AssertionError("fresh-page-two: learner cursor bytes changed after process page")
    lock_after = _assert_lock_free(tc, "fresh-page-two")
    assert_no_secrets_in_result(result, secrets, "fresh-page-two")
    return {
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
        "intent": observed_process["cursor"]["state"],
        "cursor_bytes_unchanged": True,
        "lock_at_process": observed_process["lock"],
        "lock_after": lock_after,
        "exit": result.exit_code,
    }


@case(
    "ATT-01-attempt-start-show-incorrect-only-false",
    "timer header showIncorrectOnly false is carried into the learner cursor",
    "ATT-01",
)
def att_01_attempt_start_show_incorrect_only_false(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    data, cursor, requests = _run_positive_start(
        tc,
        cookies,
        secrets,
        label="show-incorrect-false",
        summary=_summary_page(),
        settings=QUIZ_SETTINGS,
        expected=_expected_data(),
        expected_cursor=_active_cursor(show_incorrect_only="false"),
        timer_header=_timer_header_show_false(),
    )
    return {
        "page": data["page"],
        "requests": requests,
        "show_incorrect_only": cursor["state"]["show_incorrect_only"],
        "cursor": cursor,
    }
