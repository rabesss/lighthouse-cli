"""Two-sided learner attempt account-isolation and probe-boundary cases (ATT-18)."""
from __future__ import annotations

import copy
import stat
from html import escape
from typing import Any

from auth_parity.harness import Reply
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    QUIZ_DETAIL_PATH,
    SUMMARY_PATH,
    SUMMARY_ROUTE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _check_fresh_cursor,
    _decrypt_cursor,
    _expected_start_data,
    _install_attempt_flow,
    _learner_page,
    _page_route,
    _process_page,
    _start_routes,
    _summary_page,
    _timer_header,
    _timer_route,
    start_argv,
)
from write_parity.cases_attempt_forget import forget_argv
from write_parity.cases_attempt_images import _images_args
from write_parity.cases_attempt_navigation import _nav_args
from write_parity.cases_attempt_page import (
    NATIVE_ACCOUNT_FORBIDDEN,
    NATIVE_SESSION_EXPIRED,
    NOT_OPEN_MESSAGE,
    OTHER_ACCOUNT_MESSAGE,
    REFERENCE_ACCOUNT_FORBIDDEN,
    REFERENCE_SESSION_EXPIRED,
    _page_args,
    _rewrite_cursor,
    _start_cursor,
)
from write_parity.cases_attempt_submit import (
    answer_argv,
    verify_argv,
    write_argv,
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

CURSOR_NAME = "learner-10-20.json"
ABSENT_STATUS = {
    "mode": "learner",
    "status": "absent",
    "course_id": 10,
    "quiz_id": 20,
}
ACTIVE_STATUS = {
    "mode": "learner",
    "status": "active",
    "course_id": 10,
    "quiz_id": 20,
    "attempt_id": 30,
    "page": 1,
    "operation": None,
    "timer": None,
}
MALFORMED_JSON_MESSAGE = (
    "Network error (JSONDecodeError). Check your connection and try again."
)
UNVERIFIED_MESSAGE = "The signed-in account could not be verified."
COMMAND_FAILED_MESSAGE = "Command failed."
RATE_LIMITED_MESSAGE = "Rate limited (HTTP 429)."
REMOTE_ERROR_MESSAGE = "Remote server error (HTTP 500)."
NOT_FOUND_MESSAGE = "Not found (HTTP 404)."
BAD_REQUEST_MESSAGE = "Bad Request (HTTP 400)."
CONFLICT_MESSAGE = "Conflict (HTTP 409)."
GONE_MESSAGE = "Gone (HTTP 410)."
UNPROCESSABLE_MESSAGE = "Unprocessable Entity (HTTP 422)."
UNEXPECTED_REDIRECT_MESSAGE = "The server returned an unexpected redirect."


def _status_args(*, json_output: bool = True) -> list[str]:
    argv = ["student", "attempt", "status", "10", "20"]
    if json_output:
        argv.append("--json")
    return argv


def _file_snapshot(path: Any) -> tuple[bytes, int, int]:
    info = path.lstat()
    return path.read_bytes(), stat.S_IMODE(info.st_mode), info.st_mtime_ns


def _assert_cursor_preserved(path: Any, snapshot: tuple[bytes, int, int], label: str) -> None:
    if _file_snapshot(path) != snapshot:
        raise AssertionError(f"{label}: account refusal changed the cursor")


def _assert_exact_stderr(result: Any, expected: str, label: str) -> None:
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    if lines != [expected]:
        raise AssertionError(
            f"{label}: expected exactly one stderr line {expected!r}, got {result.stderr!r}"
        )


def _install_account_start_flow(tc: Any, whoami_reply: Any) -> dict[str, str]:
    query = "ou=10&qi=20&isprv=&fromQB=0&inProgress=0"
    outer = f"/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l?{query}"
    inner = f"/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l?{query}"
    process = f"/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?{query}"
    frame = _attempt_frame_route(1, 30)
    timer = _timer_route(30)
    learner_page = _page_route(1, 30)
    routes = _start_routes(_summary_page())
    routes[("GET", WHOAMI_PATH)] = whoami_reply
    routes[("POST", SUMMARY_ROUTE)] = Reply(status=302, headers={"Location": outer})
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l")] = text_reply(
        f'<iframe src="{escape(inner, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l")] = text_reply(
        f'<iframe name="hiddenFrame" src="{escape(process, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l")] = text_reply(
        _process_page(attempt_id=30, page=1, tab_id=TAB_ID).decode(),
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2l")] = text_reply(
        f'<iframe name="headerFrame" src="{escape(timer, quote=True)}"></iframe>'
        f'<iframe name="pageFrame" src="{escape(learner_page, quote=True)}"></iframe>',
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_top_auto.d2l")] = text_reply(
        _timer_header(attempt_id=30).decode(),
        content_type="text/html; charset=utf-8",
    )
    routes[("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l")] = text_reply(
        _learner_page(page=1, attempt_id=30, question_id=101, ordinal=1).decode(),
        content_type="text/html; charset=utf-8",
    )
    install_routes(tc, routes)
    return {
        "post": f"{SUMMARY_ROUTE}?qi=20&ou=10&cfql=0&inProgress=false",
        "outer": outer,
        "inner": inner,
        "process": process,
        "frame": frame,
        "timer": timer,
        "learner_page": learner_page,
    }


def _fresh_start_requests(paths: dict[str, str]) -> list[tuple[str, str]]:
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


@case(
    "ATT-18-attempt-account-forbidden-refuses-all-actions",
    "whoami HTTP 403 stops every remote attempt action after one probe without changing the cursor",
    "ATT-18",
)
def att_18_account_forbidden_refuses_all_actions(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _file_snapshot(path)
    baseline_state = _decrypt_cursor(tc, path)
    body_marker = "ATT18_FORBIDDEN_BODY_SENTINEL"
    forbidden_reply = Reply(
        status=403,
        headers={"Content-Type": "text/html; charset=utf-8"},
        body=f"<html>{body_marker}</html>".encode(),
    )
    install_routes(tc, {("GET", WHOAMI_PATH): forbidden_reply})
    actions: list[tuple[str, list[str]]] = [
        ("start", start_argv(tc, yes=True, json_output=True, allow_real_native=True)),
        ("page", _page_args(json_output=True)),
        ("answer", answer_argv(tc, {"101": "o2"})),
        ("next", _nav_args(tc, "next")),
        ("previous", _nav_args(tc, "previous")),
        ("submit", write_argv(tc, "submit")),
        ("verify", verify_argv(tc)),
        ("images", _images_args(json_output=True)),
    ]
    expected_message = (
        NATIVE_ACCOUNT_FORBIDDEN if tc.is_native else REFERENCE_ACCOUNT_FORBIDDEN
    )
    checked: list[str] = []
    for name, argv in actions:
        result = tc.run(argv)
        label = f"forbidden-{name}"
        tag = _assertion_label(tc, label, ASSERT_PARITY_MESSAGE_MAPPING)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
            native_code="permission",
            native_message=NATIVE_ACCOUNT_FORBIDDEN,
            reference_message=REFERENCE_ACCOUNT_FORBIDDEN,
        )
        assert_requests(result, [("GET", WHOAMI_PATH)], tag, cookies=cookies)
        _assert_exact_stderr(result, expected_message, tag)
        if body_marker in result.stdout + result.stderr:
            raise AssertionError(f"{tag}: forbidden response body leaked")
        assert_no_secrets_in_result(result, secrets, tag)
        _assert_cursor_preserved(path, baseline, tag)
        if _decrypt_cursor(tc, path) != baseline_state:
            raise AssertionError(f"{tag}: cursor state changed")
        checked.append(name)

    # status is local-only and remains usable while the remote probe would fail.
    status = tc.run(_status_args())
    status_tag = _assertion_label(tc, "forbidden-status-local", ASSERT_PARITY)
    status_data = parse_success(tc, status, status_tag)
    if status_data != ACTIVE_STATUS:
        raise AssertionError(f"{status_tag}: status mismatch: {status_data!r}")
    if status.requests or status.stderr != "":
        raise AssertionError(f"{status_tag}: status was not local-only: {status.stderr!r}")
    _assert_cursor_preserved(path, baseline, status_tag)
    return {"actions": checked, "requests_per_action": 1, "cursor_unchanged": True}


@case(
    "ATT-18-attempt-other-account-cannot-use-cursor",
    "another signed-in account is refused by every cursor action after one probe without changing it",
    "ATT-18",
)
def att_18_other_account_cannot_use_cursor(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _file_snapshot(path)
    baseline_state = _decrypt_cursor(tc, path)
    install_routes(tc, {("GET", WHOAMI_PATH): json_reply({"Identifier": 9999})})
    actions: list[tuple[str, list[str]]] = [
        ("page", _page_args(json_output=True)),
        ("answer", answer_argv(tc, {"101": "o2"})),
        ("next", _nav_args(tc, "next")),
        ("previous", _nav_args(tc, "previous")),
        ("submit", write_argv(tc, "submit")),
        ("verify", verify_argv(tc)),
        ("images", _images_args(json_output=True)),
    ]
    checked: list[str] = []
    for name, argv in actions:
        result = tc.run(argv)
        label = f"other-account-{name}"
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY,
            native_code="refused",
            native_message=OTHER_ACCOUNT_MESSAGE,
            reference_message=OTHER_ACCOUNT_MESSAGE,
        )
        assert_requests(result, [("GET", WHOAMI_PATH)], tag, cookies=cookies)
        _assert_exact_stderr(result, OTHER_ACCOUNT_MESSAGE, tag)
        assert_no_secrets_in_result(result, secrets, tag)
        _assert_cursor_preserved(path, baseline, tag)
        if _decrypt_cursor(tc, path) != baseline_state:
            raise AssertionError(f"{tag}: cursor state changed")
        checked.append(name)
    return {"actions": checked, "requests_per_action": 1, "cursor_unchanged": True}


@case(
    "ATT-18-attempt-account-probe-failures-preserve-cursor",
    "start and page map whoami failures with a single probe and single stderr line while preserving the cursor",
    "ATT-18",
)
def att_18_account_probe_failures_preserve_cursor(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline = _file_snapshot(path)
    baseline_state = _decrypt_cursor(tc, path)
    variants: list[tuple[str, Any, str, str, str, str]] = [
        (
            "401",
            Reply.json(401, {"Message": "expired"}),
            "session_expired",
            NATIVE_SESSION_EXPIRED,
            REFERENCE_SESSION_EXPIRED,
            ASSERT_PARITY_MESSAGE_MAPPING,
        ),
        (
            "login-redirect",
            Reply(
                status=302,
                headers={
                    "Location": "https://lighthouse.manipal.edu/d2l/login?target=quiz",
                    "Content-Type": "text/html; charset=utf-8",
                },
                body=b"<html>login</html>",
            ),
            "session_expired",
            NATIVE_SESSION_EXPIRED,
            REFERENCE_SESSION_EXPIRED,
            ASSERT_PARITY_MESSAGE_MAPPING,
        ),
        (
            "unexpected-redirect",
            Reply(
                status=302,
                headers={
                    "Location": "https://evil.example/redirect",
                    "Content-Type": "text/plain",
                },
                body=b"redirect",
            ),
            "network",
            UNEXPECTED_REDIRECT_MESSAGE,
            UNEXPECTED_REDIRECT_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "404",
            Reply.json(404, {"Message": "missing"}),
            "not_found",
            NOT_FOUND_MESSAGE,
            NOT_FOUND_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "400",
            Reply.json(400, {"Message": "ATT18_START_BODY_SENTINEL"}),
            "validation",
            BAD_REQUEST_MESSAGE,
            BAD_REQUEST_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "409",
            Reply.json(409, {"Message": "ATT18_START_BODY_SENTINEL"}),
            "validation",
            CONFLICT_MESSAGE,
            CONFLICT_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "410",
            Reply.json(410, {"Message": "ATT18_START_BODY_SENTINEL"}),
            "validation",
            GONE_MESSAGE,
            GONE_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "422",
            Reply.json(422, {"Message": "ATT18_START_BODY_SENTINEL"}),
            "validation",
            UNPROCESSABLE_MESSAGE,
            UNPROCESSABLE_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "429",
            Reply.json(429, {"Message": "slow down"}),
            "network",
            RATE_LIMITED_MESSAGE,
            RATE_LIMITED_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "500",
            Reply.json(500, {"Message": "boom"}),
            "network",
            REMOTE_ERROR_MESSAGE,
            REMOTE_ERROR_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "malformed-json",
            Reply(
                status=200,
                headers={"Content-Type": "application/json"},
                body=b'{"Identifier":',
            ),
            "network",
            MALFORMED_JSON_MESSAGE,
            MALFORMED_JSON_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "non-object",
            json_reply([]),
            "validation",
            UNVERIFIED_MESSAGE,
            UNVERIFIED_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "missing-id",
            json_reply({}),
            "storage",
            COMMAND_FAILED_MESSAGE,
            COMMAND_FAILED_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "zero-id",
            json_reply({"Identifier": 0}),
            "storage",
            COMMAND_FAILED_MESSAGE,
            COMMAND_FAILED_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "bool-id",
            json_reply({"Identifier": True}),
            "storage",
            COMMAND_FAILED_MESSAGE,
            COMMAND_FAILED_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "text-id",
            json_reply({"Identifier": "42a"}),
            "storage",
            COMMAND_FAILED_MESSAGE,
            COMMAND_FAILED_MESSAGE,
            ASSERT_PARITY,
        ),
    ]
    checked: list[str] = []
    for name, reply, native_code, native_message, reference_message, classification in variants:
        install_routes(tc, {("GET", WHOAMI_PATH): reply})
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        label = f"probe-{name}"
        tag = _assertion_label(tc, label, classification)
        _assert_start_error(
            tc,
            result,
            label,
            classification=classification,
            native_code=native_code,
            native_message=native_message,
            reference_message=reference_message,
        )
        assert_requests(result, [("GET", WHOAMI_PATH)], tag, cookies=cookies)
        expected_message = native_message if tc.is_native else reference_message
        _assert_exact_stderr(result, expected_message, tag)
        if "ATT18_START_BODY_SENTINEL" in result.stdout + result.stderr:
            raise AssertionError(f"{tag}: response body leaked")
        assert_no_secrets_in_result(result, secrets, tag)
        _assert_cursor_preserved(path, baseline, tag)
        if _decrypt_cursor(tc, path) != baseline_state:
            raise AssertionError(f"{tag}: cursor state changed")
        checked.append(name)

    page_variants: list[tuple[str, Any, str, str, str, str]] = [
        (
            "401",
            Reply.json(401, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "session_expired",
            NATIVE_SESSION_EXPIRED,
            REFERENCE_SESSION_EXPIRED,
            ASSERT_PARITY_MESSAGE_MAPPING,
        ),
        (
            "403",
            Reply.json(403, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "permission",
            NATIVE_ACCOUNT_FORBIDDEN,
            REFERENCE_ACCOUNT_FORBIDDEN,
            ASSERT_PARITY_MESSAGE_MAPPING,
        ),
        (
            "404",
            Reply.json(404, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "not_found",
            NOT_FOUND_MESSAGE,
            NOT_FOUND_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "400",
            Reply.json(400, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "validation",
            BAD_REQUEST_MESSAGE,
            BAD_REQUEST_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "409",
            Reply.json(409, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "validation",
            CONFLICT_MESSAGE,
            CONFLICT_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "410",
            Reply.json(410, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "validation",
            GONE_MESSAGE,
            GONE_MESSAGE,
            ASSERT_PARITY,
        ),
        (
            "422",
            Reply.json(422, {"Message": "ATT18_PAGE_BODY_SENTINEL"}),
            "validation",
            UNPROCESSABLE_MESSAGE,
            UNPROCESSABLE_MESSAGE,
            ASSERT_PARITY,
        ),
    ]
    page_checked: list[str] = []
    for name, reply, native_code, native_message, reference_message, classification in page_variants:
        install_routes(tc, {("GET", WHOAMI_PATH): reply})
        result = tc.run(_page_args(json_output=True))
        label = f"page-probe-{name}"
        tag = _assertion_label(tc, label, classification)
        _assert_start_error(
            tc,
            result,
            label,
            classification=classification,
            native_code=native_code,
            native_message=native_message,
            reference_message=reference_message,
        )
        assert_requests(result, [("GET", WHOAMI_PATH)], tag, cookies=cookies)
        expected_message = native_message if tc.is_native else reference_message
        _assert_exact_stderr(result, expected_message, tag)
        if "ATT18_PAGE_BODY_SENTINEL" in result.stdout + result.stderr:
            raise AssertionError(f"{tag}: response body leaked")
        assert_no_secrets_in_result(result, secrets, tag)
        _assert_cursor_preserved(path, baseline, tag)
        if _decrypt_cursor(tc, path) != baseline_state:
            raise AssertionError(f"{tag}: cursor state changed")
        page_checked.append(name)
    return {
        "variants": checked,
        "page_variants": page_checked,
        "requests_per_variant": 1,
        "cursor_unchanged": True,
    }


@case(
    "ATT-18-attempt-account-probe-numeric-string-id",
    "start accepts a numeric string whoami Identifier and binds the fresh cursor to that integer account",
    "ATT-18",
)
def att_18_account_probe_numeric_string_id(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    paths = _install_account_start_flow(tc, json_reply({"Identifier": "4242"}))
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    tag = _assertion_label(tc, "numeric-id-start", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected_data = _expected_start_data(
        page=1, question_id=101, number=1, resumed=False
    )
    if data != expected_data:
        raise AssertionError(f"{tag}: start data mismatch: {data!r} != {expected_data!r}")
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    assert_requests(result, _fresh_start_requests(paths), tag, cookies=cookies)
    path = tc.config / CURSOR_NAME
    _check_fresh_cursor(tc, cookies, secrets, tag=tag)
    if _decrypt_cursor(tc, path).get("actor_id") != 4242:
        raise AssertionError(f"{tag}: numeric Identifier did not bind actor 4242")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"requests": len(result.requests), "actor_id": 4242, "cursor_mode": "0600"}


@case(
    "ATT-18-attempt-foreign-active-submitted-does-not-restrict-start",
    "foreign active and submitted cursors are ignored rather than continued or refused when starting",
    "ATT-18",
)
def att_18_foreign_cursor_does_not_restrict_start(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    checked: list[str] = []

    def _foreign(status: str) -> None:
        def mutate(state: dict[str, Any]) -> None:
            state["actor_id"] = 9999
            state["status"] = status
            state["operation"] = None
            state["attempt_id"] = 77
            state["page"] = 1
            state["frame_page"] = 1

        _rewrite_cursor(tc, path, mutate)

    for status in ("active", "submitted"):
        _foreign(status)
        before_raw = path.read_bytes()
        if _decrypt_cursor(tc, path).get("actor_id") != 9999:
            raise AssertionError("foreign-cursor setup lost its foreign actor")
        paths = _install_attempt_flow(
            tc,
            _summary_page(),
            page=1,
            attempt_id=30,
            resume=False,
            process_tab_id=TAB_ID,
        )
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        label = f"foreign-{status}-start"
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        expected_data = _expected_start_data(
            page=1, question_id=101, number=1, resumed=False
        )
        if data != expected_data:
            raise AssertionError(f"{tag}: start data mismatch: {data!r} != {expected_data!r}")
        if result.stderr != "":
            raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
        assert_requests(result, _fresh_start_requests(paths), tag, cookies=cookies)
        _check_fresh_cursor(tc, cookies, secrets, tag=tag)
        if path.read_bytes() == before_raw:
            raise AssertionError(f"{tag}: foreign cursor was not replaced")
        assert_no_secrets_in_result(result, secrets, tag)
        checked.append(status)
    return {"foreign_cursors": checked, "fresh_start": True, "requests": 10}


@case(
    "ATT-18-attempt-cursor-per-quiz-isolation",
    "quiz cursor reads and fresh start touch only learner-10-20.json and preserve neighboring cursors",
    "ATT-18",
)
def att_18_cursor_per_quiz_isolation(tc: Any) -> dict[str, Any]:
    path, cookies, secrets, _ = _start_cursor(tc)
    baseline_bytes = path.read_bytes()
    baseline_state = _decrypt_cursor(tc, path)
    decoy_specs = {
        "learner-10-21.json": (10, 21, 71),
        "learner-11-20.json": (11, 20, 72),
        "learner-10-200.json": (10, 200, 73),
        "learner-100-20.json": (100, 20, 74),
    }
    decoys: dict[str, Any] = {}
    expected_states: dict[str, dict[str, Any]] = {}
    for name, (course_id, quiz_id, attempt_id) in decoy_specs.items():
        decoy = tc.config / name
        decoy.write_bytes(baseline_bytes)
        decoy.chmod(0o600)

        def _decoy_state(
            state: dict[str, Any],
            course: int = course_id,
            quiz: int = quiz_id,
            attempt: int = attempt_id,
        ) -> None:
            state["course_id"] = course
            state["quiz_id"] = quiz
            state["attempt_id"] = attempt
            state["page"] = 1
            state["frame_page"] = 1

        _rewrite_cursor(tc, decoy, _decoy_state)
        expected = copy.deepcopy(baseline_state)
        expected.update(
            course_id=course_id,
            quiz_id=quiz_id,
            attempt_id=attempt_id,
            page=1,
            frame_page=1,
        )
        if _decrypt_cursor(tc, decoy) != expected:
            raise AssertionError(f"decoy setup mismatch for {name}")
        decoys[name] = _file_snapshot(decoy)
        expected_states[name] = expected

    path.unlink()
    status = tc.run(_status_args())
    status_tag = _assertion_label(tc, "per-quiz-status-absent", ASSERT_PARITY)
    status_data = parse_success(tc, status, status_tag)
    if status_data != ABSENT_STATUS or status.requests:
        raise AssertionError(
            f"{status_tag}: twenty cursor leaked into absent status: {status_data!r}"
        )
    absent_page = tc.run(_page_args(json_output=True))
    page_tag = _assertion_label(tc, "per-quiz-page-absent", ASSERT_PARITY)
    _assert_start_error(
        tc,
        absent_page,
        "per-quiz-page-absent",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=NOT_OPEN_MESSAGE,
        reference_message=NOT_OPEN_MESSAGE,
    )
    if absent_page.requests or path.exists():
        raise AssertionError(f"{page_tag}: absent page contacted fixture or created a cursor")

    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
    )
    started = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    start_tag = _assertion_label(tc, "per-quiz-start", ASSERT_PARITY)
    data = parse_success(tc, started, start_tag)
    expected_start = _expected_start_data(
        page=1, question_id=101, number=1, resumed=False
    )
    if data != expected_start:
        raise AssertionError(f"{start_tag}: start data mismatch: {data!r}")
    assert_requests(started, _fresh_start_requests(paths), start_tag, cookies=cookies)
    _check_fresh_cursor(tc, cookies, secrets, tag=start_tag)
    if (tc.config.stat().st_mode & 0o777) != 0o700:
        raise AssertionError(f"{start_tag}: config directory is not private")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{start_tag}: cursor mode is not private")
    for name, snapshot in decoys.items():
        decoy = tc.config / name
        if _file_snapshot(decoy) != snapshot:
            raise AssertionError(f"{start_tag}: neighboring cursor {name} changed")
        if _decrypt_cursor(tc, decoy) != expected_states[name]:
            raise AssertionError(f"{start_tag}: neighboring cursor {name} state changed")
    assert_no_secrets_in_result(started, secrets, start_tag)
    return {
        "decoys": sorted(decoys),
        "decoys_unchanged": True,
        "absent_reads_local": True,
        "own_cursor_private": True,
    }


@case(
    "ATT-18-attempt-unstarted-next-previous-refused-locally",
    "next and previous refuse an absent cursor while status and forget remain local-only without one",
    "ATT-18",
)
def att_18_unstarted_gates_and_local_commands(tc: Any) -> dict[str, Any]:
    _cookies, secrets = seed_cookies(tc)
    path = tc.config / CURSOR_NAME
    status = tc.run(_status_args())
    status_tag = _assertion_label(tc, "absent-status", ASSERT_PARITY)
    status_data = parse_success(tc, status, status_tag)
    if status_data != ABSENT_STATUS:
        raise AssertionError(f"{status_tag}: status mismatch: {status_data!r}")
    if status.requests or status.stderr != "":
        raise AssertionError(f"{status_tag}: status contacted fixture or wrote stderr")

    forgotten = tc.run(forget_argv(tc, yes=True, json_output=True))
    forget_tag = _assertion_label(tc, "absent-forget", ASSERT_PARITY)
    forget_data = parse_success(tc, forgotten, forget_tag)
    expected_forget = {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "forgotten": False,
    }
    if forget_data != expected_forget:
        raise AssertionError(f"{forget_tag}: forget mismatch: {forget_data!r}")
    if forgotten.requests or forgotten.stderr != "":
        raise AssertionError(f"{forget_tag}: forget contacted fixture or wrote stderr")
    if path.exists():
        raise AssertionError(f"{forget_tag}: absent forget created a cursor")

    for operation in ("next", "previous"):
        result = tc.run(_nav_args(tc, operation))
        label = f"absent-{operation}"
        tag = _assertion_label(tc, label, ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            label,
            classification=ASSERT_PARITY,
            native_code="refused",
            native_message=NOT_OPEN_MESSAGE,
            reference_message=NOT_OPEN_MESSAGE,
        )
        if result.requests:
            raise AssertionError(f"{tag}: absent {operation} contacted the fixture")
        _assert_exact_stderr(result, NOT_OPEN_MESSAGE, tag)
        if path.exists():
            raise AssertionError(f"{tag}: absent {operation} created a cursor")
        assert_no_secrets_in_result(result, secrets, tag)
    return {"local_commands": ["status", "forget"], "refused_absent": ["next", "previous"]}
