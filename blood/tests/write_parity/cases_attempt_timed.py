"""Differential cases for timed learner quiz attempts (ATT-16)."""
from __future__ import annotations

import math
import time
from datetime import datetime, timezone
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE
from auth_parity.store_helpers import native_rewrite_artifact, reference_rewrite_secret
from read_parity.support import ORIGIN, expect_exit
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    ASSERT_REFERENCE_BASELINE,
    CHECKPOINT_INVALID_MESSAGE,
    NOT_CONTINUABLE_MESSAGE,
    QUIZ_DETAIL_PATH,
    QUIZ_SETTINGS,
    SUMMARY_PATH,
    TAB_ID,
    WHOAMI_PATH,
    _assert_refusal,
    _assert_start_error,
    _assertion_label,
    _decrypt_cursor,
    _install_attempt_flow,
    _summary_page,
    _timer_header,
    start_argv,
)
from write_parity.support import (
    Reply,
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
)

CASES, case = case_registry()


def _expected_ends_at(started_seconds: int, limit_seconds: int = 240) -> str:
    return (
        datetime.fromtimestamp(started_seconds + limit_seconds, timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


@case(
    "ATT-16-attempt-start-special-access-timer",
    "timed start uses an enforced timer frame even when quiz settings report untimed and persists the deadline",
    "ATT-16",
)
def att_16_attempt_start_special_access_timer(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    started_seconds = int(time.time()) - 5
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_header(
            attempt_id=30,
            enforced=True,
            started_seconds=started_seconds,
        ),
    )
    before_run = time.time()
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_run = time.time()
    tag = _assertion_label(tc, "special-access-timer", ASSERT_PARITY)
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")

    data = parse_success(tc, result, tag)
    expected_ends_epoch = started_seconds + 240
    timer = data.get("timer")
    expected_timer_keys = {"limit_seconds", "seconds_left", "ends_at", "auto_submit"}
    if not isinstance(timer, dict) or set(timer) != expected_timer_keys:
        raise AssertionError(f"{tag}: timer shape mismatch: {timer!r}")
    seconds_left = timer.get("seconds_left")
    lower_left = max(0, math.floor(expected_ends_epoch - after_run - 5))
    upper_left = max(0, math.floor(expected_ends_epoch - before_run))
    if (
        timer.get("limit_seconds") != 240
        or timer.get("auto_submit") is not True
        or timer.get("ends_at") != _expected_ends_at(started_seconds)
        or type(seconds_left) is not int
        or not lower_left <= seconds_left <= upper_left
    ):
        raise AssertionError(
            f"{tag}: timer values mismatch: {timer!r}; expected seconds_left "
            f"in {lower_left}..{upper_left}"
        )
    expected_quiz = {
        "name": "Week 3",
        "forward_only": False,
        "attempts_allowed": 2,
        "time_limit_minutes": None,
    }
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not False
        or data.get("quiz") != expected_quiz
    ):
        raise AssertionError(f"{tag}: unexpected start data: {data!r}")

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
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )

    cursor_path = tc.config / "learner-10-20.json"
    if not cursor_path.is_file():
        raise AssertionError(f"{tag}: learner cursor was not written")
    if (cursor_path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: learner cursor mode is not 0600")
    raw = cursor_path.read_bytes()
    for marker in (
        b'"actor_id"',
        b'"status"',
        b'"operation"',
        b'"attempt_id"',
        b'"timer"',
        b"SESSION_SENTINEL",
    ):
        if marker in raw:
            raise AssertionError(f"{tag}: learner cursor leaks plaintext marker {marker!r}")
    for value in cookies.values():
        if value.encode() in raw:
            raise AssertionError(f"{tag}: learner cursor contains a plaintext cookie value")

    state = _decrypt_cursor(tc, cursor_path)
    stored_timer = state.get("timer")
    if not isinstance(stored_timer, dict) or set(stored_timer) != {
        "limit_seconds",
        "ends_at",
        "clock_offset",
        "auto_submit",
    }:
        raise AssertionError(f"{tag}: stored timer shape mismatch: {stored_timer!r}")
    clock_offset = stored_timer.get("clock_offset")
    if (
        stored_timer.get("limit_seconds") != 240
        or stored_timer.get("ends_at") != float(expected_ends_epoch)
        or stored_timer.get("auto_submit") is not True
        or type(clock_offset) not in (int, float)
        or not 0 <= clock_offset <= 5
    ):
        raise AssertionError(f"{tag}: stored timer values mismatch: {stored_timer!r}")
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
        "timer": stored_timer,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    if state != expected_state:
        raise AssertionError(f"{tag}: timed cursor state mismatch: {state!r}")
    assert_no_secrets_in_result(result, secrets, tag)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "timer_source": "enforced-timer-frame-with-untimed-settings",
        "timer": timer,
        "cursor": {
            "mode": "0600",
            "sealed": True,
            "status": state["status"],
            "attempt_id": state["attempt_id"],
            "page": state["page"],
            "timer": stored_timer,
        },
        "requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in result.requests
        ],
    }


TIMER_MESSAGE = (
    "The attempt is open, but its time limit could not be read. "
    "Run attempt start to continue it and read the limit again."
)
TIME_UP_MESSAGE = (
    "Time is up for this attempt, and the CLI sends nothing more to it: Brightspace submits it by itself. "
    "Run attempt verify to check the submission."
)
CURSOR_NAME = "learner-10-20.json"


def _timer_frame(
    *,
    attempt_id: int = 30,
    enforced: bool = True,
    started_seconds: int,
    limit_seconds: int = 240,
    auto_submit: bool = True,
    time_exceeded: bool = False,
    preview: bool = False,
) -> bytes:
    text = _timer_header(
        attempt_id=attempt_id,
        enforced=enforced,
        started_seconds=started_seconds,
    ).decode("utf-8")
    if limit_seconds != 240:
        text = text.replace("var timeLimit = 240;", f"var timeLimit = {limit_seconds};")
    if not auto_submit:
        text = text.replace("var hasAutoSubmit = true;", "var hasAutoSubmit = false;")
    if time_exceeded:
        text = text.replace("var timeExceeded = false;", "var timeExceeded = true;")
    if preview:
        text = text.replace("var isPreview = false;", "var isPreview = true;")
    return text.encode("utf-8")


def _assert_timer_result(
    timer: Any,
    *,
    started_seconds: int,
    before_run: float,
    after_run: float,
    tag: str,
    limit_seconds: int = 240,
    auto_submit: bool = True,
) -> None:
    expected_keys = {"limit_seconds", "seconds_left", "ends_at", "auto_submit"}
    if not isinstance(timer, dict) or set(timer) != expected_keys:
        raise AssertionError(f"{tag}: timer shape mismatch: {timer!r}")
    ends_epoch = started_seconds + limit_seconds
    lower_left = max(0, math.floor(ends_epoch - after_run - 5))
    upper_left = max(0, math.floor(ends_epoch - before_run))
    seconds_left = timer.get("seconds_left")
    if (
        timer.get("limit_seconds") != limit_seconds
        or timer.get("auto_submit") is not auto_submit
        or timer.get("ends_at") != _expected_ends_at(started_seconds, limit_seconds)
        or type(seconds_left) is not int
        or not lower_left <= seconds_left <= upper_left
    ):
        raise AssertionError(
            f"{tag}: timer values mismatch: {timer!r}; expected seconds_left "
            f"in {lower_left}..{upper_left}"
        )


def _assert_stored_timer(
    timer: Any,
    *,
    started_seconds: int,
    tag: str,
    limit_seconds: int = 240,
    auto_submit: bool = True,
) -> dict[str, Any]:
    expected_keys = {"limit_seconds", "ends_at", "clock_offset", "auto_submit"}
    if not isinstance(timer, dict) or set(timer) != expected_keys:
        raise AssertionError(f"{tag}: stored timer shape mismatch: {timer!r}")
    clock_offset = timer.get("clock_offset")
    if (
        timer.get("limit_seconds") != limit_seconds
        or timer.get("ends_at") != float(started_seconds + limit_seconds)
        or timer.get("auto_submit") is not auto_submit
        or type(clock_offset) not in (int, float)
        or not 0 <= clock_offset <= 5
    ):
        raise AssertionError(f"{tag}: stored timer values mismatch: {timer!r}")
    return timer


def _assert_sealed_cursor(tc: Any, cookies: dict[str, str], *, tag: str) -> tuple[Any, bytes]:
    path = tc.config / CURSOR_NAME
    if not path.is_file():
        raise AssertionError(f"{tag}: learner cursor was not written")
    if (path.stat().st_mode & 0o777) != 0o600:
        raise AssertionError(f"{tag}: learner cursor mode is not 0600")
    raw = path.read_bytes()
    for marker in (
        b'"actor_id"',
        b'"status"',
        b'"operation"',
        b'"attempt_id"',
        b'"timer"',
        b"SESSION_SENTINEL",
    ):
        if marker in raw:
            raise AssertionError(f"{tag}: learner cursor leaks plaintext marker {marker!r}")
    for value in cookies.values():
        if value.encode() in raw:
            raise AssertionError(f"{tag}: learner cursor contains a plaintext cookie value")
    return path, raw


def _assert_uncertain_identity_cursor(
    tc: Any,
    cookies: dict[str, str],
    *,
    tag: str,
    timer: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes]:
    path, raw = _assert_sealed_cursor(tc, cookies, tag=tag)
    state = _decrypt_cursor(tc, path)
    expected = {
        "version": 1,
        "origin": ORIGIN,
        "mode": "learner",
        "actor_id": 4242,
        "course_id": 10,
        "quiz_id": 20,
        "status": "uncertain",
        "operation": "start",
        "attempt_id": 30,
        "page": 1,
        "timer": timer,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
    }
    if state != expected:
        raise AssertionError(f"{tag}: uncertain identity cursor mismatch: {state!r} != {expected!r}")
    return state, raw


def _assert_active_timer_cursor(
    tc: Any,
    cookies: dict[str, str],
    *,
    started_seconds: int,
    tag: str,
    limit_seconds: int = 240,
    auto_submit: bool = True,
    page: int = 1,
) -> tuple[dict[str, Any], bytes]:
    path, raw = _assert_sealed_cursor(tc, cookies, tag=tag)
    state = _decrypt_cursor(tc, path)
    stored_timer = _assert_stored_timer(
        state.get("timer"),
        started_seconds=started_seconds,
        tag=tag,
        limit_seconds=limit_seconds,
        auto_submit=auto_submit,
    )
    expected = {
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
        "timer": stored_timer,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": page,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    if state != expected:
        raise AssertionError(f"{tag}: active timer cursor mismatch: {state!r} != {expected!r}")
    return state, raw


def _timer_failure_requests(paths: dict[str, str]) -> list[tuple[str, str]]:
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
    ]


@case(
    "ATT-16-attempt-start-timer-read-failure-recovery",
    "an unreadable enforced timer frame keeps the sealed start identity uncertain, refuses a wrong start, then continues once",
    "ATT-16",
)
def att_16_attempt_start_timer_read_failure_recovery(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    started_seconds = int(time.time()) - 5
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(
            started_seconds=started_seconds, limit_seconds=0
        ),
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    first_tag = _assertion_label(tc, "timer-read-failure", ASSERT_PARITY)
    _assert_start_error(
        tc,
        first,
        "timer-read-failure",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIMER_MESSAGE,
        reference_message=TIMER_MESSAGE,
    )
    assert_requests(first, _timer_failure_requests(paths), first_tag, cookies=cookies)
    if sum(1 for request in first.requests if request.method == "POST") != 1:
        raise AssertionError(f"{first_tag}: start POST was not sent exactly once")
    first_state, first_raw = _assert_uncertain_identity_cursor(
        tc, cookies, tag=first_tag
    )
    if first_state.get("timer") is not None:
        raise AssertionError(f"{first_tag}: fresh timer failure kept a timer")
    assert_no_secrets_in_result(first, secrets, first_tag)

    # Same actor and a summary offering Start must not open a second attempt.
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(started_seconds=started_seconds),
    )
    wrong_tag = _assertion_label(tc, "timer-uncertain-start-refusal", ASSERT_PARITY)
    wrong = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    _assert_refusal(tc, wrong, wrong_tag, NOT_CONTINUABLE_MESSAGE)
    assert_requests(
        wrong,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
        ],
        wrong_tag,
        cookies=cookies,
    )
    if any(request.method == "POST" for request in wrong.requests):
        raise AssertionError(f"{wrong_tag}: refused wrong start POSTed")
    cursor_path = tc.config / CURSOR_NAME
    if cursor_path.read_bytes() != first_raw:
        raise AssertionError(f"{wrong_tag}: uncertain cursor changed after refusal")

    # Continue is the only way to settle the unknown start; it resumes attempt 30 once.
    recovery_started = int(time.time()) - 5
    recovery_paths = _install_attempt_flow(
        tc,
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        ),
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(started_seconds=recovery_started),
    )
    before_run = time.time()
    recovered = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_run = time.time()
    recovery_tag = _assertion_label(tc, "timer-read-failure-recovery", ASSERT_PARITY)
    expect_exit(recovered, 0, recovery_tag)
    if recovered.stderr != "":
        raise AssertionError(f"{recovery_tag}: unexpected stderr: {recovered.stderr[:500]!r}")
    data = parse_success(tc, recovered, recovery_tag)
    expected_quiz = {
        "name": "Week 3",
        "forward_only": False,
        "attempts_allowed": 2,
        "time_limit_minutes": None,
    }
    if (
        data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not True
        or data.get("quiz") != expected_quiz
    ):
        raise AssertionError(f"{recovery_tag}: unexpected recovery data: {data!r}")
    _assert_timer_result(
        data.get("timer"),
        started_seconds=recovery_started,
        before_run=before_run,
        after_run=after_run,
        tag=recovery_tag,
    )
    assert_requests(
        recovered,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", recovery_paths["post"]),
            ("GET", recovery_paths["outer"]),
            ("GET", recovery_paths["inner"]),
            ("GET", recovery_paths["process"]),
            ("GET", recovery_paths["frame"]),
            ("GET", recovery_paths["timer"]),
            ("GET", recovery_paths["learner_page"]),
        ],
        recovery_tag,
        cookies=cookies,
    )
    posts = [request for request in recovered.requests if request.method == "POST"]
    if len(posts) != 1 or posts[0].query != "qi=20&ou=10&cfql=0&inProgress=true":
        raise AssertionError(f"{recovery_tag}: recovery did not continue once: {posts!r}")
    _assert_active_timer_cursor(
        tc, cookies, started_seconds=recovery_started, tag=recovery_tag
    )
    assert_no_secrets_in_result(recovered, secrets, recovery_tag)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "first_error": TIMER_MESSAGE,
        "first_requests": [
            f"{request.method} {request.path}"
            + (f"?{request.query}" if request.query else "")
            for request in first.requests
        ],
        "wrong_start_error": NOT_CONTINUABLE_MESSAGE,
        "recovery": {
            "resumed": data["resumed"],
            "timer": data["timer"],
            "requests": len(recovered.requests),
        },
    }


@case(
    "ATT-16-attempt-start-timer-unreadable-variants",
    "mismatched, zero-limit, and HTTP-failing enforced timer frames keep the sealed identity uncertain without reading the page",
    "ATT-16",
)
def att_16_attempt_start_timer_unreadable_variants(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    started_seconds = int(time.time()) - 5
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    variants: list[tuple[str, bytes | None, Any]] = [
        ("mismatched-attempt", _timer_frame(attempt_id=31, started_seconds=started_seconds), None),
        ("zero-limit", _timer_frame(started_seconds=started_seconds, limit_seconds=0), None),
        ("http-500", None, Reply(status=500, body=b"timer frame unavailable")),
    ]
    observations: list[dict[str, Any]] = []
    cursor_path = tc.config / CURSOR_NAME
    for label, timer_header, timer_reply in variants:
        if cursor_path.exists():
            cursor_path.unlink()
        paths = _install_attempt_flow(
            tc,
            _summary_page(),
            page=1,
            attempt_id=30,
            resume=False,
            process_tab_id=TAB_ID,
            settings=untimed_settings,
            timer_header=timer_header,
            timer_reply=timer_reply,
        )
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        tag = _assertion_label(tc, f"timer-{label}", ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            f"timer-{label}",
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=TIMER_MESSAGE,
            reference_message=TIMER_MESSAGE,
        )
        assert_requests(result, _timer_failure_requests(paths), tag, cookies=cookies)
        if sum(1 for request in result.requests if request.method == "POST") != 1:
            raise AssertionError(f"{tag}: start POST was not sent exactly once")
        if any(request.method == "GET" and request.path.endswith("quiz_attempt_page_auto.d2l") for request in result.requests):
            raise AssertionError(f"{tag}: learner page was read after unreadable timer")
        _assert_uncertain_identity_cursor(tc, cookies, tag=tag)
        assert_no_secrets_in_result(result, secrets, tag)
        observations.append({
            "variant": label,
            "error": TIMER_MESSAGE,
            "requests": [
                f"{request.method} {request.path}"
                + (f"?{request.query}" if request.query else "")
                for request in result.requests
            ],
        })
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "variants": observations,
    }


@case(
    "ATT-16-attempt-start-timer-expiry-blocks-network",
    "an expired auto-submit timer is saved with the active attempt and the next start sends only whoami before refusing",
    "ATT-16",
)
def att_16_attempt_start_timer_expiry_blocks_network(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    expired_started = int(time.time()) - 300
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(started_seconds=expired_started),
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    first_tag = _assertion_label(tc, "timer-expired-start", ASSERT_PARITY)
    _assert_start_error(
        tc,
        first,
        "timer-expired-start",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    assert_requests(
        first,
        [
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
        ],
        first_tag,
        cookies=cookies,
    )
    first_state, first_raw = _assert_active_timer_cursor(
        tc, cookies, started_seconds=expired_started, tag=first_tag
    )
    assert_no_secrets_in_result(first, secrets, first_tag)

    install_routes(tc, {("GET", WHOAMI_PATH): json_reply({"Identifier": 4242})})
    blocked = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    blocked_class = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    blocked_tag = _assertion_label(tc, "timer-expired-recheck", blocked_class)
    _assert_start_error(
        tc,
        blocked,
        "timer-expired-recheck",
        classification=blocked_class,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    expected_blocked_requests = (
        [] if tc.is_native else [("GET", WHOAMI_PATH)]
    )
    assert_requests(blocked, expected_blocked_requests, blocked_tag, cookies=cookies)
    cursor_path = tc.config / CURSOR_NAME
    if cursor_path.read_bytes() != first_raw:
        raise AssertionError(f"{blocked_tag}: expired active cursor was rewritten")
    after_state = _decrypt_cursor(tc, cursor_path)
    if after_state != first_state:
        raise AssertionError(f"{blocked_tag}: expired active cursor state changed")
    assert_no_secrets_in_result(blocked, secrets, blocked_tag)
    return {
        "assertion_classification": blocked_class,
        "parity": False,
        "error": TIME_UP_MESSAGE,
        "stored_timer": first_state["timer"],
        "second_start_requests": [f"{request.method} {request.path}" for request in blocked.requests],
        "cursor_bytes_unchanged": True,
    }


@case(
    "ATT-16-attempt-start-timer-preserved-across-failed-refresh",
    "a failed timer refresh keeps the prior deadline on the uncertain cursor, then a valid continue updates it once",
    "ATT-16",
)
def att_16_attempt_start_timer_preserved_across_failed_refresh(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    first_started = int(time.time()) - 5
    untimed_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": False},
    }
    first_paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(started_seconds=first_started),
    )
    before_run = time.time()
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_run = time.time()
    first_tag = _assertion_label(tc, "timer-first-start", ASSERT_PARITY)
    expect_exit(first, 0, first_tag)
    first_data = parse_success(tc, first, first_tag)
    _assert_timer_result(
        first_data.get("timer"),
        started_seconds=first_started,
        before_run=before_run,
        after_run=after_run,
        tag=first_tag,
    )
    assert_requests(
        first,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", first_paths["post"]),
            ("GET", first_paths["outer"]),
            ("GET", first_paths["inner"]),
            ("GET", first_paths["process"]),
            ("GET", first_paths["frame"]),
            ("GET", first_paths["timer"]),
            ("GET", first_paths["learner_page"]),
        ],
        first_tag,
        cookies=cookies,
    )
    active_state, _ = _assert_active_timer_cursor(
        tc, cookies, started_seconds=first_started, tag=first_tag
    )
    prior_timer = active_state["timer"]

    bad_paths = _install_attempt_flow(
        tc,
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        ),
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(
            started_seconds=int(time.time()) - 5, limit_seconds=0
        ),
    )
    bad = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    bad_tag = _assertion_label(tc, "timer-refresh-failure", ASSERT_PARITY)
    _assert_start_error(
        tc,
        bad,
        "timer-refresh-failure",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIMER_MESSAGE,
        reference_message=TIMER_MESSAGE,
    )
    assert_requests(bad, _timer_failure_requests(bad_paths), bad_tag, cookies=cookies)
    if sum(1 for request in bad.requests if request.method == "POST") != 1:
        raise AssertionError(f"{bad_tag}: refresh POST was not sent exactly once")
    preserved_state, _ = _assert_uncertain_identity_cursor(
        tc, cookies, tag=bad_tag, timer=prior_timer
    )
    if preserved_state.get("timer") != prior_timer:
        raise AssertionError(f"{bad_tag}: prior deadline was not preserved")
    assert_no_secrets_in_result(bad, secrets, bad_tag)

    second_started = int(time.time()) - 3
    good_paths = _install_attempt_flow(
        tc,
        _summary_page(
            start="false",
            resume="true",
            button="Continue Quiz...",
            progress="(Attempt 1 in progress)",
        ),
        page=1,
        attempt_id=30,
        resume=True,
        process_tab_id=TAB_ID,
        settings=untimed_settings,
        timer_header=_timer_frame(started_seconds=second_started),
    )
    before_good = time.time()
    good = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_good = time.time()
    good_tag = _assertion_label(tc, "timer-refresh-recovery", ASSERT_PARITY)
    expect_exit(good, 0, good_tag)
    good_data = parse_success(tc, good, good_tag)
    if good_data.get("resumed") is not True or good_data.get("attempt_id") != 30:
        raise AssertionError(f"{good_tag}: unexpected recovery data: {good_data!r}")
    _assert_timer_result(
        good_data.get("timer"),
        started_seconds=second_started,
        before_run=before_good,
        after_run=after_good,
        tag=good_tag,
    )
    assert_requests(
        good,
        [
            ("GET", WHOAMI_PATH),
            ("GET", QUIZ_DETAIL_PATH),
            ("GET", SUMMARY_PATH),
            ("POST", good_paths["post"]),
            ("GET", good_paths["outer"]),
            ("GET", good_paths["inner"]),
            ("GET", good_paths["process"]),
            ("GET", good_paths["frame"]),
            ("GET", good_paths["timer"]),
            ("GET", good_paths["learner_page"]),
        ],
        good_tag,
        cookies=cookies,
    )
    posts = [request for request in good.requests if request.method == "POST"]
    if len(posts) != 1 or posts[0].query != "qi=20&ou=10&cfql=0&inProgress=true":
        raise AssertionError(f"{good_tag}: recovery did not continue once: {posts!r}")
    _assert_active_timer_cursor(
        tc, cookies, started_seconds=second_started, tag=good_tag
    )
    assert_no_secrets_in_result(good, secrets, good_tag)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "prior_timer": prior_timer,
        "refresh_failure": TIMER_MESSAGE,
        "updated_timer": good_data["timer"],
    }


@case(
    "ATT-16-attempt-start-enforced-timer-expiry",
    "a REST-enforced timed attempt saves its active expired cursor and the next start sends only whoami",
    "ATT-16",
)
def att_16_attempt_start_enforced_timer_expiry(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    expired_started = int(time.time()) - 300
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_frame(started_seconds=expired_started),
    )
    first = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    first_tag = _assertion_label(tc, "enforced-timer-expired-start", ASSERT_PARITY)
    _assert_start_error(
        tc,
        first,
        "enforced-timer-expired-start",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    assert_requests(
        first,
        [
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
        ],
        first_tag,
        cookies=cookies,
    )
    first_state, first_raw = _assert_active_timer_cursor(
        tc, cookies, started_seconds=expired_started, tag=first_tag
    )
    assert_no_secrets_in_result(first, secrets, first_tag)

    install_routes(tc, {("GET", WHOAMI_PATH): json_reply({"Identifier": 4242})})
    blocked = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    blocked_class = (
        ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
    )
    blocked_tag = _assertion_label(tc, "enforced-timer-expired-recheck", blocked_class)
    _assert_start_error(
        tc,
        blocked,
        "enforced-timer-expired-recheck",
        classification=blocked_class,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    expected_blocked_requests = (
        [] if tc.is_native else [("GET", WHOAMI_PATH)]
    )
    assert_requests(blocked, expected_blocked_requests, blocked_tag, cookies=cookies)
    cursor_path = tc.config / CURSOR_NAME
    if cursor_path.read_bytes() != first_raw:
        raise AssertionError(f"{blocked_tag}: expired active cursor was rewritten")
    if _decrypt_cursor(tc, cursor_path) != first_state:
        raise AssertionError(f"{blocked_tag}: expired active cursor state changed")
    assert_no_secrets_in_result(blocked, secrets, blocked_tag)
    return {
        "assertion_classification": blocked_class,
        "parity": False,
        "quiz_time_limit_minutes": 4,
        "error": TIME_UP_MESSAGE,
        "stored_timer": first_state["timer"],
        "second_start_requests": [
            f"{request.method} {request.path}" for request in blocked.requests
        ],
        "cursor_bytes_unchanged": True,
    }


@case(
    "ATT-16-attempt-start-no-auto-submit-past-limit",
    "a REST-enforced attempt whose timer has no auto-submit still starts and records the passed deadline",
    "ATT-16",
)
def att_16_attempt_start_no_auto_submit_past_limit(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    started_seconds = int(time.time()) - 300
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_frame(
            started_seconds=started_seconds, auto_submit=False
        ),
    )
    before_run = time.time()
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_run = time.time()
    tag = _assertion_label(tc, "no-auto-submit-past-limit", ASSERT_PARITY)
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, tag)
    _assert_timer_result(
        data.get("timer"),
        started_seconds=started_seconds,
        before_run=before_run,
        after_run=after_run,
        tag=tag,
        auto_submit=False,
    )
    if (
        data.get("timer", {}).get("seconds_left") != 0
        or data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not False
        or data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(f"{tag}: unexpected start data: {data!r}")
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
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    _assert_active_timer_cursor(
        tc,
        cookies,
        started_seconds=started_seconds,
        tag=tag,
        auto_submit=False,
    )
    assert_no_secrets_in_result(result, secrets, tag)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "timer": data["timer"],
        "auto_submit": False,
        "seconds_left": 0,
    }


@case(
    "ATT-16-attempt-start-time-exceeded-clamps-deadline",
    "a timer frame marked timeExceeded clamps the persisted deadline to the server read time",
    "ATT-16",
)
def att_16_attempt_start_time_exceeded_clamps_deadline(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    started_seconds = int(time.time()) - 5
    paths = _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_frame(
            started_seconds=started_seconds,
            auto_submit=False,
            time_exceeded=True,
        ),
    )
    before_run = time.time()
    result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    after_run = time.time()
    tag = _assertion_label(tc, "time-exceeded-clamp", ASSERT_PARITY)
    expect_exit(result, 0, tag)
    if result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
    data = parse_success(tc, result, tag)
    timer = data.get("timer")
    if (
        not isinstance(timer, dict)
        or set(timer) != {"limit_seconds", "seconds_left", "ends_at", "auto_submit"}
        or timer.get("limit_seconds") != 240
        or timer.get("seconds_left") != 0
        or timer.get("auto_submit") is not False
        or data.get("attempt_id") != 30
        or data.get("page") != 1
        or data.get("resumed") is not False
        or data.get("quiz", {}).get("time_limit_minutes") != 4
    ):
        raise AssertionError(f"{tag}: unexpected clamped timer data: {data!r}")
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
            ("GET", paths["frame"]),
            ("GET", paths["timer"]),
            ("GET", paths["learner_page"]),
        ],
        tag,
        cookies=cookies,
    )
    cursor_path = tc.config / CURSOR_NAME
    _assert_sealed_cursor(tc, cookies, tag=tag)
    state = _decrypt_cursor(tc, cursor_path)
    stored = state.get("timer")
    if (
        not isinstance(stored, dict)
        or set(stored) != {"limit_seconds", "ends_at", "clock_offset", "auto_submit"}
        or stored.get("limit_seconds") != 240
        or stored.get("auto_submit") is not False
        or type(stored.get("ends_at")) not in (int, float)
        or type(stored.get("clock_offset")) not in (int, float)
        or not 0 <= stored.get("clock_offset") <= 5
    ):
        raise AssertionError(f"{tag}: unexpected stored clamped timer: {stored!r}")
    ends_at = float(stored["ends_at"])
    if (
        not started_seconds - 1 <= ends_at <= after_run + 5
        or ends_at >= started_seconds + 240 - 60
    ):
        raise AssertionError(
            f"{tag}: timeExceeded deadline was not clamped near read time: {ends_at!r}"
        )
    expected_output = (
        datetime.fromtimestamp(int(ends_at), timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    if timer.get("ends_at") != expected_output:
        raise AssertionError(
            f"{tag}: clamped ends_at output mismatch: {timer.get('ends_at')!r} != {expected_output!r}"
        )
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
        "timer": stored,
        "forward_only": False,
        "tab_id": TAB_ID,
        "frame_page": 1,
        "show_incorrect_only": "true",
        "page_state": None,
    }
    if state != expected_state:
        raise AssertionError(f"{tag}: clamped timer cursor mismatch: {state!r}")
    assert_no_secrets_in_result(result, secrets, tag)
    return {
        "assertion_classification": ASSERT_PARITY,
        "parity": True,
        "timer": timer,
        "stored_ends_at": ends_at,
        "started_seconds": started_seconds,
    }


def _rewrite_cursor_timer(tc: Any, path: Any, mutate: Any) -> None:
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutate)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutate)


@case(
    "ATT-16-attempt-start-rejects-tampered-timer-cursor",
    "a cursor with a malformed timer record is treated as invalid and replaced by a fresh start",
    "ATT-16",
)
def att_16_attempt_start_rejects_tampered_timer_cursor(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    enforced_settings = {
        **QUIZ_SETTINGS,
        "SubmissionTimeLimit": {"IsEnforced": True, "TimeLimitValue": 4},
    }
    template_started = int(time.time()) - 5
    _install_attempt_flow(
        tc,
        _summary_page(),
        page=1,
        attempt_id=30,
        resume=False,
        process_tab_id=TAB_ID,
        settings=enforced_settings,
        timer_header=_timer_frame(started_seconds=template_started),
    )
    template = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
    template_tag = _assertion_label(tc, "tampered-timer-template", ASSERT_PARITY)
    expect_exit(template, 0, template_tag)
    cursor_path = tc.config / CURSOR_NAME
    template_raw = cursor_path.read_bytes()

    def _set_limit_float(state: dict[str, Any]) -> None:
        state["timer"]["limit_seconds"] = 240.0

    def _set_ends_at_zero(state: dict[str, Any]) -> None:
        state["timer"]["ends_at"] = 0

    def _set_auto_int(state: dict[str, Any]) -> None:
        state["timer"]["auto_submit"] = 1

    def _drop_clock_offset(state: dict[str, Any]) -> None:
        state["timer"].pop("clock_offset")

    def _add_grace(state: dict[str, Any]) -> None:
        state["timer"]["grace_seconds"] = 60

    def _scalar_timer(state: dict[str, Any]) -> None:
        state["timer"] = 240

    variants = [
        ("limit-float", _set_limit_float),
        ("ends-at-zero", _set_ends_at_zero),
        ("auto-submit-int", _set_auto_int),
        ("missing-clock-offset", _drop_clock_offset),
        ("extra-grace-key", _add_grace),
        ("scalar-timer", _scalar_timer),
    ]
    observations: list[dict[str, Any]] = []
    for label, mutate in variants:
        cursor_path.write_bytes(template_raw)
        cursor_path.chmod(0o600)
        _rewrite_cursor_timer(tc, cursor_path, mutate)
        _install_attempt_flow(
            tc,
            _summary_page(),
            page=1,
            attempt_id=31,
            resume=False,
            process_tab_id=TAB_ID,
        )
        rejected_bytes = cursor_path.read_bytes()
        result = tc.run(start_argv(tc, yes=True, json_output=True, allow_real_native=True))
        if tc.is_native:
            tag = _assertion_label(
                tc, f"tampered-timer-{label}", ASSERT_INTENTIONAL_DIVERGENCE
            )
            _assert_start_error(
                tc,
                result,
                f"tampered-timer-{label}",
                classification=ASSERT_INTENTIONAL_DIVERGENCE,
                native_code="validation",
                native_message=CHECKPOINT_INVALID_MESSAGE,
                reference_message="invalid",
            )
            if result.requests:
                raise AssertionError(
                    f"{tag}: native contacted the fixture: {len(result.requests)}"
                )
            if cursor_path.read_bytes() != rejected_bytes:
                raise AssertionError(f"{tag}: native changed the invalid cursor bytes")
            if (cursor_path.stat().st_mode & 0o777) != 0o600:
                raise AssertionError(f"{tag}: native changed the invalid cursor mode")
            assert_no_secrets_in_result(result, secrets, tag)
            observations.append({
                "variant": label,
                "outcome": "validation-refusal",
                "cursor_preserved": True,
            })
            continue
        tag = _assertion_label(tc, f"tampered-timer-{label}", ASSERT_REFERENCE_BASELINE)
        expect_exit(result, 0, tag)
        if result.stderr != "":
            raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:500]!r}")
        data = parse_success(tc, result, tag)
        if (
            data.get("attempt_id") != 31
            or data.get("page") != 1
            or data.get("resumed") is not False
            or data.get("timer") is not None
        ):
            raise AssertionError(f"{tag}: invalid timer cursor was not replaced: {data!r}")
        state = _decrypt_cursor(tc, cursor_path)
        if (
            state.get("status") != "active"
            or state.get("attempt_id") != 31
            or state.get("timer") is not None
        ):
            raise AssertionError(f"{tag}: replacement cursor mismatch: {state!r}")
        assert_no_secrets_in_result(result, secrets, tag)
        observations.append({
            "variant": label,
            "attempt_id": data["attempt_id"],
            "timer": data["timer"],
        })
    return {
        "assertion_classification": (
            ASSERT_INTENTIONAL_DIVERGENCE if tc.is_native else ASSERT_REFERENCE_BASELINE
        ),
        "parity": False,
        "variants": observations,
    }
