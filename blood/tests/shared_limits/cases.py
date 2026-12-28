"""Bounded two-sided AUTH/NET limit cases not covered by prior suites.

Every case is black-box against the real reference CLI and the native Blood
fixture CLI.  The package only adds new files under ``shared_limits``; it does
not import prior case modules, edit existing tests, change product code, or
weaken an assertion.  Timing-sensitive cases use the real fixture polling
interval (0.5s) and a single bounded Retry-After sleep.
"""
from __future__ import annotations

import datetime
import errno
import fcntl
import json
import os
import stat
import threading
from typing import Any

from shared_parity.support import (
    D2L,
    DEFAULT_PASSPHRASE,
    FULL_LOGIN_SEQUENCE,
    LOGIN_PATH,
    MS,
    RENEWAL_NOTICE,
    Reply,
    Result,
    TargetCase,
    TtyAction,
    assert_config_private,
    assert_failure_payload,
    assert_json_doc_equals,
    assert_modes,
    assert_no_secrets_tree,
    assert_requests,
    assert_sequence,
    auth_step,
    build_sso_scenario,
    canonical_message,
    case_registry,
    cleared_auth_env,
    decrypt_artifact,
    expect_no_stderr,
    flow_env,
    flow_secrets,
    install_routes,
    json_reply,
    make_flow,
    objects_page,
    parse_failure,
    request_json,
    run_grade_list,
    run_scripted_tty,
    seed_cookies,
    setup_unattended,
    synthetic_cookies,
    synthetic_secret_map,
    text_reply,
    wait_until,
)

CASES, case = case_registry()

API_LE_PATH = "/d2l/api/le/1.93"
NETWORK_ERROR = "Network error. Check your connection and try again."
TIMEOUT_MESSAGE = "2FA verification timed out waiting for approval."
EMPTY_PASSWORD_NATIVE = "Password cannot be empty."  # pragma: allowlist secret
EMPTY_PASSWORD_REFERENCE = (
    "Authentication failed. Check your credentials and try again."
)
SECOND_FACTOR_BANNER = (
    "\n--- Second factor required ---\n"
    "Registered verification methods on your account:\n"
    "  \u2022 Text code (SMS or WhatsApp): ***1111\n"
    "  \u2022 Microsoft Authenticator code\n"
    "  \u2022 Microsoft Authenticator approval (selected)\n"
    "  \u2022 Voice call to mobile: ***1111\n"
    "\nApprove the sign-in request in Microsoft Authenticator.\n"
)


def _api_path(course: int | str, suffix: str) -> str:
    return f"{API_LE_PATH}/{course}/{suffix.lstrip('/')}"


def _assert_exact_text(actual: str, expected: str, label: str) -> None:
    if canonical_message(actual) != canonical_message(expected):
        raise AssertionError(
            f"{label}: output mismatch: actual={actual!r} expected={expected!r}"
        )


def _assert_clean_result(result: Result, secrets: dict[str, str], label: str) -> None:
    for stream_name, text in (("stdout", result.stdout), ("stderr", result.stderr)):
        for key, value in secrets.items():
            if value and value in text:
                raise AssertionError(f"{label}: {stream_name} leaked secret {key}")
        if "Traceback" in text:
            raise AssertionError(f"{label}: {stream_name} leaked a traceback")


def _assert_failure(
    tc: TargetCase,
    result: Result,
    expected_fields: dict[str, Any],
    expected_message: str,
    label: str,
    *,
    exit_code: int = 1,
) -> Any:
    raw_doc, message = parse_failure(tc, result, label, exit_code=exit_code)
    if message != canonical_message(expected_message):
        raise AssertionError(
            f"{label}: message mismatch: {message!r} != {expected_message!r}"
        )
    assert_failure_payload(tc, raw_doc, expected_fields, label)
    return raw_doc


def _tree_files(root: Any) -> list[str]:
    if not root.exists():
        return []
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() or path.is_symlink()
    )


def _assert_saved_session(
    tc: TargetCase, cookies: dict[str, str], label: str
) -> None:
    path = tc.cookie_file
    if not path.is_file():
        raise AssertionError(f"{label}: saved session artifact is missing")
    assert_modes(path, 0o600)
    blob = path.read_bytes()
    for value in cookies.values():
        if value.encode("utf-8") in blob:
            raise AssertionError(f"{label}: saved session exposed a cookie value")
    metadata, secret = decrypt_artifact(tc, path)
    if secret.get("cookies") != cookies:
        raise AssertionError(f"{label}: saved cookies mismatch")
    if tc.is_native:
        if metadata.get("purpose") != "session":
            raise AssertionError(f"{label}: native session purpose mismatch")
        if metadata.get("origin") != D2L or secret.get("origin") != D2L:
            raise AssertionError(f"{label}: native session origin mismatch")
    elif "extracted_at" not in metadata:
        raise AssertionError(f"{label}: reference session metadata lacks extracted_at")


def _end_auth_payloads(result: Result) -> list[dict[str, Any]]:
    return [
        request_json(request)
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == MS
        and request.path == "/common/SAS/EndAuth"
    ]


def _begin_auth_methods(result: Result) -> list[Any]:
    return [
        request_json(request).get("AuthMethodId")
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == MS
        and request.path == "/common/SAS/BeginAuth"
    ]


def _flock_available(path: Any) -> bool:
    descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return False
            raise
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        return True
    finally:
        os.close(descriptor)


def _assert_utc_timestamp(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value:
        raise AssertionError(f"{label}: expected a non-empty timestamp string")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        raise AssertionError(f"{label}: timestamp is not ISO-8601: {value!r}") from None
    if parsed.tzinfo is None or parsed.utcoffset() != datetime.timedelta(0):
        raise AssertionError(f"{label}: timestamp is not UTC: {value!r}")


def _run_empty_password(
    tc: TargetCase,
    *,
    tag: str,
    expected_message_for_target: dict[str, str],
    require_exact_document: bool,
) -> dict[str, Any]:
    flow = make_flow(tag)
    secrets = {**flow_secrets(flow), "passphrase": DEFAULT_PASSPHRASE}
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json"],
        extra_env=cleared_auth_env(tc),
        actions=(
            TtyAction("Username (email): ", f"{flow.username}\n", stream="stderr"),
            TtyAction("Password: ", "\n", stream="stderr"),
        ),
        timeout=15.0,
    )
    label = f"AUTH-04 empty password ({tag})"
    expected_message = expected_message_for_target[tc.kind]
    raw_doc, message = parse_failure(tc, result, label)
    if message != canonical_message(expected_message):
        raise AssertionError(
            f"{label}: message mismatch: actual={message!r} expected={expected_message!r}"
        )
    assert_failure_payload(
        tc, raw_doc, {} if tc.is_native else {"success": False}, label
    )
    if require_exact_document:
        if tc.is_native:
            expected_doc = {
                "ok": False,
                "error": {"code": "validation", "message": expected_message},
            }
        else:
            expected_doc = {"success": False, "error": expected_message}
        if raw_doc != expected_doc:
            raise AssertionError(
                f"{label}: failure JSON document mismatch: {raw_doc!r} != {expected_doc!r}"
            )
    _assert_exact_text(
        result.stderr,
        f"Username (email): Password: \nError: {expected_message}\n",
        f"{label} stderr",
    )
    if result.requests:
        raise AssertionError(f"{label}: empty credential contacted the network")
    files = _tree_files(tc.config)
    if files:
        raise AssertionError(f"{label}: empty credential wrote files: {files!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": 0,
        "message": message,
        "expected_message": expected_message,
        "target": tc.kind,
    }


@case(
    "AUTH04-login-tty-empty-password-exact-diagnostic",
    "blank TTY password rejects with the exact Password cannot be empty. diagnostic",
    "AUTH-04",
    "AUTH-11",
)
def login_tty_empty_password_exact_diagnostic(tc: TargetCase) -> dict[str, Any]:
    return _run_empty_password(
        tc,
        tag="L04EX",
        expected_message_for_target={
            "reference": EMPTY_PASSWORD_REFERENCE,
            "native": EMPTY_PASSWORD_NATIVE,
        },
        require_exact_document=True,
    )


@case(
    "AUTH04-login-tty-empty-password-semantic-exact-output",
    "blank TTY password never prompts past rejection, saves credentials or requests; each target emits its exact safe message",
    "AUTH-04",
    "AUTH-11",
)
def login_tty_empty_password_semantic_exact_output(tc: TargetCase) -> dict[str, Any]:
    return _run_empty_password(
        tc,
        tag="L04SE",
        expected_message_for_target={
            "reference": EMPTY_PASSWORD_REFERENCE,
            "native": EMPTY_PASSWORD_NATIVE,
        },
        require_exact_document=True,
    )


@case(
    "AUTH06-login-push-endauth-exhaust-30-polls",
    "push EndAuth Retry exhausts the 30-poll budget with real 0.5s sleeps and times out",
    "AUTH-06",
)
def login_push_endauth_exhaust_30_polls(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("L06X")
    retry_flow = "SYNTHRETRYFLOW-L06X"
    retry_ctx = "SYNTHRETRYCTX-L06X"
    flow.end_auth_responses = [
        {"Retry": True, "FlowToken": retry_flow, "Ctx": retry_ctx},
    ]
    secrets = {
        **flow_secrets(flow),
        "retry_flow": retry_flow,
        "retry_ctx": retry_ctx,
        "passphrase": DEFAULT_PASSPHRASE,
    }
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json", "--mfa-method", "push"],
        extra_env=flow_env(tc, flow),
        timeout=45.0,
    )
    label = "AUTH-06 push 30-poll exhaustion"
    raw_doc, message = parse_failure(tc, result, label)
    if message != TIMEOUT_MESSAGE:
        raise AssertionError(
            f"{label}: message mismatch: actual={message!r} expected={TIMEOUT_MESSAGE!r}"
        )
    assert_failure_payload(
        tc, raw_doc, {} if tc.is_native else {"success": False}, label
    )
    expected_sequence = FULL_LOGIN_SEQUENCE[:4] + [
        ("POST", MS, "/common/SAS/EndAuth")
    ] * 30
    assert_sequence(result, expected_sequence, label)
    if _begin_auth_methods(result) != ["PhoneAppNotification"]:
        raise AssertionError(f"{label}: BeginAuth did not select push approval")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 30:
        raise AssertionError(f"{label}: expected 30 EndAuth posts, saw {len(payloads)}")
    for index, payload in enumerate(payloads):
        if payload.get("AuthMethodId") != "PhoneAppNotification":
            raise AssertionError(
                f"{label}: EndAuth #{index + 1} selected the wrong proof"
            )
        if "AdditionalAuthData" in payload:
            raise AssertionError(
                f"{label}: EndAuth #{index + 1} sent AdditionalAuthData for codeless push"
            )
    _assert_exact_text(
        result.stderr,
        SECOND_FACTOR_BANNER + f"Error: {TIMEOUT_MESSAGE}\n",
        f"{label} stderr",
    )
    if result.duration < 13.5:
        raise AssertionError(
            f"{label}: completed too quickly ({result.duration:.2f}s) for 29 real 0.5s poll sleeps"
        )
    if result.duration > 30.0:
        raise AssertionError(
            f"{label}: duration {result.duration:.2f}s exceeded the bounded 30-poll window"
        )
    for name in (
        "cookies.json",
        "session.json",
        "credentials.json",
        "mfa_pending.json",
        "relogin_state.json",
        "renewal.json",
    ):
        if (tc.config / name).exists():
            raise AssertionError(f"{label}: failed paste/approval login wrote {name}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": len(result.requests),
        "end_auth_posts": len(payloads),
        "duration_seconds": round(result.duration, 3),
        "message": message,
    }


@case(
    "NET03-grades-pagination-100-page-cap",
    "grades pagination follows 100 distinct pages then fails with the bounded maximum-page-count network error",
    "NET-03",
)
def grades_pagination_100_page_cap(tc: TargetCase) -> dict[str, Any]:
    cookies, cookie_secrets = seed_cookies(tc, synthetic_cookies("L03P"))
    secrets = {**cookie_secrets, "passphrase": DEFAULT_PASSPHRASE}
    course = 2303
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    counts = {"values": 0}

    def values_route(request: Any) -> Reply:
        if request.query == "":
            page = 1
        elif request.query.startswith("page=") and request.query[5:].isdigit():
            page = int(request.query[5:])
        else:
            return text_reply("unexpected pagination query", status=500)
        counts["values"] += 1
        if page > 100:
            return text_reply("pagination requested a page beyond the cap", status=500)
        return json_reply(
            objects_page(
                [
                    {
                        "GradeObjectIdentifier": 1,
                        "PointsNumerator": 1,
                        "PointsDenominator": 2,
                    }
                ],
                next_url=f"?page={page + 1}",
            )
        )

    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): values_route,
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=45.0)
    label = "NET-03 100-page pagination cap"
    _assert_failure(
        tc,
        result,
        {"course_id": course, "grades": []},
        NETWORK_ERROR,
        label,
    )
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {NETWORK_ERROR}\n",
        f"{label} stderr",
    )
    expected_requests: list[tuple[str, str]] = [("GET", schema_path), ("GET", values_path)]
    expected_requests.extend(
        ("GET", f"{values_path}?page={page}") for page in range(2, 101)
    )
    assert_requests(result, expected_requests, label, cookies=cookies)
    if len(result.requests) != 101 or counts["values"] != 100:
        raise AssertionError(
            f"{label}: expected 1 schema + 100 value pages, saw {len(result.requests)} requests "
            f"and {counts['values']} value pages"
        )
    for forbidden in ("?page=101", "Pagination exceeded", values_path):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": len(result.requests),
        "schema_requests": 1,
        "value_pages": counts["values"],
        "message": NETWORK_ERROR,
    }


@case(
    "NET02-grades-429-retry-after-3600-capped-60s",
    "grades GET honors Retry-After above 60 seconds by sleeping one capped 60s delay then succeeding",
    "NET-02",
)
def grades_429_retry_after_capped_60_seconds(tc: TargetCase) -> dict[str, Any]:
    cookies, cookie_secrets = seed_cookies(tc, synthetic_cookies("L02R"))
    secrets = {
        **cookie_secrets,
        "body_secret": "RATE_LIMIT_3600_BODY_SECRET",  # pragma: allowlist secret
        "passphrase": DEFAULT_PASSPHRASE,
    }
    course = 2204
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    counts = {"schema": 0}

    def schema_route(_request: Any) -> Reply:
        counts["schema"] += 1
        if counts["schema"] == 1:
            return Reply(
                status=429,
                headers={
                    "Retry-After": "3600",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=(
                    "password=RATE_LIMIT_3600_BODY_SECRET "
                    "https://lighthouse.manipal.edu/private?token=HTTP429_URL_SECRET"
                ).encode("utf-8"),
            )
        return json_reply([])

    install_routes(
        tc,
        {
            ("GET", schema_path): schema_route,
            ("GET", values_path): json_reply(objects_page([])),
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=80.0)
    label = "NET-02 capped 60s Retry-After"
    assert_json_doc_equals(
        tc, result, {"course_id": course, "grades": []}, label
    )
    expect_no_stderr(result, label)
    if counts["schema"] != 2:
        raise AssertionError(
            f"{label}: expected 2 schema attempts, saw {counts['schema']}"
        )
    assert_requests(
        result,
        [
            ("GET", schema_path),
            ("GET", schema_path),
            ("GET", values_path),
        ],
        label,
        cookies=cookies,
    )
    if not 58.0 <= result.duration <= 75.0:
        raise AssertionError(
            f"{label}: timing {result.duration:.2f}s outside 58-75s; "
            "Retry-After: 3600 must cap at one 60s sleep"
        )
    for forbidden in (
        "RATE_LIMIT_3600_BODY_SECRET",
        "HTTP429_URL_SECRET",
        "https://lighthouse.manipal.edu/private",
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": len(result.requests),
        "schema_attempts": counts["schema"],
        "retry_after_header": "3600",
        "capped_seconds": 60,
        "seconds": round(result.duration, 2),
    }


@case(
    "AUTH21-AUTH23-renewal-inflight-breaker-lock-reuse",
    "a blocked automatic renewal holds renewal.lock and an unknown in-flight breaker; after release it clears the breaker and a second process reuses the saved session",
    "AUTH-21",
    "AUTH-23",
    "AUTH-24",
)
def renewal_inflight_breaker_lock_reuse(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="L23A")
    old_step = auth_step(tc)
    flow_new = make_flow("L23B")
    course = 2302
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    label = "AUTH-21/23 in-flight renewal"
    gate_entered = threading.Event()
    gate_release = threading.Event()
    gate_lock = threading.Lock()
    gate_state = {"used": False}
    base = build_sso_scenario(flow_new)

    def scenario(request: Any) -> Reply:
        if (
            request.method == "GET"
            and request.canonical_origin == D2L
            and request.path == LOGIN_PATH
        ):
            should_gate = False
            with gate_lock:
                if not gate_state["used"]:
                    gate_state["used"] = True
                    should_gate = True
            if should_gate:
                gate_entered.set()
                gate_release.wait(timeout=30.0)
        if request.method == "GET" and request.canonical_origin == D2L:
            if request.path == schema_path:
                if request.cookies == flow_old.cookies:
                    return json_reply({"Message": "expired"}, status=401)
                if request.cookies == flow_new.cookies:
                    return json_reply([])
                return text_reply("unexpected schema cookies", status=500)
            if request.path == values_path:
                if request.cookies == flow_new.cookies:
                    return json_reply(objects_page([]))
                return text_reply("unexpected values cookies", status=500)
        return base(request)

    tc.fixture.reset(scenario)
    worker_box: dict[str, Any] = {}

    def _run_first() -> None:
        try:
            worker_box["result"] = run_grade_list(
                tc, str(course), json_output=True, timeout=25.0
            )
        except BaseException as exc:  # noqa: BLE001 - re-raised on test thread
            worker_box["error"] = exc

    worker = threading.Thread(
        target=_run_first, name="limits-first-renewal", daemon=True
    )
    worker.start()
    lock_identity: tuple[int, int]
    in_flight_breaker: dict[str, Any]
    try:
        if not gate_entered.wait(timeout=15.0):
            raise AssertionError(
                f"{label}: renewal never reached the gated GET {LOGIN_PATH}"
            )
        wait_until(
            lambda: tc.lock_file.exists(),
            timeout=2.0,
            description="renewal lock file",
        )
        wait_until(
            lambda: tc.breaker_file.exists(),
            timeout=2.0,
            description="in-flight breaker file",
        )
        lock_lstat = os.lstat(tc.lock_file)
        if not stat.S_ISREG(lock_lstat.st_mode):
            raise AssertionError(f"{label}: lock file is not a regular file")
        assert_modes(tc.lock_file, 0o600)
        lock_identity = (lock_lstat.st_dev, lock_lstat.st_ino)
        if _flock_available(tc.lock_file):
            raise AssertionError(
                f"{label}: renewal lock was not exclusively held while sign-in was blocked"
            )
        assert_modes(tc.breaker_file, 0o600)
        try:
            breaker_doc = json.loads(tc.breaker_file.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            raise AssertionError(
                f"{label}: in-flight breaker is not readable JSON"
            ) from None
        expected_keys = {"v", "blocked", "category", "since", "last_attempt"}
        if not isinstance(breaker_doc, dict) or set(breaker_doc) != expected_keys:
            raise AssertionError(
                f"{label}: in-flight breaker keys mismatch: {breaker_doc!r}"
            )
        if (
            breaker_doc.get("v") != 1
            or breaker_doc.get("blocked") is not True
            or breaker_doc.get("category") != "unknown"
        ):
            raise AssertionError(
                f"{label}: in-flight breaker values mismatch: {breaker_doc!r}"
            )
        _assert_utc_timestamp(
            breaker_doc.get("since"), f"{label} in-flight since"
        )
        _assert_utc_timestamp(
            breaker_doc.get("last_attempt"), f"{label} in-flight last_attempt"
        )
        in_flight_breaker = {
            "blocked": True,
            "category": "unknown",
            "keys": sorted(breaker_doc),
        }
    finally:
        gate_release.set()
        worker.join(timeout=30.0)
    if worker.is_alive():
        raise AssertionError(
            f"{label}: first CLI process did not exit after gate release"
        )
    if "error" in worker_box:
        raise worker_box["error"]
    if "result" not in worker_box:
        raise AssertionError(f"{label}: first CLI process produced no result")
    first: Result = worker_box["result"]

    post_lock = os.lstat(tc.lock_file)
    if (post_lock.st_dev, post_lock.st_ino) != lock_identity:
        raise AssertionError(f"{label}: lock file identity changed across release")
    if not stat.S_ISREG(post_lock.st_mode):
        raise AssertionError(f"{label}: lock file ceased to be a regular file")
    assert_modes(tc.lock_file, 0o600)
    if not _flock_available(tc.lock_file):
        raise AssertionError(f"{label}: lock remained held after the first process exited")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: successful renewal did not clear the breaker")

    assert_json_doc_equals(
        tc, first, {"course_id": course, "grades": []}, label
    )
    _assert_exact_text(
        first.stderr, f"{RENEWAL_NOTICE}\n", f"{label} stderr"
    )
    assert_sequence(
        first,
        [
            ("GET", D2L, schema_path),
            *FULL_LOGIN_SEQUENCE,
            ("GET", D2L, schema_path),
            ("GET", D2L, values_path),
        ],
        label,
    )
    if first.requests[0].cookies != flow_old.cookies:
        raise AssertionError(f"{label}: initial request did not use expired cookies")
    if (
        first.requests[-2].cookies != flow_new.cookies
        or first.requests[-1].cookies != flow_new.cookies
    ):
        raise AssertionError(f"{label}: replay did not use renewed cookies")
    if auth_step(tc) <= old_step:
        raise AssertionError(f"{label}: renewal did not advance the authenticator step")
    first_step = auth_step(tc)
    _assert_saved_session(tc, flow_new.cookies, label)
    end_payloads = _end_auth_payloads(first)
    if len(end_payloads) != 1:
        raise AssertionError(
            f"{label}: expected one stored-authenticator EndAuth, saw {len(end_payloads)}"
        )
    payload = end_payloads[0]
    if payload.get("AuthMethodId") != "PhoneAppOTP":
        raise AssertionError(f"{label}: stored renewal selected the wrong proof")
    otp = payload.get("AdditionalAuthData")
    if not isinstance(otp, str) or not otp:
        raise AssertionError(f"{label}: stored renewal did not send an OTP")
    secrets = {
        **flow_secrets(flow_new),
        "passphrase": DEFAULT_PASSPHRASE,
        "otp": otp,
    }
    for key, value in flow_secrets(flow_old).items():
        secrets[f"old_{key}"] = value
    _assert_clean_result(first, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)

    def second_schema(request: Any) -> Reply:
        if request.cookies == flow_new.cookies:
            return json_reply([])
        return text_reply("unexpected second-process schema cookies", status=500)

    def second_values(request: Any) -> Reply:
        if request.cookies == flow_new.cookies:
            return json_reply(objects_page([]))
        return text_reply("unexpected second-process values cookies", status=500)

    install_routes(
        tc,
        {
            ("GET", schema_path): second_schema,
            ("GET", values_path): second_values,
        },
    )
    second = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    second_label = "AUTH-21 second process reuse"
    assert_json_doc_equals(
        tc, second, {"course_id": course, "grades": []}, second_label
    )
    expect_no_stderr(second, second_label)
    assert_requests(
        second,
        [("GET", schema_path), ("GET", values_path)],
        second_label,
        cookies=flow_new.cookies,
    )
    if RENEWAL_NOTICE in second.stderr:
        raise AssertionError(f"{second_label}: second process announced a sign-in")
    if tc.breaker_file.exists():
        raise AssertionError(f"{second_label}: breaker reappeared after second read")
    if auth_step(tc) != first_step:
        raise AssertionError(f"{second_label}: second process consumed an authenticator step")
    final_lock = os.lstat(tc.lock_file)
    if (final_lock.st_dev, final_lock.st_ino) != lock_identity:
        raise AssertionError(f"{second_label}: lock file identity changed")
    assert_modes(tc.lock_file, 0o600)
    if not _flock_available(tc.lock_file):
        raise AssertionError(f"{second_label}: lock is still held after reuse read")
    _assert_saved_session(tc, flow_new.cookies, second_label)
    _assert_clean_result(second, secrets, second_label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "inflight_breaker": in_flight_breaker,
        "lock_mode": "0600",
        "lock_identity_stable": True,
        "lock_held_during_signin": True,
        "lock_released_after_exit": True,
        "first_process_requests": len(first.requests),
        "second_process_requests": len(second.requests),
        "second_process_reused_saved_session": True,
        "breaker_cleared": True,
    }


__all__ = ["CASES"]
