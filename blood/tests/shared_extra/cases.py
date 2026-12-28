"""Compact two-sided cases for previously unexecuted shared AUTH/NET clauses."""
from __future__ import annotations

from typing import Any

from shared_parity.support import (
    FULL_LOGIN_SEQUENCE,
    Case,
    TtyAction,
    assert_config_private,
    assert_failure_payload,
    assert_modes,
    assert_no_secret_text,
    assert_no_secrets_tree,
    assert_no_secrets_in_result,
    assert_private_config,
    assert_requests,
    auth_cookie_names,
    assert_cookie_name_list,
    build_sso_scenario,
    canonical_message,
    case_registry,
    cleared_auth_env,
    decrypt_artifact,
    expect_exit,
    flow_env,
    flow_secrets,
    install_routes,
    make_flow,
    parse_failure,
    parse_json_document,
    request_json,
    run_grade_list,
    run_scripted_tty,
    seed_cookies,
    synthetic_cookies,
    text_reply,
)

CASES, case = case_registry()

MS = "https://login.microsoftonline.com"
API_LE_PATH = "/d2l/api/le/1.93"
REMOTE_SERVER_ERROR = "Remote server error (HTTP 500)."

PUSH_BANNER = (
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


def _assert_clean_result(result: Any, secrets: dict[str, str], label: str) -> None:
    for stream_name, text in (("stdout", result.stdout), ("stderr", result.stderr)):
        for key, value in secrets.items():
            if value and value in text:
                raise AssertionError(f"{label}: {stream_name} leaked secret {key}")
        if "Traceback" in text:
            raise AssertionError(f"{label}: {stream_name} leaked a traceback")


def _assert_exact_text(actual: str, expected: str, label: str) -> None:
    if canonical_message(actual) != canonical_message(expected):
        raise AssertionError(
            f"{label}: output mismatch: actual={actual!r} expected={expected!r}"
        )


def _tree_files(root: Any) -> list[str]:
    if not root.exists():
        return []
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() or path.is_symlink()
    )


def _end_auth_payloads(result: Any) -> list[dict[str, Any]]:
    return [
        request_json(request)
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == MS
        and request.path == "/common/SAS/EndAuth"
    ]


def _begin_auth_methods(result: Any) -> list[Any]:
    return [
        request_json(request).get("AuthMethodId")
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == MS
        and request.path == "/common/SAS/BeginAuth"
    ]


def _run_empty_credential_case(
    tc: Any,
    *,
    tag: str,
    expected_message: str,
    blank_username: bool,
) -> dict[str, Any]:
    flow = make_flow(tag)
    secrets = {**flow_secrets(flow), "passphrase": "synthetic-passphrase"}
    tc.fixture.reset(build_sso_scenario(flow))
    username_line = "\n" if blank_username else f"{flow.username}\n"
    password_line = f"{flow.password}\n" if blank_username else "\n"
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json"],
        extra_env=cleared_auth_env(tc),
        actions=(
            TtyAction("Username (email): ", username_line, stream="stderr"),
            TtyAction("Password: ", password_line, stream="stderr"),
        ),
        timeout=15.0,
    )
    label = f"AUTH-04 TTY empty credential {tag}"
    raw_doc, message = parse_failure(tc, result, label)
    if message != canonical_message(expected_message):
        raise AssertionError(
            f"{label}: message mismatch: {message!r}; "
            f"stdout={result.stdout[:300]!r} stderr={result.stderr[:300]!r}"
        )
    assert_failure_payload(
        tc, raw_doc, {} if tc.is_native else {"success": False}, label
    )
    _assert_exact_text(
        result.stderr,
        f"Username (email): Password: \nError: {expected_message}\n",
        f"{label} stderr",
    )
    if result.requests:
        raise AssertionError(f"{label}: empty credential contacted the network")
    if _tree_files(tc.config):
        raise AssertionError(
            f"{label}: empty credential wrote files: {_tree_files(tc.config)!r}"
        )
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 0, "message": message}


@case(
    "AUTH04-login-tty-empty-username-rejected",
    "blank TTY username fails with the exact empty-username error before any request",
    "AUTH-04",
    "AUTH-11",
)
def login_tty_empty_username_rejected(tc: Any) -> dict[str, Any]:
    return _run_empty_credential_case(
        tc,
        tag="S04EU",
        expected_message="Username cannot be empty.",
        blank_username=True,
    )


@case(
    "AUTH04-login-tty-empty-password-rejected",
    "blank TTY password fails before any request, each CLI with its own message",
    "AUTH-04",
    "AUTH-11",
)
def login_tty_empty_password_rejected(tc: Any) -> dict[str, Any]:
    return _run_empty_credential_case(
        tc,
        tag="S04EP",
        # The Python CLI gives its general sign-in error here.
        expected_message="Password cannot be empty."
        if tc.is_native
        else "Authentication failed. Check your credentials and try again.",
        blank_username=False,
    )


@case(
    "AUTH06-login-push-endauth-retry-then-success",
    "codeless push EndAuth Retry sleeps once, resubmits without code data, and then succeeds",
    "AUTH-06",
)
def login_push_endauth_retry_then_success(tc: Any) -> dict[str, Any]:
    flow = make_flow("S06R")
    retry_flow = "SYNTHRETRYFLOW-S06R"
    retry_ctx = "SYNTHRETRYCTX-S06R"
    flow.end_auth_responses = [
        {"Retry": True, "FlowToken": retry_flow, "Ctx": retry_ctx},
        {"Success": True, "FlowToken": flow.end_flow, "Ctx": flow.end_ctx},
    ]
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json", "--mfa-method", "push"],
        extra_env=flow_env(tc, flow),
        timeout=20.0,
    )
    label = "AUTH-06 push EndAuth Retry then Success"
    expect_exit(result, 0, label)
    doc = parse_json_document(result.stdout)
    names = auth_cookie_names(doc, tc.is_native)
    assert_cookie_name_list(names, label)
    expected_sequence = (
        FULL_LOGIN_SEQUENCE[:5]
        + [FULL_LOGIN_SEQUENCE[4]]
        + FULL_LOGIN_SEQUENCE[5:]
    )
    actual_sequence = [
        (request.method, request.canonical_origin, request.path)
        for request in result.requests
    ]
    if actual_sequence != expected_sequence:
        raise AssertionError(
            f"{label}: request sequence mismatch: {actual_sequence!r} != {expected_sequence!r}"
        )
    if _begin_auth_methods(result) != ["PhoneAppNotification"]:
        raise AssertionError(f"{label}: BeginAuth did not select push approval")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 2:
        raise AssertionError(f"{label}: expected two EndAuth posts, saw {len(payloads)}")
    for index, payload in enumerate(payloads):
        if "AdditionalAuthData" in payload:
            raise AssertionError(f"{label}: EndAuth #{index + 1} sent AdditionalAuthData")
        if payload.get("AuthMethodId") != "PhoneAppNotification":
            raise AssertionError(f"{label}: EndAuth #{index + 1} selected the wrong proof")
    if result.duration < 0.4:
        raise AssertionError(
            f"{label}: retry completed without a polling sleep ({result.duration:.3f}s)"
        )
    _assert_exact_text(result.stderr, PUSH_BANNER, f"{label} stderr")
    if not tc.cookie_file.is_file():
        raise AssertionError(f"{label}: saved session artifact is missing")
    assert_modes(tc.cookie_file, 0o600)
    metadata, saved = decrypt_artifact(tc, tc.cookie_file)
    if saved.get("cookies") != flow.cookies:
        raise AssertionError(f"{label}: saved cookies mismatch")
    if tc.is_native and metadata.get("purpose") != "session":
        raise AssertionError(f"{label}: native session purpose mismatch")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError(f"{label}: successful login left a pending checkpoint")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: successful login left breaker state")
    _assert_clean_result(result, secrets, label)
    assert_private_config(tc)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": len(result.requests),
        "end_auth_posts": len(payloads),
        "duration_seconds": round(result.duration, 3),
    }


@case(
    "NET02-grades-http-500-single-attempt",
    "grades HTTP 500 is terminal, makes one request, and reports a URL-free remote server error",
    "NET-02",
    "NET-06",
)
def grades_http_500_single_attempt(tc: Any) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N02H"))
    course = 2201
    schema_path = _api_path(course, "grades/")
    body = (
        "password=HTTP500_BODY_SECRET "
        "https://lighthouse.manipal.edu/private?token=HTTP500_URL_SECRET"
    )
    install_routes(
        tc,
        {("GET", schema_path): text_reply(body, status=500)},
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    label = "NET-02 grades HTTP 500"
    raw_doc, message = parse_failure(tc, result, label)
    if message != REMOTE_SERVER_ERROR:
        raise AssertionError(f"{label}: message mismatch: {message!r}")
    assert_failure_payload(
        tc, raw_doc, {"course_id": course, "grades": []}, label
    )
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {REMOTE_SERVER_ERROR}\n",
        f"{label} stderr",
    )
    assert_requests(result, [("GET", schema_path)], label, cookies=cookies)
    for forbidden in (
        "HTTP500_BODY_SECRET",
        "HTTP500_URL_SECRET",
        "https://lighthouse.manipal.edu/private",
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    assert_no_secrets_in_result(result, secrets, label)
    assert_private_config(tc)
    assert_config_private(tc)
    return {"requests": len(result.requests), "message": message}
