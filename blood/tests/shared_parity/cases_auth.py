"""Shared cross-cutting AUTH gaps: TTY/options/recovery/origin scope.

Only gaps not owned by the stable auth/read/role suites are covered here.
The auth and read case modules are never imported; their sandbox, SSO wire
fixture and store helpers are reused through the local support module.
"""
from __future__ import annotations

import json
import signal
import time
from pathlib import Path
from typing import Any, Callable

from .support import (
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    D2L,
    FULL_LOGIN_SEQUENCE,
    OTHER_USER,
    PASSWORD,
    RENEWAL_NOTICE,
    SYNTH_OTP,
    TEST_SECRET,
    TtyAction,
    USER,
    Case,
    Reply,
    Result,
    TargetCase,
    assert_config_private,
    assert_cookie_name_list,
    assert_failure_payload,
    assert_json_doc_equals,
    assert_modes,
    assert_no_secrets_tree,
    assert_requests,
    assert_sequence,
    auth_cookie_names,
    auth_step,
    build_sso_scenario,
    canonical_message,
    case_registry,
    cleared_auth_env,
    decrypt_artifact,
    expect_exit,
    expect_no_stderr,
    find_requests,
    flow_env,
    flow_secrets,
    hold_flock,
    install_routes,
    json_reply,
    make_flow,
    objects_page,
    parse_failure,
    parse_json_document,
    request_json,
    run_grade_list,
    run_scripted_tty,
    run_tty_delayed_hidden_prompt,
    run_tty_with_signal_delay,
    seed_cookies,
    set_auth_step,
    set_auth_username,
    setup_authenticator,
    setup_saved_credentials,
    setup_unattended,
    synthetic_cookies,
    synthetic_secret_map,
    text_reply,
    totp_args,
    write_session_cookies,
)
from auth_parity.cdp_fixture import DEFAULT_WS_PATH, CdpFixture  # noqa: E402

CASES, case = case_registry()

API_LE = "/d2l/api/le/1.93"
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"

CHOOSER_HEADER = (
    "\nChoose a verification method:\n"
    "  1) Text code (SMS or WhatsApp): ***1111 (Microsoft default)\n"
    "  2) Microsoft Authenticator code\n"
    "  3) Microsoft Authenticator approval\n"
    "  4) Voice call to mobile: ***1111\n"
)
CHOOSER_PROMPT = "Enter 1\u20134 [1]: "

BANNER_HEADER = (
    "\n--- Second factor required ---\n"
    "Registered verification methods on your account:\n"
)
BANNER_TEXT_SMS = "  \u2022 Text code (SMS or WhatsApp): ***1111"
BANNER_APP_CODE = "  \u2022 Microsoft Authenticator code"
BANNER_APP_APPROVAL = "  \u2022 Microsoft Authenticator approval"
BANNER_VOICE = "  \u2022 Voice call to mobile: ***1111"

HINT_APP_OTP = "Open Microsoft Authenticator and enter the 6-digit code."
HINT_APP_NOTIFY = "Approve the sign-in request in Microsoft Authenticator."

SMS_CODE_ANNOUNCE = (
    "\nA verification code was just sent to ***1111.\n"
    "Delivery (SMS vs WhatsApp) is chosen by Microsoft; the CLI cannot force a channel.\n"
    "\nCheck the SMS text message on your registered phone.\n"
)
SMS_CODE_COPY = (
    "A verification code was just sent. Enter the code from this message (not an older one):\n"
)
GUIDE_PROMPT = "\nShow the full command guide? [Y/n]: "

NEXT_STEPS = (
    "\nTry next:\n"
    "  lighthouse courses\n"
    "  lighthouse semesters\n"
    "  lighthouse assignments <course>\n"
    "  lighthouse download <course> --dry-run\n"
    "  lighthouse --help\n"
)
COMMAND_GUIDE = (
    "\nCommand guide:\n"
    "  Read only:      courses, semesters, content, grades, announcements,\n"
    "                  calendar, assignments, quizzes, quiz\n"
    "  Local files:    download, sync\n"
    "  Account/setup:  auth status, config courses\n"
    "  Remote change:  submit (uploads a file to Lighthouse)\n"
    "\nUse lighthouse <command> --help for details.\n"
)
NATIVE_NEXT_STEPS = (
    "\nTry next:\n"
    "  lh course list\n"
    "  lh semester list\n"
    "  lh assignment list <course>\n"
    "  lh download <course> --dry-run\n"
    "  lh --help\n"
)
NATIVE_COMMAND_GUIDE = (
    "\nCommand guide:\n"
    "  Read only:      course, semester, content show, grade, announcement,\n"
    "                  calendar, assignment list, quiz\n"
    "  Local files:    download, sync\n"
    "  Account/setup:  auth status, config course\n"
    "  Remote change:  submit (uploads a file to Lighthouse)\n"
    "\nUse lh <command> --help for details.\n"
)
SECRET_BANNER = (
    "Paste the authenticator secret key or otpauth:// URI (input is hidden).\n"
)


def _api_path(course: int | str, suffix: str) -> str:
    return f"{API_LE}/{course}/{suffix.lstrip('/')}"


def _canonical_text(text: str) -> str:
    return canonical_message(text)


def _assert_exact_text(actual: str, expected: str, label: str) -> None:
    if _canonical_text(actual) != _canonical_text(expected):
        raise AssertionError(
            f"{label}: output mismatch: actual={actual!r} expected={expected!r}"
        )


def _assert_redacted_exact_text(actual: str, expected: str, label: str) -> None:
    if _canonical_text(actual) != _canonical_text(expected):
        raise AssertionError(
            f"{label}: output mismatch (actual_chars={len(actual)}, "
            f"expected_chars={len(expected)})"
        )


def _assert_delayed_hidden_prompt(observation: Any, label: str) -> None:
    if not observation.prompt_seen:
        raise AssertionError(f"{label}: hidden prompt was not observed")
    if observation.input_writes != 1:
        raise AssertionError(
            f"{label}: expected exactly one immediate input write, saw {observation.input_writes}"
        )
    if observation.prompt_occurrences != 1:
        raise AssertionError(
            f"{label}: expected one hidden prompt, saw {observation.prompt_occurrences}"
        )
    if observation.echo_disabled_at_prompt is not True:
        raise AssertionError(
            f"{label}: terminal ECHO was not disabled before input "
            f"(echo_disabled={observation.echo_disabled_at_prompt!r})"
        )
    if not observation.delay_started or not observation.delay_completed:
        raise AssertionError(
            f"{label}: delayed terminal transition was not observed "
            f"(started={observation.delay_started}, completed={observation.delay_completed})"
        )
    if not observation.delay_completed_before_prompt:
        raise AssertionError(
            f"{label}: hidden prompt appeared before the delayed terminal transition completed"
        )
    if observation.echo_output_bytes != 0:
        raise AssertionError(
            f"{label}: terminal echo output observed after hidden input "
            f"(bytes={observation.echo_output_bytes})"
        )
    if observation.terminal_restored is not True:
        raise AssertionError(
            f"{label}: terminal mode was not restored after the hidden prompt "
            f"(restored={observation.terminal_restored!r})"
        )


def _assert_clean_result(result: Result, secrets: dict[str, str], label: str) -> None:
    for stream_name, text in (("stdout", result.stdout), ("stderr", result.stderr)):
        for key, value in secrets.items():
            if value and value in text:
                raise AssertionError(f"{label}: {stream_name} leaked secret {key}")
        if "Traceback" in text:
            raise AssertionError(f"{label}: {stream_name} leaked a traceback")


def _assert_saved_session(tc: TargetCase, cookies: dict[str, str], label: str) -> None:
    path = tc.cookie_file
    if not path.is_file():
        raise AssertionError(f"{label}: saved session artifact is missing")
    assert_modes(path, 0o600)
    blob = path.read_bytes()
    for value in cookies.values():
        if value.encode() in blob:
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


def _assert_success_json_login(
    tc: TargetCase,
    result: Result,
    flow: Any,
    label: str,
    *,
    request_count: int = 11,
) -> None:
    expect_exit(result, 0, label)
    doc = parse_json_document(result.stdout)
    names = auth_cookie_names(doc, tc.is_native)
    assert_cookie_name_list(names, label)
    if len(result.requests) != request_count:
        raise AssertionError(
            f"{label}: expected {request_count} requests, saw {len(result.requests)}"
        )
    assert_sequence(result, FULL_LOGIN_SEQUENCE, label)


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
    if message != _canonical_text(expected_message):
        raise AssertionError(
            f"{label}: message mismatch: {message!r} != {expected_message!r}"
        )
    assert_failure_payload(tc, raw_doc, expected_fields, label)
    return raw_doc


def _assert_success_session(tc: TargetCase, result: Result, flow: Any, label: str) -> None:
    expect_exit(result, 0, label)
    _assert_saved_session(tc, flow.cookies, label)


def _assert_json_grades_empty(tc: TargetCase, result: Result, course: int, label: str) -> None:
    assert_json_doc_equals(tc, result, {"course_id": course, "grades": []}, label)


def _end_auth_payloads(result: Result) -> list[dict[str, Any]]:
    return [
        request_json(request)
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == "https://login.microsoftonline.com"
        and request.path == "/common/SAS/EndAuth"
    ]


def _begin_auth_methods(result: Result) -> list[Any]:
    return [
        request_json(request).get("AuthMethodId")
        for request in result.requests
        if request.method == "POST"
        and request.canonical_origin == "https://login.microsoftonline.com"
        and request.path == "/common/SAS/BeginAuth"
    ]


def _automatic_otp(result: Result, label: str) -> str:
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1:
        raise AssertionError(f"{label}: expected exactly one EndAuth payload")
    code = payloads[0].get("AdditionalAuthData")
    if not isinstance(code, str) or not code:
        raise AssertionError(f"{label}: automatic sign-in did not send an OTP")
    from .support import matches_rfc6238_window

    if not matches_rfc6238_window(TEST_SECRET, code, time.time()):
        raise AssertionError(f"{label}: automatic OTP is outside the RFC 6238 window")
    return code


def _grades_scenario(
    flow: Any,
    course: int,
    schema_route: Callable[[Any], Reply],
    values_route: Callable[[Any], Reply],
    *,
    whoami_route: Callable[[Any], Reply] | None = None,
):
    base = build_sso_scenario(flow)
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def handler(request: Any) -> Reply:
        if request.canonical_origin == D2L:
            if request.path == WHOAMI_PATH and whoami_route is not None:
                return whoami_route(request)
            if request.method == "GET" and request.path == schema_path:
                return schema_route(request)
            if request.method == "GET" and request.path == values_path:
                return values_route(request)
        return base(request)

    return handler


def _cdp_entry(name: str, value: str, domain: str = "lighthouse.manipal.edu") -> dict[str, Any]:
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "path": "/",
        "secure": True,
        "httpOnly": True,
    }


def _mixed_scope_entries(tag: str) -> tuple[dict[str, str], list[dict[str, Any]]]:
    base = synthetic_cookies(tag)
    domain = synthetic_cookies(f"D{tag}")
    expected = {
        # host-only wins even when a later domain-scoped entry has the same name
        "d2lSameSiteCanaryA": base["d2lSameSiteCanaryA"],
        # domain-scoped only: last accepted entry wins
        "d2lSameSiteCanaryB": domain["d2lSameSiteCanaryB"],
        # leading dot on the exact host is still the host-only bucket
        "d2lSecureSessionVal": base["d2lSecureSessionVal"],
        # domain-scoped only: later accepted subdomain wins, rejected domain ignored
        "d2lSessionVal": domain["d2lSessionVal"],
    }
    entries = [
        _cdp_entry("d2lSameSiteCanaryA", domain["d2lSameSiteCanaryA"], ".manipal.edu"),
        _cdp_entry("d2lSameSiteCanaryA", base["d2lSameSiteCanaryA"], "lighthouse.manipal.edu"),
        _cdp_entry("d2lSameSiteCanaryA", domain["d2lSameSiteCanaryA"], "sub.manipal.edu"),
        _cdp_entry("d2lSameSiteCanaryB", base["d2lSameSiteCanaryB"], ".manipal.edu"),
        _cdp_entry("d2lSameSiteCanaryB", domain["d2lSameSiteCanaryB"], "manipal.edu"),
        _cdp_entry("d2lSameSiteCanaryB", base["d2lSameSiteCanaryB"], "manipal.edu.evil.test"),
        _cdp_entry("d2lSecureSessionVal", domain["d2lSecureSessionVal"], ".manipal.edu"),
        _cdp_entry("d2lSecureSessionVal", base["d2lSecureSessionVal"], ".lighthouse.manipal.edu"),
        _cdp_entry("d2lSecureSessionVal", domain["d2lSecureSessionVal"], "sub.manipal.edu"),
        _cdp_entry("d2lSessionVal", base["d2lSessionVal"], ".manipal.edu"),
        _cdp_entry("d2lSessionVal", domain["d2lSessionVal"], "sub.manipal.edu"),
        _cdp_entry("d2lSessionVal", base["d2lSessionVal"], "notmanipal.edu"),
        _cdp_entry("d2lUnrelatedCookie", base["d2lSessionVal"]),
        "not-a-dict",
        {"name": 7, "value": base["d2lSessionVal"], "domain": "lighthouse.manipal.edu"},
        {"name": "d2lSessionVal", "value": 9, "domain": "lighthouse.manipal.edu"},
    ]
    return expected, entries


def _assert_cdp_exchange(snapshot: dict[str, Any], label: str) -> None:
    if snapshot["http_hits"] != ["/json/version"]:
        raise AssertionError(f"{label}: CDP discovery endpoint was not queried once")
    if snapshot["ws_hits"] != [DEFAULT_WS_PATH]:
        raise AssertionError(f"{label}: CDP WebSocket endpoint was not queried once")
    if snapshot["upgrade_attempts"] != 1 or snapshot["handshake_ok"] != 1:
        raise AssertionError(f"{label}: CDP WebSocket handshake did not complete")
    requests = snapshot["client_requests"]
    if (
        len(requests) != 1
        or not isinstance(requests[0], dict)
        or requests[0].get("id") != 1
        or requests[0].get("method") != snapshot["expected_method"]
    ):
        raise AssertionError(f"{label}: CDP client request payload mismatch")
    if snapshot["replies_sent"] != 1:
        raise AssertionError(f"{label}: CDP fixture did not send one reply")


def _assert_blocker(tc: TargetCase, category: str) -> None:
    path = tc.breaker_file
    if not path.is_file():
        raise AssertionError("breaker state file is missing")
    assert_modes(path, 0o600)
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or set(doc) != {
        "v", "blocked", "category", "since", "last_attempt"
    }:
        raise AssertionError("breaker state keys mismatch")
    if doc["v"] != 1 or doc["blocked"] is not True or doc["category"] != category:
        raise AssertionError("breaker state values mismatch")


# ---------------------------------------------------------------------------
# AUTH-04 / AUTH-11 / AUTH-06 — TTY prompts, progress, guide, chooser
# ---------------------------------------------------------------------------


@case(
    "AUTH04-login-json-tty-credentials-and-banner",
    "JSON login prompts on stderr, prints the MFA banner and keeps stdout a single document",
    "AUTH-04", "AUTH-11", "AUTH-06",
)
def login_json_tty_credentials_and_banner(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("S04J")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json", "--mfa-method", "app", "--totp", SYNTH_OTP],
        extra_env=cleared_auth_env(tc),
        actions=[
            TtyAction("Username (email): ", f"{flow.username}\n", stream="stderr"),
            TtyAction("Password: ", f"{flow.password}\n", stream="stderr"),
        ],
        timeout=20.0,
    )
    _assert_success_json_login(tc, result, flow, "AUTH-04 JSON TTY login")
    expected_stderr = (
        "Username (email): Password: \n"
        + BANNER_HEADER
        + f"{BANNER_TEXT_SMS}\n"
        + f"{BANNER_APP_CODE} (selected)\n"
        + f"{BANNER_APP_APPROVAL}\n"
        + f"{BANNER_VOICE}\n"
        + f"\n{HINT_APP_OTP}\n"
    )
    _assert_exact_text(result.stderr, expected_stderr, "AUTH-04 JSON TTY stderr")
    if "Enter verification code:" in result.stderr:
        raise AssertionError("AUTH-04 JSON TTY prompted for a pre-provided code")
    if "Username (email):" in result.stdout or "Password:" in result.stdout:
        raise AssertionError("AUTH-04 JSON TTY leaked a prompt onto stdout")
    _assert_clean_result(result, secrets, "AUTH-04 JSON TTY")
    _assert_saved_session(tc, flow.cookies, "AUTH-04 JSON TTY")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("AUTH-04 JSON TTY saved credentials unexpectedly")
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH11-login-human-tty-guide-responses",
    "human TTY login prints progress/next steps and handles guide accept, decline and EOF",
    "AUTH-11", "AUTH-04", "AUTH-06",
)
def login_human_tty_guide_responses(tc: TargetCase) -> dict[str, Any]:
    expected_banner = (
        "\n--- Second factor required ---\n"
        "Registered verification methods on your account:\n"
        f"{BANNER_TEXT_SMS}\n"
        f"{BANNER_APP_CODE} (selected)\n"
        f"{BANNER_APP_APPROVAL}\n"
        f"{BANNER_VOICE}\n"
        f"\n{HINT_APP_OTP}\n"
    )
    expected_prefix = (
        "Username (email): Password accepted. Completing second factor...\n"
        "Login complete. Session saved and verified.\n"
        + (NATIVE_NEXT_STEPS if tc.is_native else NEXT_STEPS)
    )
    scenarios: list[tuple[str, bytes, bool]] = [
        ("S11Y", b"\n", True),
        ("S11N", b"n\n", False),
        ("S11E", b"\x04", False),
    ]
    for tag, response, expect_guide in scenarios:
        flow = make_flow(tag)
        secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
        tc.fixture.reset(build_sso_scenario(flow))
        result = run_scripted_tty(
            tc,
            ["auth", "login", "--mfa-method", "app", "--totp", SYNTH_OTP],
            extra_env=cleared_auth_env(tc),
            actions=[
                TtyAction("Username (email): ", f"{flow.username}\n", stream="stdout"),
                TtyAction("Password: ", f"{flow.password}\n", stream="stderr"),
                TtyAction("Show the full command guide? [Y/n]: ", response, stream="stderr"),
            ],
            timeout=20.0,
        )
        label = f"AUTH-11 human TTY guide {tag}"
        expect_exit(result, 0, label)
        expected_stdout = expected_prefix + (
            "" if not expect_guide else NATIVE_COMMAND_GUIDE if tc.is_native else COMMAND_GUIDE
        )
        _assert_exact_text(result.stdout, expected_stdout, f"{label} stdout")
        expected_stderr = (
            "Password: \n"
            + expected_banner
            + GUIDE_PROMPT
            + ("\n" if response == b"\x04" else "")
        )
        _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
        if "Traceback" in result.stderr or "Traceback" in result.stdout:
            raise AssertionError(f"{label}: traceback leaked")
        if len(result.requests) != 11:
            raise AssertionError(f"{label}: request count mismatch")
        assert_sequence(result, FULL_LOGIN_SEQUENCE, label)
        _assert_clean_result(result, secrets, label)
        _assert_saved_session(tc, flow.cookies, label)
        assert_config_private(tc)
        assert_no_secrets_tree(tc, secrets)
    return {"scenarios": len(scenarios)}


def _chooser_flow(tag: str, default_index: int = 0) -> Any:
    flow = make_flow(tag)
    for index, proof in enumerate(flow.proofs):
        proof["isDefault"] = index == default_index
    return flow


@case(
    "AUTH06-login-human-tty-chooser-invalid-then-push",
    "human MFA chooser retries an invalid choice and completes a codeless push approval",
    "AUTH-06", "AUTH-11",
)
def login_human_tty_chooser_invalid_then_push(tc: TargetCase) -> dict[str, Any]:
    flow = _chooser_flow("S06P", default_index=0)
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login"],
        extra_env=flow_env(tc, flow),
        actions=[
            TtyAction(CHOOSER_PROMPT, "9\n", stream="stderr", occurrence=0),
            TtyAction(CHOOSER_PROMPT, "3\n", stream="stderr", occurrence=1),
            TtyAction("Show the full command guide? [Y/n]: ", "n\n", stream="stderr"),
        ],
        timeout=20.0,
    )
    label = "AUTH-06 chooser invalid then push"
    expect_exit(result, 0, label)
    expected_stdout = (
        "Two-step sign-in: enter email and password first; "
        "then complete the verification method Microsoft selects.\n"
        "You will be asked to pick a verification method.\n"
        "Password accepted. Completing second factor...\n"
        "Login complete. Session saved and verified.\n"
        + (NATIVE_NEXT_STEPS if tc.is_native else NEXT_STEPS)
    )
    _assert_exact_text(result.stdout, expected_stdout, f"{label} stdout")
    expected_stderr = (
        CHOOSER_HEADER
        + CHOOSER_PROMPT
        + "Invalid choice, try again.\n"
        + CHOOSER_PROMPT
        + BANNER_HEADER
        + f"{BANNER_TEXT_SMS}\n"
        + f"{BANNER_APP_CODE}\n"
        + f"{BANNER_APP_APPROVAL} (selected)\n"
        + f"{BANNER_VOICE}\n"
        + f"\n{HINT_APP_NOTIFY}\n"
        + GUIDE_PROMPT
    )
    _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    assert_sequence(result, FULL_LOGIN_SEQUENCE, label)
    if _begin_auth_methods(result) != ["PhoneAppNotification"]:
        raise AssertionError(f"{label}: BeginAuth did not select push approval")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or "AdditionalAuthData" in payloads[0]:
        raise AssertionError(f"{label}: codeless push sent AdditionalAuthData")
    _assert_clean_result(result, secrets, label)
    _assert_saved_session(tc, flow.cookies, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH06-login-human-tty-chooser-default-sms",
    "human MFA chooser blank selects the default SMS proof and prompts for the sent code",
    "AUTH-06", "AUTH-11",
)
def login_human_tty_chooser_default_sms(tc: TargetCase) -> dict[str, Any]:
    flow = _chooser_flow("S06S", default_index=0)
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login"],
        extra_env=flow_env(tc, flow),
        actions=[
            TtyAction(CHOOSER_PROMPT, "\n", stream="stderr", occurrence=0),
            TtyAction("Enter verification code: ", f"{SYNTH_OTP}\n", stream="stderr"),
            TtyAction("Show the full command guide? [Y/n]: ", "n\n", stream="stderr"),
        ],
        timeout=20.0,
    )
    label = "AUTH-06 chooser default SMS"
    expect_exit(result, 0, label)
    expected_stdout = (
        "Two-step sign-in: enter email and password first; "
        "then complete the verification method Microsoft selects.\n"
        "You will be asked to pick a verification method.\n"
        "Password accepted. Completing second factor...\n"
        "Login complete. Session saved and verified.\n"
        + (NATIVE_NEXT_STEPS if tc.is_native else NEXT_STEPS)
    )
    _assert_exact_text(result.stdout, expected_stdout, f"{label} stdout")
    expected_stderr = (
        CHOOSER_HEADER
        + CHOOSER_PROMPT
        + BANNER_HEADER
        + f"{BANNER_TEXT_SMS} (selected)\n"
        + f"{BANNER_APP_CODE}\n"
        + f"{BANNER_APP_APPROVAL}\n"
        + f"{BANNER_VOICE}\n"
        + SMS_CODE_ANNOUNCE
        + SMS_CODE_COPY
        + "Enter verification code: "
        + GUIDE_PROMPT
    )
    _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    assert_sequence(result, FULL_LOGIN_SEQUENCE, label)
    if _begin_auth_methods(result) != ["OneWaySMS"]:
        raise AssertionError(f"{label}: BeginAuth did not select SMS")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError(f"{label}: SMS EndAuth did not submit the entered code")
    _assert_clean_result(result, secrets, label)
    _assert_saved_session(tc, flow.cookies, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH06-login-json-tty-single-proof-choose",
    "explicit choose with one reported proof skips the numbered chooser and prompts for the code",
    "AUTH-06", "AUTH-04", "AUTH-11",
)
def login_json_tty_single_proof_choose(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("S06O")
    flow.proofs = [dict(flow.proofs[1])]  # PhoneAppOTP only
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--json", "--mfa-method", "choose"],
        extra_env=flow_env(tc, flow),
        actions=[
            TtyAction("Enter verification code: ", f"{SYNTH_OTP}\n", stream="stderr"),
        ],
        timeout=20.0,
    )
    label = "AUTH-06 single-proof choose JSON TTY"
    _assert_success_json_login(tc, result, flow, label)
    expected_stderr = (
        BANNER_HEADER
        + f"{BANNER_APP_CODE} (selected)\n"
        + f"\n{HINT_APP_OTP}\n"
        + "Enter verification code: "
    )
    _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    if "Choose a verification method:" in result.stderr:
        raise AssertionError(f"{label}: single proof printed the numbered chooser")
    if _begin_auth_methods(result) != ["PhoneAppOTP"]:
        raise AssertionError(f"{label}: BeginAuth did not select PhoneAppOTP")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError(f"{label}: EndAuth did not submit the prompted code")
    _assert_clean_result(result, secrets, label)
    _assert_saved_session(tc, flow.cookies, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH06-login-human-tty-explicit-totp-stays-auto",
    "human TTY with explicit --totp and no method keeps auto selection without a chooser",
    "AUTH-06", "AUTH-04", "AUTH-11",
)
def login_human_tty_explicit_totp_stays_auto(tc: TargetCase) -> dict[str, Any]:
    flow = _chooser_flow("S06A", default_index=1)  # app code is Microsoft default
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    tc.fixture.reset(build_sso_scenario(flow))
    result = run_scripted_tty(
        tc,
        ["auth", "login", "--totp", SYNTH_OTP],
        extra_env=flow_env(tc, flow),
        actions=[
            TtyAction("Show the full command guide? [Y/n]: ", "n\n", stream="stderr"),
        ],
        timeout=20.0,
    )
    label = "AUTH-06 human explicit totp auto"
    expect_exit(result, 0, label)
    expected_stdout = (
        "Password accepted. Completing second factor...\n"
        "Login complete. Session saved and verified.\n"
        + (NATIVE_NEXT_STEPS if tc.is_native else NEXT_STEPS)
    )
    _assert_exact_text(result.stdout, expected_stdout, f"{label} stdout")
    expected_stderr = (
        BANNER_HEADER
        + f"{BANNER_TEXT_SMS}\n"
        + f"{BANNER_APP_CODE} (selected)\n"
        + f"{BANNER_APP_APPROVAL}\n"
        + f"{BANNER_VOICE}\n"
        + f"\n{HINT_APP_OTP}\n"
        + GUIDE_PROMPT
    )
    _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    if "Choose a verification method:" in result.stderr:
        raise AssertionError(f"{label}: explicit --totp opened the chooser")
    if "Enter verification code:" in result.stderr:
        raise AssertionError(f"{label}: explicit --totp prompted for another code")
    assert_sequence(result, FULL_LOGIN_SEQUENCE, label)
    if _begin_auth_methods(result) != ["PhoneAppOTP"]:
        raise AssertionError(f"{label}: auto did not select the default app proof")
    _assert_clean_result(result, secrets, label)
    _assert_saved_session(tc, flow.cookies, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


def _run_ctrl_c_at_username(
    tc: TargetCase,
    *,
    json_output: bool,
    flow_tag: str,
    label_prefix: str,
    delay_signal_watcher: bool = False,
) -> None:
    reference_json = (
        '{"success": false, "error": "Interrupted by user"}\n'
    )
    native_json = (
        '{"ok":false,"error":{"code":"auth_failed","message":"Interrupted by user"}}\n'
    )
    flow = make_flow(flow_tag)
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    args = ["auth", "login", "--json"] if json_output else ["auth", "login"]
    stream = "stderr" if json_output else "stdout"
    actions = [
        TtyAction(
            "Username (email): ",
            lambda proc: proc.send_signal(signal.SIGINT),
            stream=stream,
        )
    ]
    label = f"{label_prefix} {'json' if json_output else 'human'}"
    if delay_signal_watcher and tc.is_native:
        result, delay_started, delay_completed = run_tty_with_signal_delay(
            tc,
            args,
            extra_env=cleared_auth_env(tc),
            actions=actions,
            timeout=15.0,
        )
    else:
        result = run_scripted_tty(
            tc,
            args,
            extra_env=cleared_auth_env(tc),
            actions=actions,
            timeout=15.0,
        )
    expect_exit(result, 130, label)
    if delay_signal_watcher and tc.is_native and (
        not delay_started or not delay_completed
    ):
        raise AssertionError(
            f"{label}: signal watcher delay did not complete "
            f"(started={delay_started}, completed={delay_completed})"
        )
    if json_output:
        raw_doc, message = parse_failure(tc, result, label, exit_code=130)
        if message != "Interrupted by user":
            raise AssertionError(f"{label}: message mismatch: {message!r}")
        if not tc.is_native and raw_doc != {
            "success": False,
            "error": "Interrupted by user",
        }:
            raise AssertionError(f"{label}: reference JSON shape mismatch: {raw_doc!r}")
        _assert_exact_text(
            result.stderr,
            "Username (email): Error: Interrupted by user\n",
            f"{label} stderr",
        )
        _assert_exact_text(
            result.stdout,
            native_json if tc.is_native else reference_json,
            f"{label} stdout",
        )
    else:
        _assert_exact_text(result.stdout, "Username (email): ", f"{label} stdout")
        _assert_exact_text(result.stderr, "\nInterrupted.\n", f"{label} stderr")
    if result.requests:
        raise AssertionError(f"{label}: interrupted login contacted the network")
    for name in ("cookies.json", "session.json", "credentials.json", "authenticator.json"):
        if (tc.config / name).exists():
            raise AssertionError(f"{label}: interrupted login wrote {name}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)


@case(
    "AUTH11-login-tty-ctrl-c-at-username",
    "Ctrl-C at the username prompt exits 130 with no request for JSON and human output",
    "AUTH-11", "AUTH-04",
)
def login_tty_ctrl_c_at_username(tc: TargetCase) -> dict[str, Any]:
    for json_output in (True, False):
        _run_ctrl_c_at_username(
            tc,
            json_output=json_output,
            flow_tag="S11CJ" if json_output else "S11CH",
            label_prefix="AUTH-11 Ctrl-C",
        )
    return {"scenarios": 2}


@case(
    "AUTH11-login-tty-ctrl-c-before-signal-watcher",
    "Ctrl-C sent at the username prompt stays caught when native signal watcher setup is delayed",
    "AUTH-11", "AUTH-04",
)
def login_tty_ctrl_c_before_signal_watcher(tc: TargetCase) -> dict[str, Any]:
    for json_output in (True, False):
        _run_ctrl_c_at_username(
            tc,
            json_output=json_output,
            flow_tag="S11RJ" if json_output else "S11RH",
            label_prefix="AUTH-11 Ctrl-C watcher-delay",
            delay_signal_watcher=True,
        )
    return {"scenarios": 2}


# ---------------------------------------------------------------------------
# AUTH-14 — hidden TTY secret prompt and EOF
# ---------------------------------------------------------------------------


def _assert_authenticator_configured(tc: TargetCase, label: str) -> None:
    path = tc.config / "authenticator.json"
    if not path.is_file():
        raise AssertionError(f"{label}: authenticator.json was not created")
    assert_modes(path, 0o600)
    metadata, payload = decrypt_artifact(tc, path)
    if tc.is_native and metadata.get("purpose") != "authenticator":
        raise AssertionError(f"{label}: native authenticator purpose mismatch")
    if payload.get("username") != USER:
        raise AssertionError(f"{label}: authenticator username binding mismatch")
    if type(payload.get("last_step")) is not int:
        raise AssertionError(f"{label}: authenticator lacks integer last_step")


@case(
    "AUTH14-totp-setup-hidden-tty-success",
    "totp setup reads the secret from a hidden TTY prompt without echo or requests",
    "AUTH-14", "AUTH-11",
)
def totp_setup_hidden_tty_success(tc: TargetCase) -> dict[str, Any]:
    flow = setup_saved_credentials(tc, tag="S14T")
    secrets = {
        **flow_secrets(flow),
        "secret": TEST_SECRET,
        "passphrase": DEFAULT_PASSPHRASE,
    }
    tc.fixture.reset(lambda _request: text_reply("unexpected request", status=500))
    result = run_scripted_tty(
        tc,
        totp_args(tc, "setup"),
        extra_env=cleared_auth_env(tc),
        actions=[
            TtyAction("Secret: ", f"{TEST_SECRET}\n", stream="stderr"),
        ],
        timeout=15.0,
    )
    label = "AUTH-14 hidden TTY success"
    expect_exit(result, 0, label)
    expected_stderr = SECRET_BANNER + "Secret: \n"
    _assert_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"configured": True}}:
            raise AssertionError(f"{label}: native JSON shape mismatch: {doc!r}")
    elif doc != {"success": True, "configured": True}:
        raise AssertionError(f"{label}: reference JSON shape mismatch: {doc!r}")
    if result.requests:
        raise AssertionError(f"{label}: totp setup contacted the network")
    _assert_clean_result(result, secrets, label)
    _assert_authenticator_configured(tc, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 0}


@case(
    "AUTH14-totp-setup-hidden-tty-eof",
    "EOF at the hidden TTY secret prompt fails cleanly with the empty-secret message",
    "AUTH-14", "AUTH-11",
)
def totp_setup_hidden_tty_eof(tc: TargetCase) -> dict[str, Any]:
    flow = setup_saved_credentials(tc, tag="S14E")
    secrets = {**flow_secrets(flow), "secret": TEST_SECRET}
    tc.fixture.reset(lambda _request: text_reply("unexpected request", status=500))
    result = run_scripted_tty(
        tc,
        totp_args(tc, "setup"),
        extra_env=cleared_auth_env(tc),
        actions=[
            TtyAction("Secret: ", b"\x04", stream="stderr"),
        ],
        timeout=15.0,
    )
    label = "AUTH-14 hidden TTY EOF"
    raw_doc, message = parse_failure(tc, result, label)
    if message != "The authenticator secret is empty.":
        raise AssertionError(f"{label}: message mismatch: {message!r}")
    if not tc.is_native and raw_doc != {
        "success": False,
        "error": "The authenticator secret is empty.",
    }:
        raise AssertionError(f"{label}: reference JSON shape mismatch: {raw_doc!r}")
    assert_failure_payload(
        tc, raw_doc, {} if tc.is_native else {"success": False}, label
    )
    _assert_exact_text(
        result.stderr,
        SECRET_BANNER + "Secret: Error: The authenticator secret is empty.\n",
        f"{label} stderr",
    )
    if result.requests:
        raise AssertionError(f"{label}: totp setup contacted the network")
    if (tc.config / "authenticator.json").exists():
        raise AssertionError(f"{label}: empty secret wrote an authenticator")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 0}


@case(
    "AUTH04-login-hidden-password-delayed-transition",
    "interactive password prompt disables echo before accepting immediate input under a delayed flush transition",
    "AUTH-04", "AUTH-11",
)
def login_hidden_password_delayed_transition(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("S04D")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    tc.fixture.reset(build_sso_scenario(flow))
    label = "AUTH-04 delayed hidden password"
    observation = run_tty_delayed_hidden_prompt(
        tc,
        [
            "auth",
            "login",
            "--user",
            flow.username,
            "--mfa-method",
            "app",
            "--totp",
            SYNTH_OTP,
            "--json",
        ],
        prompt="Password: ",
        response=f"{flow.password}\n",
        extra_env=cleared_auth_env(tc),
        timeout=8.0,
    )
    _assert_delayed_hidden_prompt(observation, label)
    result = observation.result
    _assert_clean_result(result, secrets, label)
    _assert_success_json_login(tc, result, flow, label)
    expected_stderr = (
        "Password: \n"
        + BANNER_HEADER
        + f"{BANNER_TEXT_SMS}\n"
        + f"{BANNER_APP_CODE} (selected)\n"
        + f"{BANNER_APP_APPROVAL}\n"
        + f"{BANNER_VOICE}\n"
        + f"\n{HINT_APP_OTP}\n"
    )
    _assert_redacted_exact_text(result.stderr, expected_stderr, f"{label} stderr")
    _assert_saved_session(tc, flow.cookies, label)
    if (tc.config / "credentials.json").exists():
        raise AssertionError(f"{label}: saved credentials unexpectedly")
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": len(result.requests),
        "echo_disabled_at_prompt": observation.echo_disabled_at_prompt,
        "echo_output_bytes": observation.echo_output_bytes,
        "delay_completed_before_prompt": observation.delay_completed_before_prompt,
        "terminal_restored": observation.terminal_restored,
    }


@case(
    "AUTH14-totp-setup-hidden-tty-delayed-transition",
    "totp setup secret prompt disables echo before accepting immediate input under a delayed flush transition",
    "AUTH-14", "AUTH-11",
)
def totp_setup_hidden_tty_delayed_transition(tc: TargetCase) -> dict[str, Any]:
    flow = setup_saved_credentials(tc, tag="S14D")
    secrets = {
        **flow_secrets(flow),
        "secret": TEST_SECRET,
        "passphrase": DEFAULT_PASSPHRASE,
    }
    tc.fixture.reset(lambda _request: text_reply("unexpected request", status=500))
    label = "AUTH-14 delayed hidden secret"
    observation = run_tty_delayed_hidden_prompt(
        tc,
        totp_args(tc, "setup"),
        prompt="Secret: ",
        response=f"{TEST_SECRET}\n",
        extra_env=cleared_auth_env(tc),
        timeout=8.0,
    )
    _assert_delayed_hidden_prompt(observation, label)
    result = observation.result
    expect_exit(result, 0, label)
    _assert_clean_result(result, secrets, label)
    _assert_redacted_exact_text(
        result.stderr, SECRET_BANNER + "Secret: \n", f"{label} stderr"
    )
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"configured": True}}:
            raise AssertionError(f"{label}: native JSON shape mismatch")
    elif doc != {"success": True, "configured": True}:
        raise AssertionError(f"{label}: reference JSON shape mismatch")
    if result.requests:
        raise AssertionError(f"{label}: totp setup contacted the network")
    _assert_authenticator_configured(tc, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {
        "requests": 0,
        "echo_disabled_at_prompt": observation.echo_disabled_at_prompt,
        "echo_output_bytes": observation.echo_output_bytes,
        "delay_completed_before_prompt": observation.delay_completed_before_prompt,
        "terminal_restored": observation.terminal_restored,
    }


# ---------------------------------------------------------------------------
# AUTH-21 — cookie reuse, same-cookie sign-in, invalid newer cookies
# ---------------------------------------------------------------------------


@case(
    "AUTH21-read-reuses-newer-valid-cookies",
    "expired read reuses newer valid sealed cookies without sign-in or notice",
    "AUTH-21", "AUTH-24", "AUTH-25",
)
def read_reuses_newer_valid_cookies(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="S21A")
    flow_new = make_flow("S21B")
    course = 2101
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(request: Any) -> Reply:
        if request.cookies == flow_old.cookies:
            write_session_cookies(tc, flow_new.cookies)
            return json_reply({"Message": "expired"}, status=401)
        if request.cookies == flow_new.cookies:
            return json_reply([])
        return text_reply("unexpected schema cookies", status=500)

    def values_route(request: Any) -> Reply:
        if request.cookies == flow_new.cookies:
            return json_reply(objects_page([]))
        return text_reply("unexpected values cookies", status=500)

    tc.fixture.reset(
        _grades_scenario(flow_new, course, schema_route, values_route)
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=30.0)
    label = "AUTH-21 cookie reuse"
    _assert_json_grades_empty(tc, result, course, label)
    expect_no_stderr(result, label)
    if RENEWAL_NOTICE in result.stderr:
        raise AssertionError(f"{label}: reuse announced a sign-in")
    assert_sequence(
        result,
        [
            ("GET", D2L, schema_path),
            ("GET", D2L, WHOAMI_PATH),
            ("GET", D2L, schema_path),
            ("GET", D2L, values_path),
        ],
        label,
    )
    if result.requests[0].cookies != flow_old.cookies:
        raise AssertionError(f"{label}: first request did not carry observed cookies")
    if result.requests[1].cookies != flow_new.cookies:
        raise AssertionError(f"{label}: reuse probe did not validate newer cookies")
    if result.requests[2].cookies != flow_new.cookies or result.requests[3].cookies != flow_new.cookies:
        raise AssertionError(f"{label}: replayed requests did not use reused cookies")
    if auth_step(tc) != 0:
        raise AssertionError(f"{label}: reuse consumed an authenticator step")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: reuse left breaker state")
    _assert_saved_session(tc, flow_new.cookies, label)
    secrets = {
        **flow_secrets(flow_old),
        **flow_secrets(flow_new),
        "passphrase": DEFAULT_PASSPHRASE,
    }
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 4}


@case(
    "AUTH21-read-same-cookies-signs-in-once",
    "expired read with unchanged cookies signs in once with the stored authenticator and replays",
    "AUTH-21", "AUTH-24",
)
def read_same_cookies_signs_in_once(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="S21C")
    flow_new = make_flow("S21D")
    course = 2102
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(request: Any) -> Reply:
        if request.cookies == flow_old.cookies:
            return json_reply({"Message": "expired"}, status=401)
        if request.cookies == flow_new.cookies:
            return json_reply([])
        return text_reply("unexpected schema cookies", status=500)

    def values_route(request: Any) -> Reply:
        if request.cookies == flow_new.cookies:
            return json_reply(objects_page([]))
        return text_reply("unexpected values cookies", status=500)

    tc.fixture.reset(
        _grades_scenario(flow_new, course, schema_route, values_route)
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=30.0)
    label = "AUTH-21 same-cookie renewal"
    _assert_json_grades_empty(tc, result, course, label)
    _assert_exact_text(result.stderr, RENEWAL_NOTICE + "\n", f"{label} stderr")
    assert_sequence(
        result,
        [
            ("GET", D2L, schema_path),
            *FULL_LOGIN_SEQUENCE,
            ("GET", D2L, schema_path),
            ("GET", D2L, values_path),
        ],
        label,
    )
    if result.requests[0].cookies != flow_old.cookies:
        raise AssertionError(f"{label}: initial request did not use expired cookies")
    whoami = find_requests(result, "GET", WHOAMI_PATH, origin=D2L)
    if len(whoami) != 1 or whoami[0].cookies != flow_new.cookies:
        raise AssertionError(f"{label}: validation probe did not use new cookies")
    if result.requests[-2].cookies != flow_new.cookies or result.requests[-1].cookies != flow_new.cookies:
        raise AssertionError(f"{label}: replay did not use renewed cookies")
    code = _automatic_otp(result, label)
    if auth_step(tc) == 0:
        raise AssertionError(f"{label}: renewal did not advance the authenticator step")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: successful renewal left breaker state")
    _assert_saved_session(tc, flow_new.cookies, label)
    secrets = {
        **flow_secrets(flow_old),
        **flow_secrets(flow_new),
        "otp": code,
    }
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH21-read-invalid-newer-cookies-fall-through",
    "invalid newer cookies fail reuse and fall through to one stored-authenticator sign-in",
    "AUTH-21", "AUTH-24",
)
def read_invalid_newer_cookies_fall_through(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="S21E")
    flow_new = make_flow("S21F")
    bad_cookies = synthetic_cookies("S21BAD")
    course = 2103
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(request: Any) -> Reply:
        if request.cookies == flow_old.cookies:
            write_session_cookies(tc, bad_cookies)
            return json_reply({"Message": "expired"}, status=401)
        if request.cookies == flow_new.cookies:
            return json_reply([])
        return text_reply("unexpected schema cookies", status=500)

    def values_route(request: Any) -> Reply:
        if request.cookies == flow_new.cookies:
            return json_reply(objects_page([]))
        return text_reply("unexpected values cookies", status=500)

    tc.fixture.reset(
        _grades_scenario(flow_new, course, schema_route, values_route)
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=30.0)
    label = "AUTH-21 invalid newer cookies"
    _assert_json_grades_empty(tc, result, course, label)
    _assert_exact_text(result.stderr, RENEWAL_NOTICE + "\n", f"{label} stderr")
    assert_sequence(
        result,
        [
            ("GET", D2L, schema_path),
            ("GET", D2L, WHOAMI_PATH),
            *FULL_LOGIN_SEQUENCE,
            ("GET", D2L, schema_path),
            ("GET", D2L, values_path),
        ],
        label,
    )
    if result.requests[0].cookies != flow_old.cookies:
        raise AssertionError(f"{label}: initial request did not use observed cookies")
    if result.requests[1].cookies != bad_cookies:
        raise AssertionError(f"{label}: reuse probe did not check the newer cookies")
    if result.requests[-2].cookies != flow_new.cookies or result.requests[-1].cookies != flow_new.cookies:
        raise AssertionError(f"{label}: replay did not use signed-in cookies")
    code = _automatic_otp(result, label)
    if auth_step(tc) == 0:
        raise AssertionError(f"{label}: fall-through sign-in did not advance the step")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: successful sign-in left breaker state")
    _assert_saved_session(tc, flow_new.cookies, label)
    secrets = {
        **flow_secrets(flow_old),
        **flow_secrets(flow_new),
        **synthetic_secret_map(bad_cookies),
        "otp": code,
    }
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


# ---------------------------------------------------------------------------
# AUTH-23 — bounded lock wait
# ---------------------------------------------------------------------------


@case(
    "AUTH23-read-busy-renewal-lock",
    "a held renewal lock waits the bounded timeout then reports the busy category without network",
    "AUTH-23", "AUTH-21", "AUTH-24",
)
def read_busy_renewal_lock(tc: TargetCase) -> dict[str, Any]:
    flow = setup_unattended(tc, tag="S23A")
    old_step = auth_step(tc)
    tc.cookie_file.unlink()
    course = 2301
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(objects_page([])),
        },
    )
    expected = (
        "Session expired; automatic sign-in failed (busy). "
        "Run: lighthouse auth login"
    )
    with hold_flock(tc.lock_file):
        result = run_grade_list(tc, str(course), json_output=True, timeout=200.0)
    label = "AUTH-23 busy lock"
    _assert_failure(tc, result, {"course_id": course, "grades": []}, expected, label)
    _assert_exact_text(
        result.stderr, f"Error: {expected}\n", f"{label} stderr"
    )
    if result.duration < 100.0:
        raise AssertionError(
            f"{label}: bounded wait returned too early ({result.duration:.1f}s)"
        )
    if result.requests:
        raise AssertionError(f"{label}: busy lock contacted the network")
    if RENEWAL_NOTICE in result.stderr or "Refreshing from browser" in result.stderr:
        raise AssertionError(f"{label}: busy lock announced a sign-in or browser refresh")
    if tc.cookie_file.exists():
        raise AssertionError(f"{label}: busy lock saved cookies")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: busy lock recorded breaker state")
    if auth_step(tc) != old_step:
        raise AssertionError(f"{label}: busy lock advanced the authenticator step")
    secrets = {**flow_secrets(flow), "passphrase": DEFAULT_PASSPHRASE}
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 0, "waited_seconds": round(result.duration, 1)}


# ---------------------------------------------------------------------------
# AUTH-24 / AUTH-25 — read recovery, origin binding, mixed-scope CDP cookies
# ---------------------------------------------------------------------------


@case(
    "AUTH24-read-missing-cookies-mismatched-authenticator-no-browser",
    "missing cookies with a mismatched stored authenticator fail before any request or browser refresh",
    "AUTH-24", "AUTH-21", "AUTH-23",
)
def read_missing_cookies_mismatch_no_browser(tc: TargetCase) -> dict[str, Any]:
    setup_saved_credentials(tc, tag="S24M")
    setup_authenticator(tc)
    set_auth_username(tc, OTHER_USER)
    old_step = auth_step(tc)
    tc.cookie_file.unlink()
    course = 2401
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(objects_page([])),
        },
    )
    expected, entries = _mixed_scope_entries("S24M")
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = run_grade_list(
            tc,
            str(course),
            json_output=True,
            extra_env={tc.env_name("CDP_PORT"): str(cdp.port)},
            timeout=30.0,
        )
        snapshot = cdp.snapshot()
    label = "AUTH-24 missing cookies mismatch"
    _assert_failure(
        tc,
        result,
        {"course_id": course, "grades": []},
        "Session expired. Run: lighthouse auth login",
        label,
    )
    _assert_exact_text(
        result.stderr,
        "Error: Session expired. Run: lighthouse auth login\n",
        f"{label} stderr",
    )
    if result.requests:
        raise AssertionError(f"{label}: missing-cookie path contacted the network")
    if snapshot["http_hits"] or snapshot["ws_hits"]:
        raise AssertionError(f"{label}: missing-cookie path opened the browser refresh")
    if "Refreshing from browser" in result.stderr:
        raise AssertionError(f"{label}: missing-cookie path announced a browser refresh")
    if auth_step(tc) != old_step:
        raise AssertionError(f"{label}: mismatch attempt consumed an authenticator step")
    if tc.cookie_file.exists():
        raise AssertionError(f"{label}: mismatch attempt saved cookies")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: mismatch attempt recorded breaker state")
    _assert_clean_result(result, {**synthetic_secret_map(expected)}, label)
    assert_config_private(tc)
    return {"requests": 0}


@case(
    "AUTH25-read-expiry-mismatch-cdp-mixed-scope",
    "expired read with mismatched authenticator refreshes via CDP using host-only-precedence cookies",
    "AUTH-25", "AUTH-24", "AUTH-21",
)
def read_expiry_mismatch_cdp_mixed_scope(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_saved_credentials(tc, tag="S25A")
    setup_authenticator(tc)
    set_auth_username(tc, OTHER_USER)
    old_step = auth_step(tc)
    course = 2501
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    expected, entries = _mixed_scope_entries("S25E")
    secrets = {
        **flow_secrets(flow_old),
        **synthetic_secret_map(expected),
        "passphrase": DEFAULT_PASSPHRASE,
    }

    def schema_route(request: Any) -> Reply:
        if request.cookies == flow_old.cookies:
            return json_reply({"Message": "expired"}, status=401)
        if request.cookies == expected:
            return json_reply([])
        return text_reply("unexpected schema cookies", status=500)

    def values_route(request: Any) -> Reply:
        if request.cookies == expected:
            return json_reply(objects_page([]))
        return text_reply("unexpected values cookies", status=500)

    install_routes(
        tc,
        {
            ("GET", schema_path): schema_route,
            ("GET", values_path): values_route,
        },
    )
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = run_grade_list(
            tc,
            str(course),
            json_output=True,
            extra_env={tc.env_name("CDP_PORT"): str(cdp.port)},
            timeout=30.0,
        )
        snapshot = cdp.snapshot()
    label = "AUTH-25 mixed-scope CDP recovery"
    _assert_json_grades_empty(tc, result, course, label)
    _assert_exact_text(
        result.stderr,
        "Session expired. Refreshing from browser...\n",
        f"{label} stderr",
    )
    assert_requests(
        result,
        [
            ("GET", schema_path),
            ("GET", schema_path),
            ("GET", values_path),
        ],
        label,
        cookies=flow_old.cookies,
        # assertion below re-checks per-request cookies, since they change
    ) if False else None
    actual = [(req.method, req.path, req.canonical_origin) for req in result.requests]
    if actual != [
        ("GET", schema_path, D2L),
        ("GET", schema_path, D2L),
        ("GET", values_path, D2L),
    ]:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r}")
    if [req.cookies for req in result.requests] != [
        flow_old.cookies,
        expected,
        expected,
    ]:
        raise AssertionError(f"{label}: request cookies did not follow the refreshed scope")
    if any(req.path == WHOAMI_PATH for req in result.requests):
        raise AssertionError(f"{label}: read browser recovery unexpectedly verified whoami")
    _assert_cdp_exchange(snapshot, label)
    if auth_step(tc) != old_step:
        raise AssertionError(f"{label}: mismatched renewal consumed an authenticator step")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: mismatched renewal wrote breaker state")
    _assert_saved_session(tc, expected, label)
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 3, "cdp_requests": 1}


@case(
    "AUTH24-read-failed-renewal-skips-browser",
    "a failed stored renewal on a read reports its category and never prints a browser refresh",
    "AUTH-24", "AUTH-21", "AUTH-23",
)
def read_failed_renewal_skips_browser(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="S24F")
    old_step = auth_step(tc)
    flow_new = make_flow(
        "S24G",
        post_password="error",  # pragma: allowlist secret
        error_code=50126,
        error_text="upstream rejected SYNTHSHARED-241",
    )
    course = 2403
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(request: Any) -> Reply:
        if request.cookies == flow_old.cookies:
            return json_reply({"Message": "expired"}, status=401)
        return text_reply("unexpected schema cookies", status=500)

    def values_route(_request: Any) -> Reply:
        return text_reply("values should not be reached", status=500)

    tc.fixture.reset(
        _grades_scenario(flow_new, course, schema_route, values_route)
    )
    result = run_grade_list(
        tc,
        str(course),
        json_output=True,
        extra_env={tc.env_name("CDP_PORT"): "9"},
        timeout=30.0,
    )
    label = "AUTH-24 failed renewal"
    expected = (
        "Session expired; automatic sign-in failed (credentials_rejected). "
        "Run: lighthouse auth login"
    )
    _assert_failure(tc, result, {"course_id": course, "grades": []}, expected, label)
    _assert_exact_text(
        result.stderr,
        f"{RENEWAL_NOTICE}\nError: {expected}\n",
        f"{label} stderr",
    )
    if "Refreshing from browser" in result.stderr:
        raise AssertionError(f"{label}: failed renewal fell back to the browser")
    assert_sequence(
        result,
        [
            ("GET", D2L, schema_path),
            *FULL_LOGIN_SEQUENCE[:3],
        ],
        label,
    )
    if auth_step(tc) != old_step:
        raise AssertionError(f"{label}: rejected password consumed an authenticator step")
    if tc.cookie_file.exists() is False:
        raise AssertionError(f"{label}: expired session artifact disappeared")
    _assert_saved_session(tc, flow_old.cookies, label)
    _assert_blocker(tc, "credentials_rejected")
    secrets = {
        **flow_secrets(flow_old),
        **flow_secrets(flow_new),
        "passphrase": DEFAULT_PASSPHRASE,
    }
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 4}


@case(
    "AUTH24-read-second-expiry-is-final",
    "a read that expires again after one successful renewal fails without a second sign-in",
    "AUTH-24", "AUTH-21",
)
def read_second_expiry_is_final(tc: TargetCase) -> dict[str, Any]:
    flow_old = setup_unattended(tc, tag="S24S")
    flow_new = make_flow("S24T")
    course = 2402
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(_request: Any) -> Reply:
        return json_reply({"Message": "expired"}, status=401)

    def values_route(_request: Any) -> Reply:
        return text_reply("values should not be reached", status=500)

    tc.fixture.reset(
        _grades_scenario(flow_new, course, schema_route, values_route)
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=30.0)
    label = "AUTH-24 second expiry"
    _assert_failure(
        tc,
        result,
        {"course_id": course, "grades": []},
        "Session expired. Run: lighthouse auth login",
        label,
    )
    _assert_exact_text(
        result.stderr,
        f"{RENEWAL_NOTICE}\nError: Session expired. Run: lighthouse auth login\n",
        f"{label} stderr",
    )
    assert_sequence(
        result,
        [
            ("GET", D2L, schema_path),
            *FULL_LOGIN_SEQUENCE,
            ("GET", D2L, schema_path),
        ],
        label,
    )
    code = _automatic_otp(result, label)
    if auth_step(tc) == 0:
        raise AssertionError(f"{label}: renewal did not advance the authenticator step")
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: successful renewal left breaker state")
    _assert_saved_session(tc, flow_new.cookies, label)
    secrets = {**flow_secrets(flow_old), **flow_secrets(flow_new), "otp": code}
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": len(result.requests)}


@case(
    "AUTH25-read-same-origin-pagination",
    "read pagination follows same-origin absolute HTTPS links (port stripped, query kept) and query-only links",
    "AUTH-25", "NET-01", "NET-03",
)
def read_same_origin_pagination(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("S25P"))
    course = 2502
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    schema = [
        {"Id": 31, "Name": "Page One", "Weight": "1%", "GradeType": "Numeric", "MaxPoints": 10},
        {"Id": 32, "Name": "Page Two", "Weight": "2%", "GradeType": "Numeric", "MaxPoints": 20},
        {"Id": 33, "Name": "Page Three", "Weight": "3%", "GradeType": "Numeric", "MaxPoints": 30},
    ]
    absolute_next = (
        f"HTTPS://LIGHTHOUSE.MANIPAL.EDU:443{values_path}?page=2&marker=keep"
    )

    def values_route(request: Any) -> Reply:
        if request.query == "":
            return json_reply(
                objects_page(
                    [{"GradeObjectIdentifier": 31, "PointsNumerator": 1, "PointsDenominator": 10}],
                    next_url=absolute_next,
                )
            )
        if request.query == "page=2&marker=keep":
            return json_reply(
                objects_page(
                    [{"GradeObjectIdentifier": 32, "PointsNumerator": 2, "PointsDenominator": 20}],
                    next_url="?page=3&marker=second",
                )
            )
        if request.query == "page=3&marker=second":
            return json_reply(
                objects_page(
                    [{"GradeObjectIdentifier": 33, "PointsNumerator": 3, "PointsDenominator": 30}]
                )
            )
        return text_reply("unexpected pagination query", status=500)

    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply(schema),
            ("GET", values_path): values_route,
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=30.0)
    label = "AUTH-25 same-origin pagination"
    expect_no_stderr(result, label)
    expected = {
        "course_id": course,
        "grades": [
            {"name": "Page One", "weight": "1%", "grade": "1/10", "type": "Numeric"},
            {"name": "Page Two", "weight": "2%", "grade": "2/20", "type": "Numeric"},
            {"name": "Page Three", "weight": "3%", "grade": "3/30", "type": "Numeric"},
        ],
    }
    assert_json_doc_equals(tc, result, expected, label)
    assert_requests(
        result,
        [
            ("GET", schema_path),
            ("GET", values_path),
            ("GET", values_path + "?page=2&marker=keep"),
            ("GET", values_path + "?page=3&marker=second"),
        ],
        label,
        cookies=cookies,
    )
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 4}


__all__ = ["CASES"]
