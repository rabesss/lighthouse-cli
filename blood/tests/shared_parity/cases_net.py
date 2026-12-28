"""Shared cross-cutting NET gaps: transport, retries, pagination and TLS.

Only black-box failure shapes not owned by the stable read/role/download
suites are covered here.  The read and auth case modules are never imported;
their sandbox, fixture routes and CLI adapters are reused through support.
"""
from __future__ import annotations

import contextlib
import datetime as _datetime
import http.server
import ipaddress
import json
import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Callable

from auth_parity.cdp_fixture import DEFAULT_WS_PATH, CdpFixture

from .support import (
    D2L,
    DEFAULT_PASSPHRASE,
    ENROLLMENTS_PATH,
    Reply,
    Result,
    TargetCase,
    assert_config_private,
    assert_failure_payload,
    assert_json_doc_equals,
    assert_modes,
    assert_no_secrets_tree,
    assert_requests,
    assert_sequence,
    canonical_message,
    case_registry,
    decrypt_artifact,
    enrollment,
    enrollment_page,
    expect_no_stderr,
    install_routes,
    json_reply,
    objects_page,
    parse_failure,
    run_course_list,
    run_grade_list,
    seed_cookies,
    synthetic_cookies,
    synthetic_secret_map,
    text_reply,
)

CASES, case = case_registry()

API_LE = "/d2l/api/le/1.93"
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"

NETWORK_ERROR = "Network error. Check your connection and try again."
RATE_LIMITED = "Rate limited (HTTP 429)."
BAD_REQUEST = "Bad Request (HTTP 400)."
UNEXPECTED_REDIRECT = "The server returned an unexpected redirect."
SESSION_EXPIRED = "Session expired. Run: lighthouse auth login"
REFRESH_LINE = "Session expired. Refreshing from browser..."


def _api_path(course: int | str, suffix: str) -> str:
    return f"{API_LE}/{course}/{suffix.lstrip('/')}"


def _assert_exact_text(actual: str, expected: str, label: str) -> None:
    if canonical_message(actual) != canonical_message(expected):
        raise AssertionError(
            f"{label}: output mismatch: actual={actual!r} expected={expected!r}"
        )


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


def _assert_clean_result(result: Result, secrets: dict[str, str], label: str) -> None:
    for stream_name, text in (("stdout", result.stdout), ("stderr", result.stderr)):
        for key, value in secrets.items():
            if value and value in text:
                raise AssertionError(f"{label}: {stream_name} leaked secret {key}")
        if "Traceback" in text:
            raise AssertionError(f"{label}: {stream_name} leaked a traceback")


def _assert_saved_cookies(tc: TargetCase, cookies: dict[str, str], label: str) -> None:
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


def _cdp_entry(name: str, value: str, domain: str = "lighthouse.manipal.edu") -> dict[str, Any]:
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "path": "/",
        "secure": True,
        "httpOnly": True,
    }


def _reserve_dead_port() -> tuple[socket.socket, int]:
    """Hold a bound, non-listening loopback socket so connects fail fast."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    return sock, int(sock.getsockname()[1])


# ---------------------------------------------------------------------------
# NET-01 / NET-03 — origin validation, redirects and pagination
# ---------------------------------------------------------------------------


@case(
    "NET01-grades-untrusted-next-rejected",
    "an untrusted pagination Next link fails closed with a URL-free network message",
    "NET-01", "NET-03",
)
def grades_untrusted_next_rejected(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N01N"))
    course = 2101
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    untrusted = "https://evil.example/steal?secret=EVIL_NEXT_SECRET"
    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(objects_page([], next_url=untrusted)),
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    label = "NET-01 untrusted Next"
    _assert_failure(
        tc, result, {"course_id": course, "grades": []}, NETWORK_ERROR, label
    )
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {NETWORK_ERROR}\n",
        f"{label} stderr",
    )
    assert_requests(
        result,
        [("GET", schema_path), ("GET", values_path)],
        label,
        cookies=cookies,
    )
    for forbidden in ("evil.example", "EVIL_NEXT_SECRET", "steal"):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 2}


@case(
    "NET01-grades-login-redirect-dead-cdp",
    "login redirects on a read expire the session and a dead CDP port cannot recover it",
    "NET-01", "AUTH-24", "AUTH-25",
)
def grades_login_redirect_dead_cdp(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N01L"))
    course = 2102
    schema_path = _api_path(course, "grades/")
    locations = (
        "/d2l/login",
        "/login",
        "https://lighthouse.manipal.edu/d2l/lp/auth/oauth2/login.d2l",
    )
    sock, dead_port = _reserve_dead_port()
    try:
        for index, location in enumerate(locations):
            install_routes(
                tc,
                {
                    ("GET", schema_path): Reply(
                        status=302, headers={"Location": location}
                    )
                },
            )
            result = run_grade_list(
                tc,
                str(course),
                json_output=True,
                extra_env={tc.env_name("CDP_PORT"): str(dead_port)},
                timeout=20.0,
            )
            label = f"NET-01 login redirect {location}"
            _assert_failure(
                tc, result, {"course_id": course, "grades": []}, SESSION_EXPIRED, label
            )
            _assert_exact_text(
                result.stderr,
                f"{REFRESH_LINE}\nError: {SESSION_EXPIRED}\n",
                f"{label} stderr",
            )
            assert_requests(result, [("GET", schema_path)], label, cookies=cookies)
            assert_sequence(result, [("GET", D2L, schema_path)], label)
            _assert_clean_result(result, secrets, label)
            _assert_saved_cookies(tc, cookies, label)
            if tc.breaker_file.exists():
                raise AssertionError(f"{label}: failed browser refresh wrote breaker state")
    finally:
        sock.close()
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"locations": len(locations)}


@case(
    "NET01-grades-unexpected-redirect",
    "a non-login redirect on a read fails with the fixed unexpected-redirect message",
    "NET-01", "NET-06",
)
def grades_unexpected_redirect(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N01R"))
    course = 2103
    schema_path = _api_path(course, "grades/")
    install_routes(
        tc,
        {
            ("GET", schema_path): Reply(
                status=302,
                headers={"Location": "https://evil.example/x?secret=REDIRECT_SECRET"},
            )
        },
    )
    sock, dead_port = _reserve_dead_port()
    try:
        result = run_grade_list(
            tc,
            str(course),
            json_output=True,
            extra_env={tc.env_name("CDP_PORT"): str(dead_port)},
            timeout=20.0,
        )
    finally:
        sock.close()
    label = "NET-01 unexpected redirect"
    _assert_failure(
        tc, result, {"course_id": course, "grades": []}, UNEXPECTED_REDIRECT, label
    )
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {UNEXPECTED_REDIRECT}\n",
        f"{label} stderr",
    )
    if REFRESH_LINE in result.stderr:
        raise AssertionError(f"{label}: non-login redirect attempted a browser refresh")
    assert_requests(result, [("GET", schema_path)], label, cookies=cookies)
    for forbidden in ("evil.example", "REDIRECT_SECRET", "Refreshing from browser"):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output contained {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 1}


@case(
    "NET01-grades-403-whoami-signed-out-recovers",
    "a read 403 with a signed-out whoami probe refreshes once and replays exactly once",
    "NET-01", "AUTH-24", "AUTH-25",
)
def grades_403_signed_out_recovers(tc: TargetCase) -> dict[str, Any]:
    old_cookies, old_secrets = seed_cookies(tc, synthetic_cookies("N01OLD"))
    new_cookies = synthetic_cookies("N01NEW")
    secrets = {
        **old_secrets,
        **synthetic_secret_map(new_cookies),
        "passphrase": DEFAULT_PASSPHRASE,
    }
    course = 2104
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")

    def schema_route(request: Any) -> Reply:
        if request.cookies == old_cookies:
            return text_reply("forbidden", status=403)
        if request.cookies == new_cookies:
            return json_reply([])
        return text_reply("unexpected schema cookies", status=500)

    def values_route(request: Any) -> Reply:
        if request.cookies == new_cookies:
            return json_reply(objects_page([]))
        return text_reply("unexpected values cookies", status=500)

    def whoami_route(_request: Any) -> Reply:
        return json_reply({"Message": "signed out"}, status=403)

    install_routes(
        tc,
        {
            ("GET", schema_path): schema_route,
            ("GET", values_path): values_route,
            ("GET", WHOAMI_PATH): whoami_route,
        },
    )
    entries = [_cdp_entry(name, value) for name, value in new_cookies.items()]
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = run_grade_list(
            tc,
            str(course),
            json_output=True,
            extra_env={tc.env_name("CDP_PORT"): str(cdp.port)},
            timeout=30.0,
        )
        snapshot = cdp.snapshot()
    label = "NET-01 403 signed-out recovery"
    assert_json_doc_equals(
        tc, result, {"course_id": course, "grades": []}, label
    )
    _assert_exact_text(result.stderr, f"{REFRESH_LINE}\n", f"{label} stderr")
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
    if [req.cookies for req in result.requests] != [
        old_cookies,
        old_cookies,
        new_cookies,
        new_cookies,
    ]:
        raise AssertionError(f"{label}: request cookies did not follow the refreshed session")
    if result.requests[1].query != "":
        raise AssertionError(f"{label}: whoami probe carried an unexpected query")
    _assert_cdp_exchange(snapshot, label)
    _assert_saved_cookies(tc, new_cookies, label)
    if tc.breaker_file.exists():
        raise AssertionError(f"{label}: browser refresh left breaker state")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    assert_no_secrets_tree(tc, secrets)
    return {"requests": 4, "cdp_requests": 1}


@case(
    "NET03-grades-pagination-cycle",
    "a self-referential pagination Next link is rejected as a URL-free network error",
    "NET-03", "NET-01",
)
def grades_pagination_cycle(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N03C"))
    course = 2105
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    loop_url = f"{D2L}{values_path}"
    install_routes(
        tc,
        {
            ("GET", schema_path): json_reply([]),
            ("GET", values_path): json_reply(
                objects_page(
                    [
                        {
                            "GradeObjectIdentifier": 1,
                            "PointsNumerator": 1,
                            "PointsDenominator": 2,
                        }
                    ],
                    next_url=loop_url,
                )
            ),
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    label = "NET-03 pagination cycle"
    _assert_failure(
        tc, result, {"course_id": course, "grades": []}, NETWORK_ERROR, label
    )
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {NETWORK_ERROR}\n",
        f"{label} stderr",
    )
    assert_requests(
        result,
        [("GET", schema_path), ("GET", values_path)],
        label,
        cookies=cookies,
    )
    if loop_url in result.stdout or loop_url in result.stderr:
        raise AssertionError(f"{label}: output echoed the pagination URL")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 2}


# ---------------------------------------------------------------------------
# NET-02 — bounded retries and Retry-After handling
# ---------------------------------------------------------------------------


@case(
    "NET02-grades-429-retry-after-fallback",
    "grades GET retries 429 with invalid Retry-After fallback then honors Retry-After: 0",
    "NET-02",
)
def grades_429_retry_after_fallback(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N02A"))
    course = 2201
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    schema = [
        {
            "Id": 51,
            "Name": "Retried",
            "Weight": "100%",
            "GradeType": "Numeric",
            "MaxPoints": 10,
        }
    ]
    counts = {"schema": 0}

    def schema_route(_request: Any) -> Reply:
        counts["schema"] += 1
        if counts["schema"] == 1:
            return Reply(
                status=429,
                headers={
                    "Retry-After": "not-a-number",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=json.dumps({"Message": "slow down RATE_LIMIT_BODY_SECRET"}).encode(
                    "utf-8"
                ),
            )
        if counts["schema"] == 2:
            return Reply(
                status=429,
                headers={
                    "Retry-After": "0",
                    "Content-Type": "application/json; charset=utf-8",
                },
                body=b"{}",
            )
        return json_reply(schema)

    install_routes(
        tc,
        {
            ("GET", schema_path): schema_route,
            ("GET", values_path): json_reply(
                objects_page(
                    [
                        {
                            "GradeObjectIdentifier": 51,
                            "PointsNumerator": 9,
                            "PointsDenominator": 10,
                        }
                    ]
                )
            ),
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=25.0)
    label = "NET-02 Retry-After fallback"
    expected = {
        "course_id": course,
        "grades": [
            {"name": "Retried", "weight": "100%", "grade": "9/10", "type": "Numeric"}
        ],
    }
    assert_json_doc_equals(tc, result, expected, label)
    expect_no_stderr(result, label)
    assert_requests(
        result,
        [
            ("GET", schema_path),
            ("GET", schema_path),
            ("GET", schema_path),
            ("GET", values_path),
        ],
        label,
        cookies=cookies,
    )
    if counts["schema"] != 3:
        raise AssertionError(f"{label}: expected 3 schema attempts, saw {counts['schema']}")
    # The invalid header must sleep the 2s exponential fallback; the valid
    # Retry-After: 0 must not add the next 4s exponential delay.
    if not 1.5 <= result.duration <= 5.0:
        raise AssertionError(
            f"{label}: retry timing {result.duration:.2f}s outside 1.5-5.0s"
        )
    for forbidden in ("RATE_LIMIT_BODY_SECRET", "slow down"):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 4, "seconds": round(result.duration, 2)}


@case(
    "NET02-grades-429-exhausted",
    "exhausted 429 retries return a bounded URL-free rate-limit failure",
    "NET-02",
)
def grades_429_exhausted(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N02B"))
    course = 2202
    schema_path = _api_path(course, "grades/")

    def schema_route(_request: Any) -> Reply:
        return Reply(
            status=429,
            headers={
                "Retry-After": "0",
                "Content-Type": "application/json; charset=utf-8",
            },
            body=(
                "password=RATE_LIMIT_EXHAUST_SECRET "
                "https://lighthouse.manipal.edu/private?token=EXHAUST_URL_SECRET"
            ).encode("utf-8"),
        )

    install_routes(tc, {("GET", schema_path): schema_route})
    result = run_grade_list(tc, str(course), json_output=True, timeout=15.0)
    label = "NET-02 exhausted 429"
    _assert_failure(tc, result, {"course_id": course, "grades": []}, RATE_LIMITED, label)
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {RATE_LIMITED}\n",
        f"{label} stderr",
    )
    assert_requests(result, [("GET", schema_path)] * 4, label, cookies=cookies)
    if result.duration > 3.0:
        raise AssertionError(
            f"{label}: zero-delay retries took {result.duration:.2f}s"
        )
    for forbidden in (
        "RATE_LIMIT_EXHAUST_SECRET",
        "EXHAUST_URL_SECRET",
        "https://lighthouse.manipal.edu/private",
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 4}


# ---------------------------------------------------------------------------
# NET-04 — read-only check that list reads never bootstrap CSRF from /d2l/home
# ---------------------------------------------------------------------------


@case(
    "NET04-course-list-no-home-csrf",
    "course list reads enrollments only and never bootstraps CSRF from /d2l/home",
    "NET-04", "NET-01",
)
def course_list_no_home_csrf(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N04"))
    course = 2401
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, "Shared Net", "NET101")])
            )
        },
    )
    result = run_course_list(tc, json_output=True, timeout=20.0)
    label = "NET-04 course list"
    expected = [
        {
            "OrgUnitId": course,
            "Name": "Shared Net",
            "Code": "NET101",
            "IsActive": True,
            "semester": "",
            "semester_source": "unmapped",
        }
    ]
    assert_json_doc_equals(tc, result, expected, label)
    expect_no_stderr(result, label)
    assert_requests(result, [("GET", ENROLLMENTS_PATH)], label, cookies=cookies)
    if any(request.path == "/d2l/home" for request in result.requests):
        raise AssertionError(f"{label}: read bootstrapped CSRF from /d2l/home")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 1}


# ---------------------------------------------------------------------------
# NET-06 / NET-07 — error projection and safe response projection
# ---------------------------------------------------------------------------


@case(
    "NET06-grades-http-400-safe-error",
    "an unexpected 400 status keeps its category without echoing the response body or URL",
    "NET-06", "NET-01",
)
def grades_http_400_safe_error(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N06"))
    course = 2601
    schema_path = _api_path(course, "grades/")
    install_routes(
        tc,
        {
            ("GET", schema_path): text_reply(
                "password=HTTP400_SECRET "
                "https://lighthouse.manipal.edu/private?token=HTTP400_URL_SECRET",
                status=400,
            )
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    label = "NET-06 HTTP 400"
    _assert_failure(tc, result, {"course_id": course, "grades": []}, BAD_REQUEST, label)
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {BAD_REQUEST}\n",
        f"{label} stderr",
    )
    assert_requests(result, [("GET", schema_path)], label, cookies=cookies)
    for forbidden in (
        "HTTP400_SECRET",
        "HTTP400_URL_SECRET",
        "https://lighthouse.manipal.edu/private",
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output echoed {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 1}


@case(
    "NET07-grades-non-finite-bounded-projection",
    "overflowing numbers, overlong and control-bearing names are bounded into strict JSON",
    "NET-07", "NET-05", "NET-06",
)
def grades_non_finite_bounded_projection(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N07"))
    course = 2701
    schema_path = _api_path(course, "grades/")
    values_path = _api_path(course, "grades/values/myGradeValues/")
    long_name = "A" * 5000
    schema_body = (
        '[{"Id": 41, "Name": "' + long_name + '", "Weight": 1e400,'
        ' "GradeType": "Numeric", "MaxPoints": -1e400},'
        ' {"Id": 42, "Name": "Bad\\u0007Name", "Weight": "10%",'
        ' "GradeType": "Letter", "MaxPoints": 10,'
        ' "Nested": {"token": "GRADE_NESTED_SECRET",'
        ' "deep": [[[[{"secret": "GRADE_DEEP_SECRET"}]]]]}}]'  # pragma: allowlist secret
    )
    values_body = (
        '{"Objects": ['
        '{"GradeObjectIdentifier": 41, "PointsNumerator": 1e400,'
        ' "PointsDenominator": -1e400},'
        '{"GradeObjectIdentifier": 42, "PointsNumerator": "'
        + "9" * 400
        + '", "PointsDenominator": 10}]}'
    )

    def raw_json(body: str) -> Reply:
        return Reply(
            status=200,
            headers={"Content-Type": "application/json; charset=utf-8"},
            body=body.encode("utf-8"),
        )

    install_routes(
        tc,
        {
            ("GET", schema_path): raw_json(schema_body),
            ("GET", values_path): raw_json(values_body),
        },
    )
    result = run_grade_list(tc, str(course), json_output=True, timeout=20.0)
    label = "NET-07 bounded projection"
    expected = {
        "course_id": course,
        "grades": [
            {"name": "", "weight": "", "grade": "–/–", "type": "Numeric"},
            {"name": "", "weight": "10%", "grade": "–/10", "type": "Letter"},
        ],
    }
    assert_json_doc_equals(tc, result, expected, label)
    expect_no_stderr(result, label)
    assert_requests(
        result,
        [("GET", schema_path), ("GET", values_path)],
        label,
        cookies=cookies,
    )
    for forbidden in (
        "NaN",
        "Infinity",
        "1e400",
        "GRADE_NESTED_SECRET",
        "GRADE_DEEP_SECRET",
        long_name,
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output contained {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"requests": 2}


# ---------------------------------------------------------------------------
# NET-08 — certificate verification stops the exchange before a useful body
# ---------------------------------------------------------------------------


def _generate_untrusted_tls(directory: Path) -> tuple[Path, Path]:
    """Generate a leaf certificate signed by a CA the clients do not trust."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    now = _datetime.datetime.now(_datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "lh-untrusted-test-ca")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _datetime.timedelta(days=1))
        .not_valid_after(now + _datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "lh-untrusted-fixture")]
    )
    san_entries: list[x509.GeneralName] = [
        x509.DNSName("lighthouse.manipal.edu"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.2")),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _datetime.timedelta(days=1))
        .not_valid_after(now + _datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    del ca_cert
    cert_path = directory / "untrusted-server.crt"
    key_path = directory / "untrusted-server.key"
    cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.chmod(0o644)
    key_path.chmod(0o600)
    return cert_path, key_path


class _UntrustedHTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _respond(self) -> None:
        server: Any = self.server
        server.http_requests.append(self.path)
        body = json.dumps(
            {
                "course_id": 2801,
                "grades": [
                    {
                        "name": "UNTRUSTED_CERT_BODY_SECRET",
                        "weight": "100%",
                        "grade": "1/1",
                        "type": "Numeric",
                    }
                ],
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond


class _UntrustedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[http.server.BaseHTTPRequestHandler],
        context: ssl.SSLContext,
    ) -> None:
        self._context = context
        self.http_requests: list[str] = []
        self.connections = 0
        self.tls_failures = 0
        super().__init__(address, handler)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = self.socket.accept()
        self.connections += 1
        sock.settimeout(5.0)
        try:
            tls = self._context.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError):
            self.tls_failures += 1
            with contextlib.suppress(OSError):
                sock.close()
            raise
        return tls, addr


@contextlib.contextmanager
def _untrusted_https_server(
    tc: TargetCase, bind: tuple[str, int]
) -> Iterator[_UntrustedHTTPServer]:
    cert_path, key_path = _generate_untrusted_tls(tc.root / "untrusted-tls")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert_path), str(key_path))
    server = _UntrustedHTTPServer(bind, _UntrustedHTTPHandler, context)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        with contextlib.suppress(Exception):
            server.shutdown()
        with contextlib.suppress(Exception):
            server.server_close()
        thread.join(timeout=2)


@contextlib.contextmanager
def _canonical_host_points_at(tc: TargetCase, host: str, ip: str) -> Iterator[None]:
    """Temporarily point one canonical host at another loopback address."""
    hosts_path = tc.fixture.workspace / "hosts"
    original = hosts_path.read_text(encoding="utf-8")
    updated: list[str] = []
    for line in original.splitlines():
        parts = line.split()
        if len(parts) >= 2 and host in parts[1:]:
            remaining = [part for part in parts[1:] if part != host]
            if remaining:
                updated.append(f"{parts[0]} " + " ".join(remaining))
            updated.append(f"{ip} {host}")
        else:
            updated.append(line)
    if f"{ip} {host}" not in updated:
        updated.append(f"{ip} {host}")
    hosts_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    try:
        yield
    finally:
        hosts_path.write_text(original, encoding="utf-8")


@case(
    "NET08-grades-untrusted-cert-rejected",
    "an untrusted TLS certificate fails the read before any HTTP body is exchanged",
    "NET-08", "NET-01",
)
def grades_untrusted_cert_rejected(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc, synthetic_cookies("N08"))
    course = 2801
    original_routes = dict(tc.native_routes)
    # The native fixture router only accepts https://127.0.0.1:<port>, so its
    # untrusted listener uses an ephemeral loopback port; the reference keeps
    # port 443 on a second loopback address with a temporary hosts override.
    bind = ("127.0.0.1", 0) if tc.is_native else ("127.0.0.2", 443)
    with _untrusted_https_server(tc, bind) as server:
        if tc.is_native:
            port = server.server_address[1]
            tc.native_routes[D2L] = f"https://127.0.0.1:{port}"
        try:
            if tc.is_native:
                result = run_grade_list(tc, str(course), json_output=True, timeout=40.0)
            else:
                with _canonical_host_points_at(tc, "lighthouse.manipal.edu", "127.0.0.2"):
                    result = run_grade_list(
                        tc, str(course), json_output=True, timeout=40.0
                    )
        finally:
            tc.native_routes.clear()
            tc.native_routes.update(original_routes)
    # Read after shutdown, when no handshake is still being counted.
    received = list(server.http_requests)
    connections = server.connections
    tls_failures = server.tls_failures
    label = "NET-08 untrusted certificate"
    _assert_failure(tc, result, {"course_id": course, "grades": []}, NETWORK_ERROR, label)
    _assert_exact_text(
        result.stderr,
        f"Warning: failed to fetch grades: {NETWORK_ERROR}\n",
        f"{label} stderr",
    )
    if result.requests:
        raise AssertionError(f"{label}: trusted fixture unexpectedly received requests")
    if received:
        raise AssertionError(f"{label}: untrusted server received HTTP requests")
    if connections < 1 or tls_failures != connections:
        raise AssertionError(
            f"{label}: expected TLS failures only (connections={connections}, "
            f"tls_failures={tls_failures})"
        )
    for forbidden in (
        "UNTRUSTED_CERT_BODY_SECRET",
        "https://",
    ):
        if forbidden in result.stdout or forbidden in result.stderr:
            raise AssertionError(f"{label}: output contained {forbidden!r}")
    _assert_clean_result(result, secrets, label)
    assert_config_private(tc)
    return {"connections": connections, "http_requests": 0}


__all__ = ["CASES"]
