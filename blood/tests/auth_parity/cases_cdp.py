"""Reference/native parity cases for ``auth refresh`` over real loopback CDP.

These cases exercise the actual HTTP discovery server and WebSocket exchange
inside the private namespace.  Both CLIs must complete a real
``Storage.getCookies`` request/reply against the local fixture; network
failures, malformed handshakes, invalid replies, and cookie policy edge cases
must fail closed or succeed with the same semantic state.
"""
from __future__ import annotations

from typing import Any

from .cases_core import case
from .cases_sso import (
    GENERIC_AUTH_ERROR,
    ORIGIN,
    _assert_clean,
    _assert_config_private,
    _assert_import_ok,
    _assert_reference_error,
    _assert_saved_session,
    _assert_success_payload,
    _login,
    _setup_pending_sms,
    flow_env,
    flow_secrets,
    make_flow,
)
from .cdp_fixture import CdpFixture, DEFAULT_WS_PATH
from .harness import (
    COOKIE_NAMES,
    WHOAMI_PATH,
    TargetCase,
    assert_no_secret_tree,
    whoami_scenario,
    synthetic_cookies,
    synthetic_secret_map,
)

REFRESH_VERIFY_FAILED = (
    "Login completed but session verification failed. Try: lighthouse auth login"
)
MISSING_COOKIE_ERROR = "Browser session is missing required D2L cookies."
NO_USABLE_COOKIE_ERROR = "No usable Lighthouse cookies were found in the browser."


def _entry(
    name: str,
    value: str,
    domain: str = "lighthouse.manipal.edu",
    **extra: Any,
) -> dict[str, Any]:
    item = {
        "name": name,
        "value": value,
        "domain": domain,
        "path": "/",
        "secure": True,
        "httpOnly": True,
    }
    item.update(extra)
    return item


def _host_only_entries(tag: str) -> tuple[dict[str, str], list[dict[str, Any]]]:
    expected = synthetic_cookies(tag)
    noisy = synthetic_cookies(f"D{tag}")
    entries: list[dict[str, Any]] = []
    for name in COOKIE_NAMES:
        entries.append(_entry(name, noisy[name], ".manipal.edu"))
    for name in COOKIE_NAMES:
        entries.append(_entry(name, expected[name]))
    entries.extend(
        [
            _entry("d2lUnrelatedCookie", noisy["d2lSessionVal"]),
            _entry("unrelated", noisy["d2lSameSiteCanaryA"]),
            _entry("d2lSessionVal", noisy["d2lSessionVal"], "manipal.edu.evil.test"),
            _entry("d2lSecureSessionVal", noisy["d2lSecureSessionVal"], "notmanipal.edu"),
            "not-a-dict",
            {"name": 7, "value": expected["d2lSessionVal"], "domain": "lighthouse.manipal.edu"},
            {"name": "d2lSessionVal", "value": 9, "domain": "lighthouse.manipal.edu"},
        ]
    )
    return expected, entries


def _assert_real_ws_exchange(snapshot: dict[str, Any]) -> None:
    if snapshot["http_hits"] != ["/json/version"]:
        raise AssertionError("CDP discovery endpoint was not requested exactly once")
    if snapshot["ws_hits"] != [DEFAULT_WS_PATH]:
        raise AssertionError("CDP WebSocket endpoint was not requested exactly once")
    if snapshot["upgrade_attempts"] != 1 or snapshot["handshake_ok"] != 1:
        raise AssertionError("CDP WebSocket handshake did not complete")
    requests = snapshot["client_requests"]
    if len(requests) != 1 or not isinstance(requests[0], dict):
        raise AssertionError("CDP client did not send exactly one JSON request")
    if requests[0].get("id") != 1 or requests[0].get("method") != snapshot["expected_method"]:
        raise AssertionError("CDP client request payload mismatch")
    if snapshot["replies_sent"] != 1:
        raise AssertionError("CDP fixture did not send one reply")


def _assert_whoami_request(
    tc: TargetCase,
    result: Any,
    expected_cookies: dict[str, str],
) -> None:
    if len(result.requests) != 1:
        raise AssertionError("refresh did not make exactly one whoami request")
    request = result.requests[0]
    if request.method != "GET" or request.path != WHOAMI_PATH or request.query:
        raise AssertionError("refresh whoami request shape mismatch")
    if request.canonical_origin != ORIGIN:
        raise AssertionError("refresh whoami request origin mismatch")
    if request.cookies != expected_cookies:
        raise AssertionError("refresh whoami request cookies mismatch")


@case(
    "AUTH16-refresh-cdp-websocket-success-json",
    "real loopback CDP WebSocket refresh succeeds, validates and seals cookies",
    "AUTH-16",
    "AUTH-18",
    "AUTH-24",
    "AUTH-26",
)
def refresh_cdp_websocket_success_json(tc: TargetCase) -> dict[str, Any]:
    expected, entries = _host_only_entries("C16W")
    secrets = synthetic_secret_map(expected)
    tc.fixture.reset(whoami_scenario(expected))
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = tc.run(
            ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"]
        )
        snapshot = cdp.snapshot()
    _assert_success_payload(result, {"cookies": list(COOKIE_NAMES)})
    _assert_clean(result, secrets)
    _assert_real_ws_exchange(snapshot)
    _assert_whoami_request(tc, result, expected)
    _assert_saved_session(tc, expected)
    if (tc.config / "credentials.json").exists():
        raise AssertionError("refresh created credentials")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("refresh created a pending checkpoint")
    assert_no_secret_tree(tc.config, secrets)
    _assert_config_private(tc, secrets)
    return {"cdp_requests": 1, "whoami_requests": 1}


@case(
    "AUTH16-refresh-cdp-success-env-human-localhost",
    "human refresh uses target CDP port env and localhost WebSocket success",
    "AUTH-16",
    "AUTH-11",
    "AUTH-18",
)
def refresh_cdp_success_env_human_localhost(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16O")
    _assert_import_ok(tc, old)
    old_bytes = tc.cookie_file.read_bytes()
    expected, entries = _host_only_entries("C16H")
    secrets = synthetic_secret_map({**old, **expected})
    tc.fixture.reset(whoami_scenario(expected))
    with CdpFixture(legacy=not tc.is_native,
        mode="success", cookies=entries, advertise_host="localhost"
    ) as cdp:
        result = tc.run(
            ["auth", "refresh"],
            extra_env={tc.env_name("CDP_PORT"): str(cdp.port)},
        )
        snapshot = cdp.snapshot()
    if result.exit_code != 0:
        raise AssertionError(f"human refresh exited {result.exit_code}")
    expected_line = "Auth refreshed and verified. Cookies: " + ", ".join(COOKIE_NAMES)
    if result.stdout.strip() != expected_line or result.stderr.strip():
        raise AssertionError("human refresh success output mismatch")
    _assert_clean(result, secrets)
    _assert_real_ws_exchange(snapshot)
    _assert_whoami_request(tc, result, expected)
    _assert_saved_session(tc, expected)
    if tc.cookie_file.read_bytes() == old_bytes:
        raise AssertionError("refresh did not replace the previous session")
    assert_no_secret_tree(tc.config, secrets)
    _assert_config_private(tc, secrets)
    return {"cdp_requests": 1, "whoami_requests": 1}


@case(
    "AUTH16-refresh-cdp-success-clears-pending",
    "verified refresh clears the pending checkpoint only after success",
    "AUTH-16",
    "AUTH-12",
    "AUTH-26",
)
def refresh_cdp_success_clears_pending(tc: TargetCase) -> dict[str, Any]:
    pending_flow = make_flow("C16K")
    _setup_pending_sms(tc, pending_flow)
    pending_path = tc.config / "mfa_pending.json"
    if not pending_path.is_file():
        raise AssertionError("pending setup did not create a checkpoint")
    expected, entries = _host_only_entries("C16C")
    secrets = {
        **flow_secrets(pending_flow),
        **synthetic_secret_map(expected),
    }
    tc.fixture.reset(whoami_scenario(expected))
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = tc.run(
            ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"],
            extra_env=flow_env(tc, pending_flow),
        )
        snapshot = cdp.snapshot()
    _assert_success_payload(result, {"cookies": list(COOKIE_NAMES)})
    _assert_clean(result, secrets)
    _assert_real_ws_exchange(snapshot)
    _assert_whoami_request(tc, result, expected)
    _assert_saved_session(tc, expected)
    if pending_path.exists():
        raise AssertionError("verified refresh did not clear the pending checkpoint")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("refresh created credentials while clearing pending")
    assert_no_secret_tree(tc.config, secrets)
    _assert_config_private(tc, secrets)
    return {"cdp_requests": 1, "pending_cleared": True}


@case(
    "AUTH16-refresh-cdp-invalid-session-preserves-pending",
    "refresh seals new cookies before whoami failure and preserves pending state",
    "AUTH-16",
    "AUTH-24",
    "AUTH-26",
)
def refresh_cdp_invalid_session_preserves_pending(tc: TargetCase) -> dict[str, Any]:
    pending_flow = make_flow("C16V")
    _setup_pending_sms(tc, pending_flow)
    pending_path = tc.config / "mfa_pending.json"
    pending_before = pending_path.read_bytes()
    expected, entries = _host_only_entries("C16I")
    secrets = {
        **flow_secrets(pending_flow),
        **synthetic_secret_map(expected),
    }
    tc.fixture.reset(whoami_scenario(expected, valid=False))
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = tc.run(
            ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"],
            extra_env=flow_env(tc, pending_flow),
        )
        snapshot = cdp.snapshot()
    _assert_reference_error(
        result,
        REFRESH_VERIFY_FAILED,
        secrets=secrets,
        requests=1,
    )
    _assert_real_ws_exchange(snapshot)
    _assert_whoami_request(tc, result, expected)
    _assert_saved_session(tc, expected)
    if pending_path.read_bytes() != pending_before:
        raise AssertionError("invalid verification altered the pending checkpoint")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("invalid verification created credentials")
    assert_no_secret_tree(tc.config, secrets)
    _assert_config_private(tc, secrets)
    return {"cdp_requests": 1, "whoami_requests": 1, "pending_preserved": True}


@case(
    "AUTH16-refresh-cdp-missing-cookies-preserve-state",
    "incomplete CDP cookie set fails closed preserving session and pending",
    "AUTH-16",
    "AUTH-19",
    "AUTH-24",
)
def refresh_cdp_missing_cookies_preserve_state(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16M")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    entries = [
        _entry("d2lSessionVal", synthetic_cookies("C16N")["d2lSessionVal"]),
        _entry("d2lIgnored", "non-session-value"),
    ]
    tc.fixture.reset(whoami_scenario(old))
    with CdpFixture(legacy=not tc.is_native, mode="missing_cookies", cookies=entries) as cdp:
        result = tc.run(["auth", "refresh", "--cdp-port", str(cdp.port), "--json"])
        snapshot = cdp.snapshot()
    _assert_reference_error(
        result,
        MISSING_COOKIE_ERROR,
        secrets=synthetic_secret_map(old),
        requests=0,
    )
    _assert_real_ws_exchange(snapshot)
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("incomplete cookie refresh altered existing session")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("incomplete cookie refresh created credentials")
    assert_no_secret_tree(tc.config, synthetic_secret_map(old))
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"cdp_requests": 1, "whoami_requests": 0}


@case(
    "AUTH16-refresh-cdp-no-usable-cookies",
    "empty or unusable CDP cookie set reports the fixed no-usable error",
    "AUTH-16",
    "AUTH-19",
)
def refresh_cdp_no_usable_cookies(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16U")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    entries = [
        _entry("d2lSessionVal", synthetic_cookies("C16X")["d2lSessionVal"], "evil.example"),
        _entry("notD2l", "value"),
        {"name": "d2lSessionVal", "value": 1, "domain": "lighthouse.manipal.edu"},
    ]
    tc.fixture.reset(whoami_scenario(old))
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = tc.run(["auth", "refresh", "--cdp-port", str(cdp.port), "--json"])
        snapshot = cdp.snapshot()
    _assert_reference_error(
        result,
        NO_USABLE_COOKIE_ERROR,
        secrets=synthetic_secret_map(old),
        requests=0,
    )
    _assert_real_ws_exchange(snapshot)
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("unusable cookie refresh altered existing session")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("unusable cookie refresh created credentials")
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"cdp_requests": 1, "whoami_requests": 0}


@case(
    "AUTH16-refresh-cdp-cookie-domain-precedence",
    "CDP cookie extraction applies dot-boundary domains and host-only precedence",
    "AUTH-16",
    "AUTH-19",
)
def refresh_cdp_cookie_domain_precedence(tc: TargetCase) -> dict[str, Any]:
    tag = "C16P"
    base = synthetic_cookies(tag)
    domain_tag = synthetic_cookies("D16P")
    expected = {
        "d2lSameSiteCanaryA": base["d2lSameSiteCanaryA"],
        "d2lSameSiteCanaryB": base["d2lSameSiteCanaryB"],
        "d2lSecureSessionVal": base["d2lSecureSessionVal"],
        # The reference extractor applies domain-scoped entries in list order
        # and lets the last accepted value win; host-only entries always win.
        "d2lSessionVal": domain_tag["d2lSessionVal"],
    }
    entries = [
        _entry("d2lSameSiteCanaryA", base["d2lSameSiteCanaryA"]),
        _entry("d2lSameSiteCanaryA", domain_tag["d2lSameSiteCanaryA"], ".manipal.edu"),
        _entry("d2lSameSiteCanaryB", domain_tag["d2lSameSiteCanaryB"], ".manipal.edu"),
        _entry("d2lSameSiteCanaryB", base["d2lSameSiteCanaryB"]),
        _entry("d2lSecureSessionVal", domain_tag["d2lSecureSessionVal"], "manipal.edu"),
        _entry("d2lSecureSessionVal", base["d2lSecureSessionVal"], "sub.manipal.edu"),
        _entry("d2lSecureSessionVal", base["d2lSecureSessionVal"]),
        _entry("d2lSessionVal", "wrong-subdomain-value", "manipal.edu.evil.test"),
        _entry("d2lSessionVal", "wrong-suffix-value", "notmanipal.edu"),
        _entry("d2lSessionVal", base["d2lSessionVal"], ".manipal.edu"),
        _entry("d2lSessionVal", domain_tag["d2lSessionVal"], "sub.manipal.edu"),
    ]
    # A host-only d2lSameSiteCanaryA was first in the list; use its host value
    # directly, and make d2lSessionVal only domain-scoped to test last-wins.
    expected["d2lSecureSessionVal"] = base["d2lSecureSessionVal"]
    secrets = synthetic_secret_map(expected)
    tc.fixture.reset(whoami_scenario(expected))
    with CdpFixture(legacy=not tc.is_native, mode="success", cookies=entries) as cdp:
        result = tc.run(["auth", "refresh", "--cdp-port", str(cdp.port), "--json"])
        snapshot = cdp.snapshot()
    _assert_success_payload(result, {"cookies": list(COOKIE_NAMES)})
    _assert_clean(result, secrets)
    _assert_real_ws_exchange(snapshot)
    _assert_whoami_request(tc, result, expected)
    _assert_saved_session(tc, expected)
    _assert_config_private(tc, secrets)
    return {"precedence_values": 4}


@case(
    "AUTH16-refresh-cdp-malformed-handshake",
    "malformed CDP handshake or refused upgrade fails closed preserving state",
    "AUTH-16",
    "AUTH-19",
    "AUTH-24",
)
def refresh_cdp_malformed_handshake(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16B")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    modes = ("malformed_handshake", "upgrade_403", "close_after_upgrade")
    for mode in modes:
        tc.fixture.reset(whoami_scenario(old))
        with CdpFixture(legacy=not tc.is_native, mode=mode) as cdp:
            result = tc.run(
                ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"]
            )
            snapshot = cdp.snapshot()
        try:
            _assert_reference_error(
                result,
                GENERIC_AUTH_ERROR,
                secrets=synthetic_secret_map(old),
                requests=0,
            )
        except AssertionError as exc:
            raise AssertionError(f"mode {mode}: {exc}") from None
        if snapshot["http_hits"] != ["/json/version"]:
            raise AssertionError(f"discovery path mismatch for {mode}")
        if snapshot["ws_hits"] != [DEFAULT_WS_PATH]:
            raise AssertionError(f"WebSocket path mismatch for {mode}")
        if snapshot["upgrade_attempts"] != 1:
            raise AssertionError(f"WebSocket upgrade not attempted for {mode}")
        if mode == "close_after_upgrade":
            if snapshot["handshake_ok"] != 1:
                raise AssertionError("close-after-upgrade handshake was not accepted")
        elif snapshot["handshake_ok"] != 0:
            raise AssertionError(f"malformed handshake unexpectedly completed for {mode}")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError(f"malformed CDP handshake altered session for {mode}")
        if (tc.config / "credentials.json").exists():
            raise AssertionError(f"malformed CDP handshake created credentials for {mode}")
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"modes": len(modes), "cdp_requests": len(modes)}


@case(
    "AUTH16-refresh-cdp-malformed-replies",
    "malformed CDP JSON or result object fails closed preserving state",
    "AUTH-16",
    "AUTH-19",
    "AUTH-24",
)
def refresh_cdp_malformed_replies(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16R")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    modes = ("malformed_json", "non_object")
    for mode in modes:
        tc.fixture.reset(whoami_scenario(old))
        with CdpFixture(legacy=not tc.is_native, mode=mode) as cdp:
            result = tc.run(
                ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"]
            )
            snapshot = cdp.snapshot()
        try:
            _assert_reference_error(
                result,
                GENERIC_AUTH_ERROR,
                secrets=synthetic_secret_map(old),
                requests=0,
            )
        except AssertionError as exc:
            raise AssertionError(f"mode {mode}: {exc}") from None
        if snapshot["http_hits"] != ["/json/version"]:
            raise AssertionError(f"discovery path mismatch for {mode}")
        if snapshot["ws_hits"] != [DEFAULT_WS_PATH]:
            raise AssertionError(f"WebSocket path mismatch for {mode}")
        if snapshot["upgrade_attempts"] != 1 or snapshot["handshake_ok"] != 1:
            raise AssertionError(f"WebSocket handshake did not complete for {mode}")
        requests = snapshot["client_requests"]
        if (
            len(requests) != 1
            or not isinstance(requests[0], dict)
            or requests[0].get("method") != snapshot["expected_method"]
        ):
            raise AssertionError(f"CDP request payload mismatch for {mode}")
        if snapshot["replies_sent"] != 1:
            raise AssertionError(f"fixture did not reply for {mode}")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError(f"malformed CDP reply altered session for {mode}")
        if (tc.config / "credentials.json").exists():
            raise AssertionError(f"malformed CDP reply created credentials for {mode}")
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"modes": len(modes), "cdp_requests": len(modes)}


@case(
    "AUTH16-refresh-cdp-cookie-shape-no-usable",
    "non-array CDP cookie result reports the fixed no-usable error",
    "AUTH-16",
    "AUTH-19",
)
def refresh_cdp_cookie_shape_no_usable(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16S")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    tc.fixture.reset(whoami_scenario(old))
    with CdpFixture(legacy=not tc.is_native, mode="invalid_shape") as cdp:
        result = tc.run(["auth", "refresh", "--cdp-port", str(cdp.port), "--json"])
        snapshot = cdp.snapshot()
    _assert_reference_error(
        result,
        NO_USABLE_COOKIE_ERROR,
        secrets=synthetic_secret_map(old),
        requests=0,
    )
    _assert_real_ws_exchange(snapshot)
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("invalid cookie shape altered existing session")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("invalid cookie shape created credentials")
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"cdp_requests": 1, "whoami_requests": 0}


@case(
    "AUTH16-refresh-cdp-receive-timeout",
    "CDP WebSocket receive timeout fails closed preserving state",
    "AUTH-16",
    "AUTH-24",
)
def refresh_cdp_receive_timeout(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("C16T")
    _assert_import_ok(tc, old)
    cookies_before = tc.cookie_file.read_bytes()
    tc.fixture.reset(whoami_scenario(old))
    with CdpFixture(legacy=not tc.is_native, mode="no_reply") as cdp:
        result = tc.run(
            ["auth", "refresh", "--cdp-port", str(cdp.port), "--json"],
            timeout=30.0,
        )
        snapshot = cdp.snapshot()
    _assert_reference_error(
        result,
        GENERIC_AUTH_ERROR,
        secrets=synthetic_secret_map(old),
        requests=0,
    )
    if snapshot["http_hits"] != ["/json/version"]:
        raise AssertionError("timeout discovery path mismatch")
    if snapshot["ws_hits"] != [DEFAULT_WS_PATH]:
        raise AssertionError("timeout WebSocket path mismatch")
    if snapshot["upgrade_attempts"] != 1 or snapshot["handshake_ok"] != 1:
        raise AssertionError("timeout WebSocket handshake did not complete")
    requests = snapshot["client_requests"]
    if (
        len(requests) != 1
        or not isinstance(requests[0], dict)
        or requests[0].get("method") != snapshot["expected_method"]
    ):
        raise AssertionError("timeout CDP request payload mismatch")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("timed-out refresh altered existing session")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("timed-out refresh created credentials")
    _assert_config_private(tc, synthetic_secret_map(old))
    return {"cdp_requests": 1, "timed_out": True}
