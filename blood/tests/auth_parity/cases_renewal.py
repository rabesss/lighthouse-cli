"""Reference/native comparison cases for unattended renewal (AUTH-21..24).

Both CLIs must automatically sign in with a stored authenticator when a
session expires or is missing, under the cross-process renewal lock and the
target's breaker state file.  State file names and JSON envelopes are
normalized by the shared target helpers; requests, persisted effects, breaker
semantics and secret-safety checks are identical.
"""
from __future__ import annotations

import datetime as _datetime
import time
from typing import Any

from .cases_core import (
    CASES,
    _setup_import,
    _status_fields,
    canonical_message,
    case,
)
from .cases_sso import (
    FULL_LOGIN_SEQUENCE,
    SECRET,
    USING_STORED,
    _assert_clean,
    _assert_login_success,
    _assert_saved_session,
    _assert_sequence,
    _end_auth_payloads,
    _read_auth_step,
    _rewind_auth,
    _rewrite_auth_step,
    _setup_authenticator,
    _setup_pending_sms,
    _setup_saved_credentials,
    cleared_auth_env,
    flow_secrets,
    make_flow,
)
from .harness import (
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    WHOAMI_PATH,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
    tree_files,
    whoami_scenario,
)
from .sso_fixture import D2L, SsoFlow, build_sso_scenario
from .store_helpers import (
    matches_rfc6238_window,
    rfc6238_code,
)

RENEWAL_NOTICE = "Session expired. Signing in again with the stored authenticator..."
UNATTENDED_OFF = {"configured": False, "blocked": False}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _renewal_error(category: str) -> str:
    return (
        f"Session expired; automatic sign-in failed ({category}). "
        "Run: lighthouse auth login"
    )


def _merge_secrets(*parts: dict[str, str]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for index, part in enumerate(parts):
        for label, value in part.items():
            if value:
                merged[f"{index}:{label}"] = value
    return merged


def _setup_unattended(tc: TargetCase, *, tag: str) -> None:
    _setup_saved_credentials(tc, tag=tag)
    _setup_authenticator(tc)


def _rewind(tc: TargetCase) -> int:
    return _rewind_auth(tc)


def _expected_files(
    tc: TargetCase,
    *,
    session: bool = True,
    pending: bool = False,
    breaker: bool = False,
) -> list[str]:
    names = [
        "authenticator.json",
        "credentials.json",
        tc.lock_file.name,
    ]
    if session:
        names.append(tc.cookie_file.name)
    if pending:
        names.append("mfa_pending.json")
    if breaker:
        names.append(tc.breaker_file.name)
    return sorted(names)


def _assert_saved_cookies(tc: TargetCase, flow: SsoFlow) -> None:
    _assert_saved_session(tc, flow.cookies)


def _assert_status_success(tc: TargetCase, result: Result, *, renewed: bool) -> None:
    if result.exit_code != 0:
        raise AssertionError(f"status exited {result.exit_code}, expected 0")
    fields = _status_fields(tc, result)
    if not fields["ok"] or fields["valid"] is not True:
        raise AssertionError("status success did not report valid=true")
    if fields["renewed"] is not renewed:
        raise AssertionError("status success renewed flag mismatch")
    if fields["unattended_login"] != {"configured": True, "blocked": False}:
        raise AssertionError("status success unattended_login mismatch")
    if fields["error"] is not None:
        raise AssertionError("status success unexpectedly carried an error")
    names = fields["cookies"]
    if not isinstance(names, list) or len(names) != 4 or set(names) != set(COOKIE_NAMES):
        raise AssertionError("status success cookie names mismatch")


def _assert_status_failure(
    tc: TargetCase,
    result: Result,
    *,
    category: str,
    cookies_present: bool,
    blocked: bool,
    message: str,
) -> None:
    if result.exit_code != 1:
        raise AssertionError(f"failed status exited {result.exit_code}, expected 1")
    fields = _status_fields(tc, result)
    if fields["ok"] or fields["valid"] is not False or fields["renewed"] is not False:
        raise AssertionError("status failure validity/renewal flag mismatch")
    if fields["category"] != category:
        raise AssertionError("status failure renewal category mismatch")
    if fields["unattended_login"] != {"configured": True, "blocked": blocked}:
        raise AssertionError("status failure unattended_login mismatch")
    if canonical_message(fields["error"] or "") != canonical_message(message):
        raise AssertionError("status failure error message mismatch")
    names = fields["cookies"]
    if cookies_present:
        if not isinstance(names, list) or len(names) != 4 or set(names) != set(COOKIE_NAMES):
            raise AssertionError("status failure cookie names mismatch")
    elif names != []:
        raise AssertionError("status failure unexpectedly reported cookies")


def _assert_breaker(
    tc: TargetCase,
    *,
    blocked: bool,
    category: str,
    equal_timestamps: bool = True,
) -> dict[str, Any]:
    path = tc.breaker_file
    if not path.is_file():
        raise AssertionError("breaker state file is missing")
    assert_modes(path, 0o600)
    doc = read_json_file(path)
    if not isinstance(doc, dict) or set(doc) != {
        "v", "blocked", "category", "since", "last_attempt"
    }:
        raise AssertionError("breaker state keys mismatch")
    if doc["v"] != 1 or doc["blocked"] is not blocked or doc["category"] != category:
        raise AssertionError("breaker state values mismatch")
    for key in ("since", "last_attempt"):
        value = doc[key]
        if not isinstance(value, str):
            raise AssertionError("breaker timestamp is not a string")
        try:
            stamp = _datetime.datetime.fromisoformat(value)
        except ValueError:
            raise AssertionError("breaker timestamp is not ISO-8601") from None
        if stamp.tzinfo is None or stamp.utcoffset() != _datetime.timedelta(0):
            raise AssertionError("breaker timestamp is not UTC")
    if equal_timestamps and doc["since"] != doc["last_attempt"]:
        raise AssertionError("breaker first-failure timestamps differ")
    return doc


# ---------------------------------------------------------------------------
# AUTH-21 / AUTH-22 / AUTH-23 / AUTH-24 automatic renewal
# ---------------------------------------------------------------------------


@case(
    "AUTH21-status-missing-cookies-renews",
    "missing cookies with unattended sign-in renew through the stored authenticator",
    "AUTH-21", "AUTH-22", "AUTH-24", "AUTH-27",
)
def status_missing_cookies_renews(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N1A")
    tc.cookie_file.unlink()
    old_step = _rewind(tc)
    flow = make_flow("N1B")
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    before_step_time = int(time.time() // 30)
    result = tc.run(["auth", "status", "--json"])
    _assert_status_success(tc, result, renewed=True)
    if result.stderr.strip() != RENEWAL_NOTICE:
        raise AssertionError("automatic renewal stderr notice mismatch")
    _assert_sequence(result, [*FULL_LOGIN_SEQUENCE, ("GET", D2L, WHOAMI_PATH)])
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1:
        raise AssertionError("automatic renewal did not submit exactly one EndAuth")
    code = payloads[0].get("AdditionalAuthData")
    if not isinstance(code, str) or not matches_rfc6238_window(SECRET, code, time.time()):
        raise AssertionError("automatic renewal code does not match the RFC 6238 window")
    assert_no_secret_text(result.stdout, {"otp": code}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": code}, "stderr")
    new_step = _read_auth_step(tc)
    if new_step <= old_step or new_step not in {before_step_time, before_step_time + 1}:
        raise AssertionError("automatic renewal did not advance the reserved step")
    if code != rfc6238_code(SECRET, new_step * 30 + 1):
        raise AssertionError("automatic renewal code did not match the reserved step")
    _assert_clean(result, {**secrets, "otp": code})
    _assert_saved_cookies(tc, flow)
    expected_files = _expected_files(tc)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("automatic renewal config file set mismatch")
    if (tc.breaker_file).exists():
        raise AssertionError("successful automatic renewal left breaker state")
    for name in expected_files:
        assert_modes(tc.config / name, 0o600)
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": len(result.requests), "renewed": True}


@case(
    "AUTH21-status-credentials-rejected-blocks",
    "credentials rejection during automatic renewal blocks later status with no network",
    "AUTH-21", "AUTH-24",
)
def status_credentials_rejected_blocks(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N2A")
    tc.cookie_file.unlink()
    old_step = _rewind(tc)
    flow = make_flow(
        "N2B",
        post_password="error",  # pragma: allowlist secret
        error_code=50126,
        error_text="upstream rejected SYNTHREJECT-221",
    )
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("credentials_rejected")
    _assert_status_failure(
        tc,
        result,
        category="credentials_rejected",
        cookies_present=False,
        blocked=True,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"{RENEWAL_NOTICE}\nError: {sentence}"):
        raise AssertionError("credentials rejection stderr mismatch")
    if "Refreshing from browser" in result.stderr:
        raise AssertionError("failed automatic renewal fell back to the browser")
    _assert_sequence(result, FULL_LOGIN_SEQUENCE[:3])
    _assert_clean(result, secrets)
    if tc.cookie_file.exists():
        raise AssertionError("failed automatic renewal saved cookies")
    if _read_auth_step(tc) != old_step:
        raise AssertionError("rejected password consumed an authenticator step")
    _assert_breaker(tc, blocked=True, category="credentials_rejected", equal_timestamps=True)
    expected_files = _expected_files(tc, session=False, breaker=True)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("credentials rejection config file set mismatch")
    state_before = (tc.breaker_file).read_bytes()
    healthy = make_flow("N2C")
    tc.fixture.reset(build_sso_scenario(healthy))
    second = tc.run(["auth", "status", "--json"])
    _assert_status_failure(
        tc,
        second,
        category="credentials_rejected",
        cookies_present=False,
        blocked=True,
        message=sentence,
    )
    if canonical_message(second.stderr.strip()) != canonical_message(f"Error: {sentence}"):
        raise AssertionError("blocked status stderr mismatch")
    if second.requests:
        raise AssertionError("blocked automatic renewal contacted the network")
    if (tc.breaker_file).read_bytes() != state_before:
        raise AssertionError("blocked status rewrote breaker state")
    _assert_clean(second, _merge_secrets(secrets, flow_secrets(healthy)))
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": len(result.requests), "blocked_requests": 0}


@case(
    "AUTH21-status-network-cooldown",
    "network failure during renewal records a non-blocking cooldown with no retries",
    "AUTH-21", "AUTH-24",
)
def status_network_cooldown(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N3A")
    tc.cookie_file.unlink()
    old_step = _rewind(tc)
    flow = make_flow("N3B", status_overrides={"password": 503})
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("network")
    _assert_status_failure(
        tc,
        result,
        category="network",
        cookies_present=False,
        blocked=False,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"{RENEWAL_NOTICE}\nError: {sentence}"):
        raise AssertionError("network renewal stderr mismatch")
    _assert_sequence(result, FULL_LOGIN_SEQUENCE[:3])
    _assert_clean(result, secrets)
    if tc.cookie_file.exists():
        raise AssertionError("network-failed renewal saved cookies")
    if _read_auth_step(tc) != old_step:
        raise AssertionError("network failure consumed an authenticator step")
    _assert_breaker(tc, blocked=False, category="network", equal_timestamps=True)
    expected_files = _expected_files(tc, session=False, breaker=True)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("network cooldown config file set mismatch")
    state_before = (tc.breaker_file).read_bytes()
    healthy = make_flow("N3C")
    tc.fixture.reset(build_sso_scenario(healthy))
    second = tc.run(["auth", "status", "--json"])
    _assert_status_failure(
        tc,
        second,
        category="network",
        cookies_present=False,
        blocked=False,
        message=sentence,
    )
    if canonical_message(second.stderr.strip()) != canonical_message(f"Error: {sentence}"):
        raise AssertionError("cooldown status stderr mismatch")
    if second.requests:
        raise AssertionError("cooldown status contacted the network")
    if (tc.breaker_file).read_bytes() != state_before:
        raise AssertionError("cooldown status rewrote breaker state")
    _assert_clean(second, _merge_secrets(secrets, flow_secrets(healthy)))
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": len(result.requests), "cooldown_requests": 0}


@case(
    "AUTH21-status-pending-blocks-renewal",
    "pending two-step blocks automatic renewal until an explicit stored login clears it",
    "AUTH-21", "AUTH-08", "AUTH-09",
)
def status_pending_blocks_renewal(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N4A")
    setup_flow = make_flow("N4A")
    pending_flow = make_flow("N4P")
    _setup_pending_sms(tc, pending_flow)
    _assert_saved_cookies(tc, setup_flow)
    pending_path = tc.config / "mfa_pending.json"
    pending_before = pending_path.read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    _rewind(tc)
    blocking_flow = make_flow("N4B")
    tc.fixture.reset(build_sso_scenario(blocking_flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("pending_human_login")
    _assert_status_failure(
        tc,
        result,
        category="pending_human_login",
        cookies_present=True,
        blocked=False,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"Error: {sentence}"):
        raise AssertionError("pending-blocked status stderr mismatch")
    if RENEWAL_NOTICE in result.stderr:
        raise AssertionError("pending-blocked status announced an automatic sign-in")
    if len(result.requests) != 1:
        raise AssertionError("pending-blocked status request count mismatch")
    request = result.requests[0]
    if (
        request.method != "GET"
        or request.canonical_origin != D2L
        or request.path != WHOAMI_PATH
        or request.cookies != setup_flow.cookies
    ):
        raise AssertionError("pending-blocked status request mismatch")
    if (tc.breaker_file).exists():
        raise AssertionError("pending gate wrote breaker state")
    if pending_path.read_bytes() != pending_before:
        raise AssertionError("pending-blocked status changed the pending checkpoint")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("pending-blocked status changed saved cookies")
    expected_files = _expected_files(tc, pending=True)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("pending-blocked status config file set mismatch")
    combined = _merge_secrets(
        flow_secrets(setup_flow), flow_secrets(pending_flow), flow_secrets(blocking_flow)
    )
    _assert_clean(result, combined)
    assert_no_secret_tree(tc.config, combined)
    assert_private_tree(tc.config)
    old_step = _rewind(tc)
    login_flow = make_flow("N4C")
    tc.fixture.reset(build_sso_scenario(login_flow))
    login_result = tc.run(
        ["auth", "login", "--json"],
        extra_env=cleared_auth_env(tc),
    )
    _assert_login_success(
        login_result, flow_secrets(login_flow), requests=11, stderr=USING_STORED
    )
    if login_result.stderr.strip() != USING_STORED:
        raise AssertionError("explicit stored login stderr mismatch")
    _assert_sequence(login_result, FULL_LOGIN_SEQUENCE)
    if pending_path.exists():
        raise AssertionError("explicit stored login did not clear pending state")
    if (tc.breaker_file).exists():
        raise AssertionError("explicit stored login left breaker state")
    if _read_auth_step(tc) <= old_step:
        raise AssertionError("explicit stored login did not advance the authenticator step")
    _assert_saved_cookies(tc, login_flow)
    post_files = _expected_files(tc)
    if tree_files(tc.config) != post_files:
        raise AssertionError("explicit stored login config file set mismatch")
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, flow_secrets(login_flow))
    return {"requests": 1, "login_requests": 11}


@case(
    "AUTH23-status-symlink-renewal-lock",
    "symlinked renewal lock fails closed as a store error without network",
    "AUTH-23", "AUTH-19", "AUTH-21",
)
def status_symlink_renewal_lock(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N5A")
    tc.cookie_file.unlink()
    _rewind(tc)
    lock = tc.lock_file
    if lock.exists():
        lock.unlink()
    victim_bytes = b"victim-renewal-lock-SYNTH-552"
    victim = tc.root / "renewal-lock-victim.txt"
    victim.write_bytes(victim_bytes)
    victim.chmod(0o600)
    lock.symlink_to(victim)
    flow = make_flow("N5B")
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("store")
    _assert_status_failure(
        tc,
        result,
        category="store",
        cookies_present=False,
        blocked=False,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"Error: {sentence}"):
        raise AssertionError("symlinked renewal lock stderr mismatch")
    if RENEWAL_NOTICE in result.stderr:
        raise AssertionError("symlinked renewal lock announced a sign-in")
    if result.requests:
        raise AssertionError("symlinked renewal lock contacted the network")
    if victim.read_bytes() != victim_bytes:
        raise AssertionError("symlinked renewal lock modified its victim")
    if not lock.is_symlink():
        raise AssertionError("symlinked renewal lock was replaced")
    if (tc.breaker_file).exists():
        raise AssertionError("symlinked renewal lock wrote breaker state")
    if tc.cookie_file.exists():
        raise AssertionError("symlinked renewal lock saved cookies")
    if tree_files(tc.config) != _expected_files(tc, session=False):
        raise AssertionError("symlinked renewal lock config file set mismatch")
    _assert_clean(result, secrets)
    assert_no_secret_tree(tc.config, secrets)
    assert_private_tree(tc.config)
    return {"requests": 0}


@case(
    "AUTH22-status-clock-skew-blocks-renewal",
    "future authenticator step blocks automatic renewal with clock skew state",
    "AUTH-21", "AUTH-22", "AUTH-24",
)
def status_clock_skew_blocks_renewal(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N6A")
    tc.cookie_file.unlink()
    auth_path = tc.config / "authenticator.json"
    future = int(time.time() // 30) + 1000
    _rewrite_auth_step(
        tc, lambda secret: secret.__setitem__("last_step", future)
    )
    auth_before = auth_path.read_bytes()
    flow = make_flow("N6B")
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("clock_skew")
    _assert_status_failure(
        tc,
        result,
        category="clock_skew",
        cookies_present=False,
        blocked=True,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"{RENEWAL_NOTICE}\nError: {sentence}"):
        raise AssertionError("clock-skew renewal stderr mismatch")
    _assert_sequence(result, FULL_LOGIN_SEQUENCE[:4])
    _assert_clean(result, secrets)
    if auth_path.read_bytes() != auth_before:
        raise AssertionError("clock-skew renewal rewrote the authenticator")
    if tc.cookie_file.exists():
        raise AssertionError("clock-skew renewal saved cookies")
    _assert_breaker(tc, blocked=True, category="clock_skew", equal_timestamps=True)
    expected_files = _expected_files(tc, session=False, breaker=True)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("clock-skew config file set mismatch")
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": 4}


@case(
    "AUTH24-status-renewal-probe-interrupt",
    "renewal whose validation probe fails blocks as interrupt without browser fallback",
    "AUTH-24", "AUTH-21",
)
def status_renewal_probe_interrupt(tc: TargetCase) -> dict[str, Any]:
    _setup_unattended(tc, tag="N7A")
    tc.cookie_file.unlink()
    _rewind(tc)
    flow = make_flow("N7B", whoami_valid=False)
    secrets = flow_secrets(flow)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "status", "--json"])
    sentence = _renewal_error("interrupt")
    _assert_status_failure(
        tc,
        result,
        category="interrupt",
        cookies_present=False,
        blocked=True,
        message=sentence,
    )
    if canonical_message(result.stderr.strip()) != canonical_message(f"{RENEWAL_NOTICE}\nError: {sentence}"):
        raise AssertionError("probe-interrupt renewal stderr mismatch")
    if "Refreshing from browser" in result.stderr:
        raise AssertionError("failed renewal fell back to the browser")
    _assert_sequence(result, FULL_LOGIN_SEQUENCE)
    _assert_clean(result, secrets)
    if not tc.cookie_file.is_file():
        raise AssertionError("renewal did not save cookies before validation")
    _assert_saved_cookies(tc, flow)
    _assert_breaker(tc, blocked=True, category="interrupt", equal_timestamps=True)
    expected_files = _expected_files(tc, breaker=True)
    if tree_files(tc.config) != expected_files:
        raise AssertionError("probe-interrupt config file set mismatch")
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": len(result.requests)}
