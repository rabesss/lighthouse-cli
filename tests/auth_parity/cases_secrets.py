"""Explicit AUTH-26 end-to-end secret-absence parity cases."""
from __future__ import annotations

from typing import Any

from .cases_core import case
from .cases_sso import (
    AUTH_50126,
    SECRET,
    SYNTH_OTP,
    USING_STORED,
    _assert_clean,
    _assert_config_private,
    _assert_deferred,
    _assert_login_success,
    _assert_reference_error,
    _assert_reference_pending,
    _end_auth_payloads,
    _login,
    _rewind_auth,
    _setup_authenticator,
    _setup_pending_sms,
    _setup_saved_credentials,
    _stored_login,
    flow_env,
    flow_secrets,
    make_flow,
)
from .harness import (
    TargetCase,
    assert_no_secret_bytes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    tree_files,
)


@case(
    "AUTH26-secret-absence-login-error-and-deferred-verify",
    "password, cookies, tokens and OTP never appear on login error or verify",
    "AUTH-26",
    "AUTH-08",
    "AUTH-11",
    "AUTH-12",
)
def secret_absence_login_error_and_deferred_verify(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C26E", post_password="error", error_code=50126)
    flow.error_text = (
        "Invalid username or password. synthetic echo "
        f"{flow.password} {flow.cookies['d2lSessionVal']} {flow.flow_token}"
    )
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
    )
    _assert_reference_error(result, AUTH_50126, secrets=secrets, requests=3)
    _assert_clean(result, secrets)
    if tree_files(tc.config):
        raise AssertionError("failed login wrote local files containing secrets")
    assert_no_secret_tree(tc.root, secrets)
    assert_no_tmp_files(tc.root)

    deferred = make_flow("C26D")
    _setup_pending_sms(tc, deferred)
    deferred_secrets = flow_secrets(deferred, {"otp": SYNTH_OTP})
    _assert_reference_pending(tc, deferred_secrets)
    verify = tc.run(
        ["auth", "verify", SYNTH_OTP, "--json"],
        extra_env=flow_env(tc, deferred),
    )
    _assert_login_success(verify, deferred_secrets, requests=7)
    _assert_clean(verify, deferred_secrets)
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("verified login left a pending checkpoint")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("verified login saved credentials")
    assert_no_secret_text(verify.stdout, {"otp": SYNTH_OTP}, "stdout")
    assert_no_secret_text(verify.stderr, {"otp": SYNTH_OTP}, "stderr")
    assert_no_secret_bytes(tc.cookie_file.read_bytes(), {"otp": SYNTH_OTP}, "cookie file")
    assert_no_secret_tree(tc.config, deferred_secrets)
    _assert_config_private(tc, deferred_secrets)
    return {"error_requests": 3, "verify_requests": 7}


@case(
    "AUTH26-secret-absence-full-login-and-stored-signin",
    "password, cookies, SAML, TOTP secret and generated OTP never leak",
    "AUTH-26",
    "AUTH-04",
    "AUTH-09",
    "AUTH-18",
)
def secret_absence_full_login_and_stored_signin(tc: TargetCase) -> dict[str, Any]:
    flow = _setup_saved_credentials(tc, tag="C26A")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP, "authenticator_secret": SECRET})
    assert_no_secret_tree(tc.config, secrets)
    _assert_config_private(tc, secrets)

    _setup_authenticator(tc)
    _rewind_auth(tc)
    stored_flow = make_flow("C26B")
    stored_result = _stored_login(tc, stored_flow, ["--json"])
    stored_secrets = flow_secrets(
        stored_flow, {"authenticator_secret": SECRET}
    )
    _assert_login_success(
        stored_result,
        stored_secrets,
        requests=11,
        stderr=USING_STORED,
    )
    payloads = _end_auth_payloads(stored_result)
    if len(payloads) != 1 or not isinstance(payloads[0].get("AdditionalAuthData"), str):
        raise AssertionError("stored login did not submit one generated OTP")
    code = payloads[0]["AdditionalAuthData"]
    combined = {
        **stored_secrets,
        "otp": code,
        "totp_setup_otp": SYNTH_OTP,
        "password": flow.password,
        "cookie:d2lSessionVal": flow.cookies["d2lSessionVal"],
    }
    _assert_clean(stored_result, combined)
    assert_no_secret_text(stored_result.stdout, combined, "stored stdout")
    assert_no_secret_text(stored_result.stderr, combined, "stored stderr")
    assert_no_secret_bytes(tc.cookie_file.read_bytes(), {"otp": code}, "cookie file")
    assert_no_secret_tree(tc.config, combined)
    _assert_config_private(tc, combined)
    if tree_files(tc.config).count("mfa_pending.json"):
        raise AssertionError("stored login left a pending checkpoint")
    return {"full_login_requests": 11, "stored_requests": 11}
