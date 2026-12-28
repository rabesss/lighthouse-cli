"""Reference/native comparison cases for the Microsoft SSO auth commands.

Every case runs the same semantic scenario against both CLIs: request
sequence, exit codes, fixed safe messages, sealed storage invariants, state
effects and secret absence.  Only the approved D-04/D-05/D-06/D-10 interface
and state-format differences are normalized (``lh auth totp setup|remove``,
``LH_*`` environment names, the ``ok/data`` JSON envelope, target config/lock
file names, and the native AES-GCM artifact format).
"""
from __future__ import annotations

import contextlib
import datetime as _datetime
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

from .cases_core import (
    CASES,
    REF_USAGE,
    canonical_message,
    case,
    native_failure_parts,
)
from .harness import (
    CANONICAL_ORIGINS,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    WHOAMI_PATH,
    RecordedRequest,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_bytes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    parse_json_document,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
    tree_files,
)
from .sso_fixture import (
    ACS_PATH,
    AUTOLOGON,
    D2L,
    LIVE,
    LOGIN_PATH,
    MS,
    SsoFlow,
    build_sso_scenario,
    parse_form,
    request_form,
    request_json,
)
from .store_helpers import (
    matches_rfc6238_window,
    native_decrypt_artifact,
    native_rewrite_artifact,
    reference_decrypt_artifact,
    reference_rewind_authenticator_step,
    reference_rewrite_secret,
)

ORIGIN = D2L
SYNTH_OTP = "482913"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"  # pragma: allowlist secret
USER = "student@manipal.edu"
PASSWORD = "SYNTHPW-SHARED-90!x"  # pragma: allowlist secret

JSON_USAGE_ERROR = "Invalid command arguments. See --help."
SAFE_CREDENTIALS_ERROR = (
    "Credentials required. Provide LIGHTHOUSE_USERNAME/LIGHTHOUSE_PASSWORD "
    "environment variables, use encrypted saved credentials, or run interactively."
)
NO_KEY_ERROR = (
    "No encryption key source is available. Set LIGHTHOUSE_SECRETS_PASSPHRASE "
    "or configure a system keyring backend."
)
GENERIC_AUTH_ERROR = "Authentication failed. Check your credentials and try again."
AUTH_50126 = "Authentication failed (50126)."
PASSWORD_EXPIRED = (
    "Your Microsoft password has expired (50055). Change it in a browser, "
    "then sign in again with the new password."
)
STORED_CLOCK_SKEW = (
    "No fresh authenticator time step is available. Check the system clock, "
    "then run: lighthouse auth login. If this repeats with the clock right, "
    "run lighthouse auth totp-remove and lighthouse auth totp-setup first."
)
USING_STORED = "Using the stored authenticator for verification."
UNREADABLE_AUTH_WARNING = (
    "Warning: ignoring an unreadable stored authenticator "
    "(Authentication failed. Check your credentials and try again.)."
)
SIGN_IN_STORE = "Local sign-in data could not be read or written."
PORT_ERROR = "CDP port must be an integer from 1 to 65535"
TOTP_UNREADABLE = (
    "The stored authenticator could not be read. Check the system clock, "
    "then run: lighthouse auth totp-remove and lighthouse auth totp-setup"
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def make_flow(tag: str = "A", **overrides: Any) -> SsoFlow:
    overrides.setdefault("username", USER)
    overrides.setdefault("password", PASSWORD)
    return SsoFlow(tag=tag, **overrides)


def flow_env(
    tc: TargetCase,
    flow: SsoFlow,
    *,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, str | None]:
    return {
        tc.env_name("USERNAME"): flow.username if username is None else username,
        tc.env_name("PASSWORD"): flow.password if password is None else password,
    }


def cleared_auth_env(tc: TargetCase) -> dict[str, str | None]:
    return {tc.env_name("USERNAME"): None, tc.env_name("PASSWORD"): None}


def flow_secrets(flow: SsoFlow, extra: dict[str, str] | None = None) -> dict[str, str]:
    secrets = flow.sensitive()
    secrets["username"] = flow.username
    if flow.error_text:
        secrets["upstream_error_text"] = flow.error_text
    if extra:
        secrets.update(extra)
    return secrets


def totp_args(tc: TargetCase, action: str, *, json_output: bool = True) -> list[str]:
    """Map the reference TOTP spelling to the native D-04 two-word spelling."""
    if tc.is_native:
        args = ["auth", "totp", action]
    else:
        args = ["auth", f"totp-{action}"]
    if json_output:
        args.append("--json")
    return args


def _is_native_result(result: Result) -> bool:
    return result.target == "native"


def _assert_clean(result: Result, secrets: dict[str, str]) -> None:
    assert_no_secret_text(result.stdout, secrets, "stdout")
    assert_no_secret_text(result.stderr, secrets, "stderr")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError("CLI output contained a traceback")


def _assert_config_private(
    tc: TargetCase,
    secrets: dict[str, str],
    *,
    allow: set[str] | None = None,
) -> None:
    if not tc.config.exists():
        return
    assert_private_tree(tc.config, allow=allow)
    assert_no_tmp_files(tc.config)
    assert_no_secret_tree(tc.config, secrets)


def _assert_import_ok(tc: TargetCase, cookies: dict[str, str]) -> Result:
    result = tc.run(
        ["auth", "import-session", "--json"],
        stdin=json.dumps({"origin": ORIGIN, "cookies": cookies}),
    )
    if result.exit_code != 0:
        raise AssertionError(f"import-session setup exited {result.exit_code}")
    if result.requests:
        raise AssertionError("import-session setup contacted the network")
    return result


def _assert_usage_error(
    result: Result,
    *,
    json_output: bool,
    secrets: dict[str, str] | None = None,
) -> None:
    is_native = _is_native_result(result)
    if json_output:
        if result.exit_code != 1:
            raise AssertionError(f"JSON usage error exited {result.exit_code}, expected 1")
        doc = parse_json_document(result.stdout)
        if is_native:
            if doc != {
                "ok": False,
                "error": {"code": "usage", "message": JSON_USAGE_ERROR},
            }:
                raise AssertionError("native JSON usage D-06 envelope mismatch")
        elif doc != {"error": JSON_USAGE_ERROR}:
            raise AssertionError("reference JSON usage error record mismatch")
    else:
        if result.exit_code != 2:
            raise AssertionError(f"human usage error exited {result.exit_code}, expected 2")
        if result.stdout.strip():
            raise AssertionError("human usage error wrote stdout")
    stderr = result.stderr.strip()
    if "Usage:" not in stderr or canonical_message(JSON_USAGE_ERROR) not in canonical_message(stderr):
        raise AssertionError("usage error stderr lacks Usage or safe error sentence")
    if secrets:
        _assert_clean(result, secrets)
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError("usage error leaked a traceback")
    if result.requests:
        raise AssertionError("usage error contacted the network")


def _assert_reference_error(
    result: Result,
    message: str,
    *,
    secrets: dict[str, str] | None = None,
    stderr_prefixes: tuple[str, ...] = (),
    requests: int | None = None,
) -> dict[str, Any]:
    if result.exit_code != 1:
        raise AssertionError(f"auth error exited {result.exit_code}, expected 1")
    doc = parse_json_document(result.stdout)
    is_native = _is_native_result(result)
    if is_native:
        error_message, _code, _details = native_failure_parts(doc, details="optional")
        if canonical_message(error_message) != canonical_message(message):
            raise AssertionError("native auth error JSON message mismatch")
    elif doc != {"success": False, "error": message}:
        raise AssertionError("reference auth error JSON shape/message mismatch")
    expected_stderr = "\n".join([*stderr_prefixes, f"Error: {message}"])
    if canonical_message(result.stderr.strip()) != canonical_message(expected_stderr):
        raise AssertionError("auth error stderr mismatch")
    if secrets is not None:
        _assert_clean(result, secrets)
    if requests is not None and len(result.requests) != requests:
        raise AssertionError(
            f"expected {requests} fixture requests, saw {len(result.requests)}"
        )
    return doc


def _assert_login_success(
    result: Result,
    secrets: dict[str, str],
    *,
    requests: int | None = None,
    stderr: str = "",
) -> dict[str, Any]:
    if result.exit_code != 0:
        raise AssertionError(f"login exited {result.exit_code}")
    if canonical_message(result.stderr.strip()) != canonical_message(stderr):
        raise AssertionError("successful login stderr mismatch")
    doc = parse_json_document(result.stdout)
    is_native = _is_native_result(result)
    if is_native:
        if (
            not isinstance(doc, dict)
            or set(doc) != {"ok", "data"}
            or doc.get("ok") is not True
            or not isinstance(doc.get("data"), dict)
            or set(doc["data"]) != {"cookies"}
        ):
            raise AssertionError("native login success D-06 envelope mismatch")
        names = doc["data"]["cookies"]
    else:
        if not isinstance(doc, dict) or doc.get("success") is not True:
            raise AssertionError("reference login success JSON lacks success=true")
        if set(doc) != {"success", "cookies"}:
            raise AssertionError("reference login success JSON keys mismatch")
        names = doc.get("cookies")
    if (
        not isinstance(names, list)
        or len(names) != 4
        or set(names) != set(COOKIE_NAMES)
        or len(set(names)) != 4
    ):
        raise AssertionError("login success cookie names mismatch")
    _assert_clean(result, secrets)
    if requests is not None and len(result.requests) != requests:
        raise AssertionError(
            f"expected {requests} fixture requests, saw {len(result.requests)}"
        )
    return doc


def _assert_deferred(
    result: Result,
    message: str,
    recovery: str,
    secrets: dict[str, str],
    *,
    requests: int = 4,
    stderr_prefix: str = "",
) -> dict[str, Any]:
    if result.exit_code != 0:
        raise AssertionError(f"deferred login exited {result.exit_code}")
    doc = parse_json_document(result.stdout)
    is_native = _is_native_result(result)
    if is_native:
        if (
            not isinstance(doc, dict)
            or set(doc) != {"ok", "data"}
            or doc.get("ok") is not True
            or not isinstance(doc.get("data"), dict)
            or set(doc["data"]) != {"mfa_pending", "message", "recovery"}
            or doc["data"].get("mfa_pending") is not True
        ):
            raise AssertionError("native deferred login D-06 envelope mismatch")
        actual_message = doc["data"].get("message")
        actual_recovery = doc["data"].get("recovery")
    else:
        if not isinstance(doc, dict) or set(doc) != {
            "success", "mfa_pending", "message", "recovery"
        } or doc.get("success") is not False or doc.get("mfa_pending") is not True:
            raise AssertionError("reference deferred login JSON shape mismatch")
        actual_message = doc.get("message")
        actual_recovery = doc.get("recovery")
    if canonical_message(actual_message or "") != canonical_message(message):
        raise AssertionError("deferred login message mismatch")
    if canonical_message(actual_recovery or "") != canonical_message(recovery):
        raise AssertionError("deferred login recovery mismatch")
    expected_stderr = f"Error: {message}"
    if stderr_prefix:
        expected_stderr = f"{stderr_prefix}\n{expected_stderr}"
    if canonical_message(result.stderr.strip()) != canonical_message(expected_stderr):
        raise AssertionError("deferred login stderr mismatch")
    _assert_clean(result, secrets)
    if len(result.requests) != requests:
        raise AssertionError(
            f"expected {requests} fixture requests, saw {len(result.requests)}"
        )
    return doc


def _assert_success_payload(
    result: Result,
    data_expected: dict[str, Any],
    *,
    stderr: str = "",
) -> dict[str, Any]:
    if result.exit_code != 0:
        raise AssertionError(f"command exited {result.exit_code}")
    if canonical_message(result.stderr.strip()) != canonical_message(stderr):
        raise AssertionError("successful command stderr mismatch")
    doc = parse_json_document(result.stdout)
    if _is_native_result(result):
        expected_doc = {"ok": True, "data": data_expected}
    else:
        expected_doc = {"success": True, **data_expected}
    if doc != expected_doc:
        raise AssertionError("successful command JSON payload mismatch")
    return doc


def _sig(request: RecordedRequest) -> tuple[str, str, str]:
    return (request.method, request.canonical_origin, request.path)


def _request_sigs(result: Result) -> list[tuple[str, str, str]]:
    return [_sig(request) for request in result.requests]


def _assert_sequence(
    result: Result,
    expected: list[tuple[str, str, str]],
    *,
    exact: bool = True,
) -> None:
    actual = _request_sigs(result)
    if exact:
        if actual != expected:
            raise AssertionError("fixture request sequence mismatch")
        return
    position = 0
    for signature in expected:
        while position < len(actual) and actual[position] != signature:
            position += 1
        if position == len(actual):
            raise AssertionError("expected fixture request was not observed in order")
        position += 1


FULL_LOGIN_SEQUENCE: list[tuple[str, str, str]] = [
    ("GET", D2L, LOGIN_PATH),
    ("GET", MS, "/common/oauth2/authorize"),
    ("POST", MS, "/common/login"),
    ("POST", MS, "/common/SAS/BeginAuth"),
    ("POST", MS, "/common/SAS/EndAuth"),
    ("POST", MS, "/common/SAS/ProcessAuth"),
    ("POST", D2L, ACS_PATH),
    ("GET", D2L, f"{ACS_PATH}/1"),
    ("GET", D2L, f"{ACS_PATH}/2"),
    ("GET", D2L, f"{ACS_PATH}/3"),
    ("GET", D2L, WHOAMI_PATH),
]

PENDING_VERIFY_SEQUENCE: list[tuple[str, str, str]] = [
    ("POST", MS, "/common/SAS/EndAuth"),
    ("POST", MS, "/common/SAS/ProcessAuth"),
    ("POST", D2L, ACS_PATH),
    ("GET", D2L, f"{ACS_PATH}/1"),
    ("GET", D2L, f"{ACS_PATH}/2"),
    ("GET", D2L, f"{ACS_PATH}/3"),
    ("GET", D2L, WHOAMI_PATH),
]


def _find_requests(
    result: Result,
    method: str,
    path: str,
    *,
    origin: str | None = None,
) -> list[RecordedRequest]:
    return [
        request
        for request in result.requests
        if request.method == method
        and request.path == path
        and (origin is None or request.canonical_origin == origin)
    ]


def _assert_auth_method(result: Result, method: str, path: str, expected_id: str) -> None:
    matches = _find_requests(result, method, path, origin=MS)
    if not matches:
        raise AssertionError(f"missing {method} {path}")
    payload = request_json(matches[-1])
    if payload.get("AuthMethodId") != expected_id:
        raise AssertionError("selected MFA AuthMethodId mismatch")


def _end_auth_payloads(result: Result) -> list[dict[str, Any]]:
    return [
        request_json(request)
        for request in result.requests
        if request.method == "POST"
        and request.path == "/common/SAS/EndAuth"
        and request.canonical_origin == MS
    ]


def _login(
    tc: TargetCase,
    flow: SsoFlow,
    args: list[str],
    *,
    env: dict[str, str | None] | None = None,
    stdin: bytes | str = b"",
    reset: bool = True,
    passphrase: str | None = DEFAULT_PASSPHRASE,
    timeout: float = 30.0,
) -> Result:
    if reset:
        tc.fixture.reset(build_sso_scenario(flow))
    supplied_env = flow_env(tc, flow) if env is None else env
    return tc.run(
        ["auth", "login", *args],
        stdin=stdin,
        passphrase=passphrase,
        extra_env=supplied_env,
        timeout=timeout,
    )


def _assert_reference_pending(tc: TargetCase, secrets: dict[str, str]) -> Path:
    path = tc.config / "mfa_pending.json"
    if not path.is_file():
        raise AssertionError("deferred login did not save an MFA pending checkpoint")
    assert_modes(path, 0o600)
    if tc.is_native:
        metadata, _payload = native_decrypt_artifact(path, DEFAULT_PASSPHRASE)
        if metadata.get("purpose") != "mfa_pending":
            raise AssertionError("native pending artifact purpose mismatch")
    assert_no_secret_tree(tc.config, secrets)
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)
    return path


def _decrypt_artifact(
    tc: TargetCase, path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    if tc.is_native:
        return native_decrypt_artifact(path, DEFAULT_PASSPHRASE)
    return reference_decrypt_artifact(path, DEFAULT_PASSPHRASE)


def _assert_saved_session(
    tc: TargetCase,
    cookies: dict[str, str],
    *,
    extracted_at_unix: int | None = None,
) -> None:
    path = tc.cookie_file
    if not path.is_file():
        raise AssertionError("saved session artifact is missing")
    assert_modes(path, 0o600)
    blob = path.read_bytes()
    for value in cookies.values():
        if value.encode() in blob:
            raise AssertionError("saved session artifact exposed a cookie value")
    metadata, secret = _decrypt_artifact(tc, path)
    if secret.get("cookies") != cookies:
        raise AssertionError("saved cookies do not match the authenticated session")
    if tc.is_native:
        if metadata.get("purpose") != "session":
            raise AssertionError("native session artifact purpose mismatch")
        if metadata.get("origin") != ORIGIN or secret.get("origin") != ORIGIN:
            raise AssertionError("native session artifact origin binding mismatch")
        if type(secret.get("extracted_at_unix")) is not int:
            raise AssertionError("native session artifact lacks extracted_at_unix")
        if extracted_at_unix is not None and secret["extracted_at_unix"] != extracted_at_unix:
            raise AssertionError("native session extracted_at_unix mismatch")
    else:
        if D2L.encode() in blob:
            raise AssertionError("reference saved cookie file embedded plaintext origin")
        if "extracted_at" not in metadata:
            raise AssertionError("saved cookie metadata lacks extracted_at")


def _assert_saved_credentials(tc: TargetCase, username: str, password: str) -> None:
    path = tc.config / "credentials.json"
    if not path.is_file():
        raise AssertionError("saved credentials file was not written")
    assert_modes(path, 0o600)
    metadata, secret = _decrypt_artifact(tc, path)
    if tc.is_native and metadata.get("purpose") != "credentials":
        raise AssertionError("native credentials artifact purpose mismatch")
    if secret != {"username": username, "password": password}:
        raise AssertionError("saved credentials payload mismatch")


def _setup_saved_credentials(
    tc: TargetCase,
    *,
    tag: str = "A",
    username: str = USER,
    password: str = PASSWORD,
) -> SsoFlow:
    flow = make_flow(tag, username=username, password=password)
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--save-credentials", "--json"],
    )
    _assert_login_success(result, flow_secrets(flow), requests=11)
    _assert_saved_credentials(tc, username, password)
    _assert_saved_session(tc, flow.cookies)
    return flow


def _setup_authenticator(tc: TargetCase, username: str = USER) -> None:
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    if result.exit_code != 0:
        raise AssertionError(f"totp-setup setup exited {result.exit_code}")
    if result.requests:
        raise AssertionError("totp-setup setup contacted the network")
    if result.stderr.strip():
        raise AssertionError("totp-setup setup wrote stderr")
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"configured": True}}:
            raise AssertionError("native totp-setup D-06 envelope mismatch")
    elif doc != {"success": True, "configured": True}:
        raise AssertionError("reference totp-setup JSON mismatch")
    metadata, secret = _decrypt_artifact(tc, tc.config / "authenticator.json")
    if tc.is_native and metadata.get("purpose") != "authenticator":
        raise AssertionError("native authenticator artifact purpose mismatch")
    if secret.get("username") != username:
        raise AssertionError("totp-setup setup username mismatch")
    if not tc.is_native and metadata != {
        "kind": "totp",
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    }:
        raise AssertionError("totp-setup setup metadata mismatch")
    if secret.get("secret") != SECRET:
        raise AssertionError("totp-setup setup secret mismatch")
    if type(secret.get("last_step")) is not int:
        raise AssertionError("totp-setup did not store integer last_step")


def _setup_stored_login(tc: TargetCase) -> SsoFlow:
    flow = _setup_saved_credentials(tc)
    _setup_authenticator(tc)
    return flow


def _stored_login(tc: TargetCase, flow: SsoFlow, args: list[str]) -> Result:
    tc.fixture.reset(build_sso_scenario(flow))
    return tc.run(
        ["auth", "login", *args],
        extra_env=cleared_auth_env(tc),
    )


def _read_auth_step(tc: TargetCase) -> int:
    _metadata, secret = _decrypt_artifact(tc, tc.config / "authenticator.json")
    step = secret.get("last_step")
    if type(step) is not int:
        raise AssertionError("stored authenticator lacks integer last_step")
    return step


def _rewrite_auth_step(tc: TargetCase, mutator: Any) -> None:
    path = tc.config / "authenticator.json"
    if tc.is_native:
        native_rewrite_artifact(path, DEFAULT_PASSPHRASE, mutator)
    else:
        reference_rewrite_secret(path, DEFAULT_PASSPHRASE, mutator)


def _rewind_auth(tc: TargetCase) -> int:
    current_step = int(time.time() // 30)
    _rewrite_auth_step(
        tc,
        lambda secret: secret.__setitem__("last_step", max(0, current_step - 1)),
    )
    return _read_auth_step(tc)


def _setup_pending_sms(
    tc: TargetCase,
    flow: SsoFlow,
    *,
    passphrase: str | None = DEFAULT_PASSPHRASE,
) -> Result:
    result = _login(
        tc,
        flow,
        ["--mfa-method", "sms", "--json"],
        passphrase=passphrase,
    )
    _assert_deferred(
        result,
        "Verification code sent.",
        "lighthouse auth verify <code>",
        flow_secrets(flow),
        requests=4,
    )
    _assert_reference_pending(tc, flow_secrets(flow))
    assert_no_secret_tree(tc.config, flow_secrets(flow))
    return result


# ---------------------------------------------------------------------------
# AUTH-04 credential resolution and validation
# ---------------------------------------------------------------------------


@case("AUTH04-login-noninteractive-missing-credentials", "non-TTY missing credentials refuse before network", "AUTH-04", "AUTH-11")
def login_noninteractive_missing_credentials(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C4A")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "login", "--json"],
        extra_env=cleared_auth_env(tc),
    )
    _assert_reference_error(result, SAFE_CREDENTIALS_ERROR, requests=0)
    if tree_files(tc.config):
        raise AssertionError("credential refusal created files")
    return {"requests": 0}


@case("AUTH04-login-password-flag-json", "JSON rejects removed --password flag without echo", "AUTH-04", "AUTH-11")
def login_password_flag_json(tc: TargetCase) -> dict[str, Any]:
    secret = "SYNTH-PASSWORD-FLAG-LEAK-9931"  # pragma: allowlist secret
    flow = make_flow("C4B")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "login", "--password", secret, "--json"],
        extra_env=flow_env(tc, flow),
    )
    _assert_usage_error(result, json_output=True, secrets={"password": secret})
    if tc.config.exists():
        raise AssertionError("JSON usage error created a config directory")
    return {"requests": 0}


@case("AUTH04-login-password-flag-human", "human rejects removed --password flag with exit 2", "AUTH-04", "AUTH-11")
def login_password_flag_human(tc: TargetCase) -> dict[str, Any]:
    secret = "SYNTH-PASSWORD-FLAG-HUMAN-8832"  # pragma: allowlist secret
    flow = make_flow("C4C")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "login", "--password", secret],
        extra_env=flow_env(tc, flow),
    )
    _assert_usage_error(result, json_output=False, secrets={"password": secret})
    if tc.config.exists():
        raise AssertionError("human usage error created a config directory")
    return {"requests": 0}


@case("AUTH04-login-env-and-user-precedence", "flag username overrides env; env password still used", "AUTH-04", "AUTH-05")
def login_env_and_user_precedence(tc: TargetCase) -> dict[str, Any]:
    env_flow = make_flow("C4D")
    result = _login(
        tc,
        env_flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
    )
    _assert_login_success(result, flow_secrets(env_flow), requests=11)
    password_posts = _find_requests(result, "POST", "/common/login", origin=MS)
    if len(password_posts) != 1:
        raise AssertionError("expected one password POST for env login")
    form = parse_form(password_posts[0].body)
    if form.get("loginfmt") != env_flow.username or form.get("login") != env_flow.username:
        raise AssertionError("env username was not sent in password POST")

    flag_username = "flag.user@manipal.edu"
    flow = make_flow("C4E", username=flag_username)
    result = _login(
        tc,
        flow,
        ["--user", flag_username, "--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
        env={
            tc.env_name("USERNAME"): "env.user@manipal.edu",
            tc.env_name("PASSWORD"): flow.password,
        },
    )
    _assert_login_success(result, flow_secrets(flow), requests=11)
    password_posts = _find_requests(result, "POST", "/common/login", origin=MS)
    form = parse_form(password_posts[-1].body)
    if form.get("loginfmt") != flag_username:
        raise AssertionError("--user did not take precedence over env username")
    return {"requests": 22}


@case("AUTH04-login-saved-credentials-and-empty-flag", "saved credentials fallback and empty --user skips env", "AUTH-04", "AUTH-09")
def login_saved_credentials_and_empty_flag(tc: TargetCase) -> dict[str, Any]:
    stored_username = "stored.user@manipal.edu"
    _setup_saved_credentials(tc, tag="C4F", username=stored_username)

    flow = make_flow("C4G", username=stored_username)
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
        env=cleared_auth_env(tc),
    )
    _assert_login_success(result, flow_secrets(flow), requests=11)
    form = parse_form(_find_requests(result, "POST", "/common/login", origin=MS)[-1].body)
    if form.get("loginfmt") != stored_username:
        raise AssertionError("saved credentials username was not used")

    flow = make_flow("C4H", username=stored_username)
    result = _login(
        tc,
        flow,
        ["--user", "", "--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
        env={
            tc.env_name("USERNAME"): "env.should.skip@manipal.edu",
            tc.env_name("PASSWORD"): flow.password,
        },
    )
    _assert_login_success(result, flow_secrets(flow), requests=11)
    form = parse_form(_find_requests(result, "POST", "/common/login", origin=MS)[-1].body)
    if form.get("loginfmt") == "env.should.skip@manipal.edu":
        raise AssertionError("empty --user did not skip env username")
    if form.get("loginfmt") != stored_username:
        raise AssertionError("empty --user did not fall through to saved credentials")
    return {"requests": 33}


# ---------------------------------------------------------------------------
# AUTH-05 pure-HTTP SSO protocol
# ---------------------------------------------------------------------------


@case("AUTH05-login-inline-app-success", "inline app TOTP login exchanges SAML and saves cookies", "AUTH-05", "AUTH-07", "AUTH-10", "AUTH-11")
def login_inline_app_success(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5A")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
    )
    _assert_login_success(result, secrets, requests=11)
    _assert_sequence(result, FULL_LOGIN_SEQUENCE)
    _assert_auth_method(result, "POST", "/common/SAS/BeginAuth", "PhoneAppOTP")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("inline TOTP was not submitted once in EndAuth")
    form = parse_form(_find_requests(result, "POST", "/common/login", origin=MS)[0].body)
    if form.get("loginfmt") != flow.username or form.get("passwd") != flow.password:
        raise AssertionError("password POST form did not carry the flow credentials")
    assert_no_secret_text(result.stdout, {"otp": SYNTH_OTP}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": SYNTH_OTP}, "stderr")
    _assert_saved_session(tc, flow.cookies)
    _assert_config_private(tc, secrets)
    assert_no_secret_bytes(tc.cookie_file.read_bytes(), {"otp": SYNTH_OTP}, "cookie file")
    expected_files = sorted([tc.cookie_file.name, tc.lock_file.name])
    if tree_files(tc.config) != expected_files:
        raise AssertionError("fresh inline login left unexpected config files")
    assert_modes(tc.lock_file, 0o600)
    return {"requests": 11}


@case("AUTH05-login-bad-password-sanitized", "bad password reports fixed 50126 message only", "AUTH-05", "AUTH-11")
def login_bad_password_sanitized(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow(
        "C5B",
        post_password="error",  # pragma: allowlist secret
        error_code=50126,
        error_text="upstream-private-text-STUDENT@EXAMPLE.INVALID",
    )
    secrets = flow_secrets(flow)
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(result, AUTH_50126, secrets=secrets, requests=3)
    _assert_sequence(
        result,
        [
            ("GET", D2L, LOGIN_PATH),
            ("GET", MS, "/common/oauth2/authorize"),
            ("POST", MS, "/common/login"),
        ],
    )
    if tree_files(tc.config):
        raise AssertionError("failed password POST wrote local files")
    return {"requests": 3}


@case("AUTH05-login-password-503-generic", "password HTTP 503 collapses to generic fallback", "AUTH-05", "AUTH-11")
def login_password_503_generic(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5C", status_overrides={"password": 503})
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(result, GENERIC_AUTH_ERROR, secrets=flow_secrets(flow), requests=3)
    if tree_files(tc.config):
        raise AssertionError("HTTP 503 login wrote local files")
    return {"requests": 3}


@case("AUTH05-login-unexpected-page-generic", "unexpected post-password page collapses to generic error", "AUTH-05", "AUTH-11")
def login_unexpected_page_generic(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5D", post_password="unexpected")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(result, GENERIC_AUTH_ERROR, secrets=flow_secrets(flow), requests=3)
    if tree_files(tc.config):
        raise AssertionError("unexpected page login wrote local files")
    return {"requests": 3}


@case("AUTH05-login-password-expired", "ConvergedChangePassword reports fixed 50055 message", "AUTH-05", "AUTH-11")
def login_password_expired(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5E", post_password="password_expired")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(result, PASSWORD_EXPIRED, secrets=flow_secrets(flow), requests=3)
    if tree_files(tc.config):
        raise AssertionError("expired-password login wrote local files")
    return {"requests": 3}


@case("AUTH05-login-sso-reload-interstitial", "sso_reload re-POSTs echoed credentials once", "AUTH-05")
def login_sso_reload_interstitial(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5F", post_password="sso_reload", reload_next="mfa")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, flow_secrets(flow), requests=12)
    login_posts = _find_requests(result, "POST", "/common/login", origin=MS)
    if len(login_posts) != 2:
        raise AssertionError("sso_reload did not re-POST the password form once")
    if "sso_reload=True" not in login_posts[1].query:
        raise AssertionError("sso_reload re-POST did not carry sso_reload=True")
    reload_form = parse_form(login_posts[1].body)
    if reload_form.get("passwd") != flow.password:
        raise AssertionError("sso_reload did not echo the credential form")
    signatures = _request_sigs(result)
    reload_index = signatures.index(("POST", MS, "/common/login"), 3)
    begin_index = signatures.index(("POST", MS, "/common/SAS/BeginAuth"))
    if not reload_index < begin_index:
        raise AssertionError("sso_reload POST did not precede BeginAuth")
    return {"requests": 12}


@case("AUTH05-login-kmsi-interrupt", "KMSI interrupt is submitted before MFA", "AUTH-05")
def login_kmsi_interrupt(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5G", post_password="kmsi", kmsi_next="mfa")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, flow_secrets(flow), requests=12)
    _assert_sequence(result, [("POST", MS, "/common/kmsi")], exact=False)
    if not _find_requests(result, "POST", "/common/SAS/BeginAuth", origin=MS):
        raise AssertionError("KMSI path did not reach BeginAuth")
    return {"requests": 12}


@case("AUTH05-login-hiddenform-interstitial", "hiddenform auto-submit is followed after ProcessAuth", "AUTH-05")
def login_hiddenform_interstitial(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5H", process_auth="hiddenform", hiddenform_next="saml")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, flow_secrets(flow), requests=12)
    _assert_sequence(result, [("POST", MS, "/common/hiddenform")], exact=False)
    return {"requests": 12}


@case("AUTH05-login-samlrequest-interstitial", "SAMLRequest redirect page is followed through", "AUTH-05")
def login_samlrequest_interstitial(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5I", process_auth="samlrequest")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, flow_secrets(flow), requests=12)
    _assert_sequence(result, [("GET", MS, "/common/samlrequest")], exact=False)
    return {"requests": 12}


@case("AUTH05-login-prep-http-bootstrap", "HTTP username bootstrap sequence replaces Playwright", "AUTH-05")
def login_prep_http_bootstrap(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C5J", include_prep=True)
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(
        result,
        flow_secrets(flow),
        requests=17,
        stderr=(
            ""
            if tc.is_native
            else "Playwright username bootstrap unavailable; using the pure-HTTP flow."
        ),
    )
    signatures = _request_sigs(result)
    required_order = [
        ("GET", LIVE, "/Me.htm"),
        ("GET", AUTOLOGON, "/common/winauth/ssoprobe"),
        ("POST", MS, "/common/instrumentation/dssostatus"),
        ("POST", MS, "/common/GetCredentialType"),
        ("GET", AUTOLOGON, "/common/winauth/ssoprobe"),
        ("POST", MS, "/common/instrumentation/dssostatus"),
        ("POST", MS, "/common/login"),
    ]
    position = 0
    for signature in required_order:
        try:
            position = signatures.index(signature, position) + 1
        except ValueError:
            raise AssertionError("HTTP bootstrap request sequence mismatch") from None
    if signatures[-1] != ("GET", D2L, WHOAMI_PATH):
        raise AssertionError("HTTP bootstrap login did not end with whoami")
    ssoprobe = _find_requests(result, "GET", "/common/winauth/ssoprobe", origin=AUTOLOGON)
    if len(ssoprobe) != 2 or not ssoprobe[1].query.startswith("client-request-id="):
        raise AssertionError("ssoprobe queries mismatch")
    return {"requests": len(result.requests)}


# ---------------------------------------------------------------------------
# AUTH-06 MFA selection and AUTH-13 mfa-methods
# ---------------------------------------------------------------------------


def _defer_case(tc: TargetCase, tag: str, args: list[str], message: str, recovery: str, auth_id: str) -> dict[str, Any]:
    flow = make_flow(tag)
    secrets = flow_secrets(flow, {"recovery_code_placeholder": SYNTH_OTP})
    result = _login(tc, flow, [*args, "--json"])
    _assert_deferred(result, message, recovery, secrets)
    _assert_auth_method(result, "POST", "/common/SAS/BeginAuth", auth_id)
    if _find_requests(result, "POST", "/common/SAS/EndAuth", origin=MS):
        raise AssertionError("deferred login unexpectedly called EndAuth")
    _assert_reference_pending(tc, secrets)
    return {"requests": 4}


@case("AUTH06-login-defer-auto-sms", "auto method with four proofs defers as SMS", "AUTH-06", "AUTH-08", "AUTH-11")
def login_defer_auto_sms(tc: TargetCase) -> dict[str, Any]:
    return _defer_case(
        tc,
        "C6A",
        [],
        "Verification code sent.",
        "lighthouse auth verify <code>",
        "OneWaySMS",
    )


@case("AUTH06-login-defer-push", "push defers as codeless approval", "AUTH-06", "AUTH-08")
def login_defer_push(tc: TargetCase) -> dict[str, Any]:
    return _defer_case(
        tc,
        "C6B",
        ["--mfa-method", "push"],
        "Authenticator approval requested.",
        "lighthouse auth verify ok",
        "PhoneAppNotification",
    )


@case("AUTH06-login-defer-call", "call defers with safe voice approval message", "AUTH-06", "AUTH-08")
def login_defer_call(tc: TargetCase) -> dict[str, Any]:
    return _defer_case(
        tc,
        "C6C",
        ["--mfa-method", "call"],
        "Voice approval call started.",
        "lighthouse auth verify ok",
        "TwoWayVoiceMobile",
    )


@case("AUTH06-login-defer-app", "app without code defers with current-app-code hint", "AUTH-06", "AUTH-08")
def login_defer_app(tc: TargetCase) -> dict[str, Any]:
    return _defer_case(
        tc,
        "C6D",
        ["--mfa-method", "app"],
        "Authenticator code required.",
        "lighthouse auth verify <current-app-code>",
        "PhoneAppOTP",
    )


@case("AUTH06-login-method-unavailable", "requested method missing stops before BeginAuth", "AUTH-06", "AUTH-11")
def login_method_unavailable(tc: TargetCase) -> dict[str, Any]:
    sms_only = [dict(make_flow("C6E").proofs[0])]
    flow = make_flow("C6E", proofs=sms_only)
    result = _login(tc, flow, ["--mfa-method", "app", "--json"])
    _assert_reference_error(
        result,
        "Requested MFA method is not available. Use --mfa-method auto or choose.",
        secrets=flow_secrets(flow),
        requests=3,
    )
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("method-unavailable login saved pending state")
    return {"requests": 3}


@case("AUTH06-login-choose-noninteractive", "non-TTY choose refuses before BeginAuth", "AUTH-06", "AUTH-11")
def login_choose_noninteractive(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C6F")
    result = _login(tc, flow, ["--mfa-method", "choose", "--json"])
    _assert_reference_error(
        result,
        "Multiple MFA methods are available; choose one with --mfa-method.",
        secrets=flow_secrets(flow),
        requests=3,
    )
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("choose refusal saved pending state")
    return {"requests": 3}


@case("AUTH06-login-invalid-mfa-method-env", "invalid env MFA method refuses before network", "AUTH-06", "AUTH-04")
def login_invalid_mfa_method_env(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C6G")
    result = _login(
        tc,
        flow,
        ["--json"],
        env={**flow_env(tc, flow), tc.env_name("MFA_METHOD"): "bogus"},
    )
    _assert_reference_error(
        result,
        "Invalid MFA method. Use auto, sms, app, call, push, or choose.",
        secrets=flow_secrets(flow),
        requests=0,
    )
    if tree_files(tc.config):
        raise AssertionError("invalid MFA method created local files")
    return {"requests": 0}


@case("AUTH06-login-invalid-mfa-method-cli", "invalid CLI MFA choice yields sanitized JSON usage", "AUTH-06", "AUTH-11")
def login_invalid_mfa_method_cli(tc: TargetCase) -> dict[str, Any]:
    bad = "SYNTH-BOGUS-METHOD-7741"
    flow = make_flow("C6H")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "login", "--mfa-method", bad, "--json"],
        extra_env=flow_env(tc, flow),
    )
    _assert_usage_error(result, json_output=True, secrets={"bad_method": bad})
    if tc.config.exists():
        raise AssertionError("JSON usage failure created config directory")
    return {"requests": 0}


@case("AUTH06-login-begin-auth-failure", "BeginAuth failure uses fixed MFA setup message", "AUTH-06", "AUTH-11")
def login_begin_auth_failure(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow(
        "C6I",
        begin_auth_ok=False,
        begin_auth_message="upstream begin failure SYNTHBEGINFAIL-882",
    )
    secrets = flow_secrets(flow, {"begin_message": flow.begin_auth_message})
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        "MFA setup failed. Try a different --mfa-method.",
        secrets=secrets,
        requests=4,
    )
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("BeginAuth failure saved pending state")
    return {"requests": 4}


@case("AUTH06-login-legacy-mfa-form", "legacy MFA form accepts app TOTP through otc field", "AUTH-06", "AUTH-07")
def login_legacy_mfa_form(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C6J", post_password="legacy_mfa", legacy_mfa_next="saml")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, secrets, requests=9)
    legacy_posts = _find_requests(result, "POST", "/common/legacy-mfa", origin=MS)
    if len(legacy_posts) != 1:
        raise AssertionError("legacy MFA form was not submitted once")
    if parse_form(legacy_posts[0].body).get("otc") != SYNTH_OTP:
        raise AssertionError("legacy MFA form otc mismatch")
    if _find_requests(result, "POST", "/common/SAS/BeginAuth", origin=MS):
        raise AssertionError("legacy MFA form unexpectedly called BeginAuth")
    assert_no_secret_text(result.stdout, {"otp": SYNTH_OTP}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": SYNTH_OTP}, "stderr")
    return {"requests": 9}


@case("AUTH13-mfa-methods-converged-json", "mfa-methods lists safe converged labels and stops before BeginAuth", "AUTH-13", "AUTH-06")
def mfa_methods_converged_json(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C13A")
    secrets = flow_secrets(
        flow,
        {
            "raw_phone": "+91 90000 11111",
            "upstream_display": "Text code (SMS or WhatsApp) +91 90000 11111",
        },
    )
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "mfa-methods", "--json"], extra_env=flow_env(tc, flow))
    expected_methods = [
        {
            "id": "OneWaySMS",
            "method": "sms",
            "display": "Text code (SMS or WhatsApp): ***1111",
            "is_default": False,
        },
        {
            "id": "PhoneAppOTP",
            "method": "app",
            "display": "Microsoft Authenticator code",
            "is_default": False,
        },
        {
            "id": "PhoneAppNotification",
            "method": "push",
            "display": "Microsoft Authenticator approval",
            "is_default": False,
        },
        {
            "id": "TwoWayVoiceMobile",
            "method": "call",
            "display": "Voice call to mobile: ***1111",
            "is_default": False,
        },
    ]
    _assert_success_payload(
        result,
        {"page": "converged", "methods": expected_methods},
    )
    _assert_clean(result, secrets)
    if len(result.requests) != 3 or _find_requests(result, "POST", "/common/SAS/BeginAuth", origin=MS):
        raise AssertionError("mfa-methods did not stop before BeginAuth")
    return {"requests": 3, "methods": 4}


@case("AUTH13-mfa-methods-legacy-json", "mfa-methods reports legacy_form without methods", "AUTH-13")
def mfa_methods_legacy_json(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C13B", post_password="legacy_mfa")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "mfa-methods", "--json"], extra_env=flow_env(tc, flow))
    _assert_success_payload(result, {"page": "legacy_form", "methods": []})
    _assert_clean(result, flow_secrets(flow))
    if len(result.requests) != 3 or _find_requests(result, "POST", "/common/SAS/BeginAuth", origin=MS):
        raise AssertionError("legacy mfa-methods made unexpected requests")
    return {"requests": 3}


@case("AUTH13-mfa-methods-no-mfa-json", "mfa-methods reports no_mfa for direct SAML sign-in", "AUTH-13")
def mfa_methods_no_mfa_json(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C13C", post_password="saml")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "mfa-methods", "--json"], extra_env=flow_env(tc, flow))
    _assert_success_payload(result, {"page": "no_mfa", "methods": []})
    _assert_clean(result, flow_secrets(flow))
    if len(result.requests) != 3:
        raise AssertionError("no-MFA mfa-methods made unexpected requests")
    return {"requests": 3}


@case("AUTH13-mfa-methods-human", "mfa-methods human output uses safe labels", "AUTH-13")
def mfa_methods_human(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C13D")
    secrets = flow_secrets(flow, {"raw_phone": "+91 90000 11111"})
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "mfa-methods"], extra_env=flow_env(tc, flow))
    if result.exit_code != 0 or result.stderr.strip():
        raise AssertionError("human mfa-methods failed")
    if "MFA methods registered on this account:" not in result.stdout:
        raise AssertionError("human mfa-methods header missing")
    for expected in (
        "Text code (SMS or WhatsApp): ***1111",
        "Microsoft Authenticator code",
        "Microsoft Authenticator approval",
        "Voice call to mobile: ***1111",
    ):
        if expected not in result.stdout:
            raise AssertionError("human mfa-methods omitted a safe label")
    _assert_clean(result, secrets)
    if len(result.requests) != 3:
        raise AssertionError("human mfa-methods made unexpected requests")
    return {"requests": 3}


@case("AUTH13-mfa-methods-error-sanitized", "mfa-methods sanitizes bad-password failure", "AUTH-13", "AUTH-11")
def mfa_methods_error_sanitized(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow(
        "C13E",
        post_password="error",
        error_code=50126,
        error_text="upstream mfa error text SYNTHMFAERR-239",
    )
    secrets = flow_secrets(flow, {"mfa_error": flow.error_text})
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(["auth", "mfa-methods", "--json"], extra_env=flow_env(tc, flow))
    _assert_reference_error(result, AUTH_50126, secrets=secrets, requests=3)
    return {"requests": 3}


# ---------------------------------------------------------------------------
# AUTH-07 TOTP inputs
# ---------------------------------------------------------------------------


@case("AUTH07-login-totp-stdin-sms", "--totp - reads one fresh code after BeginAuth", "AUTH-07", "AUTH-06")
def login_totp_stdin_sms(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C7A")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(
        tc,
        flow,
        ["--mfa-method", "sms", "--totp", "-", "--json"],
        stdin=SYNTH_OTP + "\n",
    )
    _assert_login_success(result, secrets, requests=11)
    _assert_auth_method(result, "POST", "/common/SAS/BeginAuth", "OneWaySMS")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("stdin SMS code was not submitted through EndAuth")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("inline --totp - login left a pending checkpoint")
    assert_no_secret_text(result.stdout, {"otp": SYNTH_OTP}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": SYNTH_OTP}, "stderr")
    assert_no_secret_bytes(tc.cookie_file.read_bytes(), {"otp": SYNTH_OTP}, "cookie file")
    return {"requests": 11}


@case("AUTH07-login-totp-normalized", "offline app TOTP is stripped before submission", "AUTH-07")
def login_totp_normalized(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C7B")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", f"  {SYNTH_OTP}  ", "--json"])
    _assert_login_success(result, secrets, requests=11)
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("normalized TOTP submission mismatch")
    return {"requests": 11}


@case("AUTH07-login-totp-empty", "empty literal --totp refuses before network", "AUTH-07", "AUTH-11")
def login_totp_empty(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C7C")
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", "", "--json"])
    _assert_reference_error(
        result,
        "2FA code cannot be empty.",
        secrets=flow_secrets(flow),
        requests=0,
    )
    if tree_files(tc.config):
        raise AssertionError("empty TOTP created local files")
    return {"requests": 0}


@case("AUTH07-login-totp-sms-literal-rejected", "literal --totp cannot target SMS challenge", "AUTH-07", "AUTH-06")
def login_totp_sms_literal_rejected(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C7D")
    result = _login(tc, flow, ["--mfa-method", "sms", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        "--totp cannot be used with the selected MFA method.",
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=0,
    )
    if tree_files(tc.config):
        raise AssertionError("rejected SMS TOTP created local files")
    return {"requests": 0}


@case("AUTH07-login-totp-codeless-rejected", "literal or stdin --totp cannot target codeless methods", "AUTH-07", "AUTH-06")
def login_totp_codeless_rejected(tc: TargetCase) -> dict[str, Any]:
    for method, args in (
        ("call", ["--mfa-method", "call", "--totp", SYNTH_OTP, "--json"]),
        ("push", ["--mfa-method", "push", "--totp", "-", "--json"]),
    ):
        flow = make_flow(f"C7E{method[0].upper()}")
        result = _login(tc, flow, args, stdin=(SYNTH_OTP + "\n") if "-" in args else b"")
        _assert_reference_error(
            result,
            "--mfa-method is codeless; do not use --totp.",
            secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
            requests=0,
        )
    if tree_files(tc.config):
        raise AssertionError("rejected codeless TOTP created local files")
    return {"requests": 0}


@case("AUTH07-login-totp-choose-generic", "literal --totp with choose collapses to generic error", "AUTH-07", "AUTH-06")
def login_totp_choose_generic(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C7F")
    result = _login(tc, flow, ["--mfa-method", "choose", "--totp", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        GENERIC_AUTH_ERROR,
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=0,
    )
    if tree_files(tc.config):
        raise AssertionError("choose TOTP rejection created local files")
    return {"requests": 0}


# ---------------------------------------------------------------------------
# AUTH-08 / AUTH-12 two-step login and verify
# ---------------------------------------------------------------------------


@case("AUTH08-login-defer-verify-success", "verify completes the same challenge and never saves credentials", "AUTH-08", "AUTH-12")
def login_defer_verify_success(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8A")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    _setup_pending_sms(tc, flow)
    result = tc.run(
        ["auth", "verify", SYNTH_OTP, "--json"],
        extra_env=flow_env(tc, flow),
    )
    _assert_login_success(result, secrets, requests=7)
    _assert_sequence(result, PENDING_VERIFY_SEQUENCE)
    _assert_auth_method(result, "POST", "/common/SAS/EndAuth", "OneWaySMS")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("verify did not submit the code to the pending challenge")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("successful verify left a pending checkpoint")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("verify saved credentials")
    assert_no_secret_text(result.stdout, {"otp": SYNTH_OTP}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": SYNTH_OTP}, "stderr")
    assert_no_secret_bytes(tc.cookie_file.read_bytes(), {"otp": SYNTH_OTP}, "cookie file")
    _assert_config_private(tc, secrets)
    return {"requests": 7}


@case("AUTH08-verify-no-pending-before-key", "no pending wins over missing key source", "AUTH-08", "AUTH-12", "AUTH-18")
def verify_no_pending_before_key(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8B")
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "verify", SYNTH_OTP, "--json"],
        passphrase=None,
    )
    _assert_reference_error(
        result,
        "No pending MFA session. Run: lighthouse auth login --mfa-method sms",
        secrets=flow_secrets(flow),
        requests=0,
    )
    if tree_files(tc.config):
        raise AssertionError("no-pending verify created local files")
    return {"requests": 0}


@case("AUTH08-verify-empty-code", "empty verify code refuses before key/pending lookup", "AUTH-08", "AUTH-12")
def verify_empty_code(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8C")
    result = tc.run(["auth", "verify", "", "--json"], passphrase=None)
    _assert_reference_error(
        result,
        "2FA code cannot be empty.",
        secrets=flow_secrets(flow),
        requests=0,
    )
    return {"requests": 0}


@case("AUTH08-verify-pending-without-key", "encrypted pending without key reports key source", "AUTH-08", "AUTH-12", "AUTH-18")
def verify_pending_without_key(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8D")
    _setup_pending_sms(tc, flow)
    pending = tc.config / "mfa_pending.json"
    before = pending.read_bytes()
    result = tc.run(
        ["auth", "verify", SYNTH_OTP, "--json"],
        passphrase=None,
    )
    _assert_reference_error(
        result,
        NO_KEY_ERROR,
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=0,
    )
    if pending.read_bytes() != before:
        raise AssertionError("verify without key altered the pending checkpoint")
    return {"requests": 0}


@case("AUTH08-login-resume-matching-method", "login --totp resumes a matching pending app challenge", "AUTH-08", "AUTH-07", "AUTH-12")
def login_resume_matching_method(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8E")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    first = _login(tc, flow, ["--mfa-method", "app", "--json"])
    _assert_deferred(
        first,
        "Authenticator code required.",
        "lighthouse auth verify <current-app-code>",
        flow_secrets(flow),
        requests=4,
    )
    _assert_auth_method(first, "POST", "/common/SAS/BeginAuth", "PhoneAppOTP")
    _assert_reference_pending(tc, flow_secrets(flow))
    result = tc.run(
        ["auth", "login", "--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
        extra_env=flow_env(tc, flow),
    )
    _assert_login_success(result, secrets, requests=7)
    _assert_sequence(result, PENDING_VERIFY_SEQUENCE)
    _assert_auth_method(result, "POST", "/common/SAS/EndAuth", "PhoneAppOTP")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("resumed login did not submit the app code through EndAuth")
    if _find_requests(result, "POST", "/common/SAS/BeginAuth", origin=MS):
        raise AssertionError("matching pending resume issued a second BeginAuth")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("resumed login left the pending checkpoint")
    return {"requests": 7}


@case("AUTH08-login-stale-mismatch-method", "fresh login ignores and clears stale mismatched pending", "AUTH-08", "AUTH-09")
def login_stale_mismatch_method(tc: TargetCase) -> dict[str, Any]:
    old_flow = make_flow("C8F")
    _setup_pending_sms(tc, old_flow)
    new_flow = make_flow("C8G")
    secrets = flow_secrets(new_flow)
    result = _login(
        tc,
        new_flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
    )
    _assert_login_success(result, secrets, requests=11)
    _assert_sequence(result, FULL_LOGIN_SEQUENCE)
    _assert_auth_method(result, "POST", "/common/SAS/BeginAuth", "PhoneAppOTP")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("successful fresh login did not clear stale pending")
    return {"requests": 11}


@case("AUTH08-verify-rejected-clears-pending", "rejected EndAuth clears pending and reports fixed message", "AUTH-08", "AUTH-12")
def verify_rejected_clears_pending(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow(
        "C8H",
        end_auth_responses=[{"Success": False, "Retry": False, "ResultValue": "invalid"}],
    )
    _setup_pending_sms(tc, flow)
    result = tc.run(["auth", "verify", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        "2FA verification failed. Request a new code and try again.",
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=1,
    )
    if _request_sigs(result) != [("POST", MS, "/common/SAS/EndAuth")]:
        raise AssertionError("rejected verify made unexpected requests")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("rejected EndAuth did not clear pending")
    if tc.cookie_file.exists():
        raise AssertionError("rejected verify saved cookies")
    return {"requests": 1}


@case("AUTH08-verify-process-password-expired", "verify ProcessAuth password-expiry reports 50055 and clears pending", "AUTH-08", "AUTH-12", "AUTH-05")
def verify_process_password_expired(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8I")
    _setup_pending_sms(tc, flow)
    flow.process_auth = "password_expired"
    result = tc.run(["auth", "verify", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        PASSWORD_EXPIRED,
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=2,
    )
    if _request_sigs(result) != [
        ("POST", MS, "/common/SAS/EndAuth"),
        ("POST", MS, "/common/SAS/ProcessAuth"),
    ]:
        raise AssertionError("expired-password verify sequence mismatch")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("expired-password ProcessAuth did not clear pending")
    if tc.cookie_file.exists():
        raise AssertionError("expired-password verify saved cookies")
    return {"requests": 2}


@case("AUTH08-verify-end-auth-503", "verify EndAuth HTTP 503 reports generic fallback safely", "AUTH-08", "AUTH-12")
def verify_end_auth_503(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C8J")
    _setup_pending_sms(tc, flow)
    flow.status_overrides["end"] = 503
    result = tc.run(["auth", "verify", SYNTH_OTP, "--json"])
    _assert_reference_error(
        result,
        GENERIC_AUTH_ERROR,
        secrets=flow_secrets(flow, {"otp": SYNTH_OTP}),
        requests=1,
    )
    if _request_sigs(result) != [("POST", MS, "/common/SAS/EndAuth")]:
        raise AssertionError("EndAuth 503 made unexpected requests")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("EndAuth 503 did not clear pending")
    return {"requests": 1}


@case("AUTH12-verify-human-success", "human verify completes pending and reports success", "AUTH-12", "AUTH-11")
def verify_human_success(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C12A")
    _setup_pending_sms(tc, flow)
    result = tc.run(["auth", "verify", SYNTH_OTP])
    if result.exit_code != 0:
        raise AssertionError(f"human verify exited {result.exit_code}")
    if result.stdout.strip() != "Login complete. Session saved and verified.":
        raise AssertionError("human verify success text mismatch")
    if result.stderr.strip():
        raise AssertionError("human verify success wrote stderr")
    _assert_clean(result, flow_secrets(flow, {"otp": SYNTH_OTP}))
    if len(result.requests) != 7:
        raise AssertionError("human verify request count mismatch")
    if (tc.config / "mfa_pending.json").exists() or (tc.config / "credentials.json").exists():
        raise AssertionError("human verify left pending or credentials state")
    return {"requests": 7}


# ---------------------------------------------------------------------------
# AUTH-09 stored authenticator opt-in
# ---------------------------------------------------------------------------


@case("AUTH09-stored-login-default", "stored authenticator signs in without flags and advances step", "AUTH-09", "AUTH-21", "AUTH-22", "AUTH-27")
def stored_login_default(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9A")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    old_step = _read_auth_step(tc)
    before_credentials = (tc.config / "credentials.json").read_bytes()
    before_step_time = int(time.time() // 30)
    flow = make_flow("C9B")
    secrets = flow_secrets(flow)
    result = _stored_login(tc, flow, ["--json"])
    _assert_login_success(result, secrets, requests=11, stderr=USING_STORED)
    if result.stderr.strip() != USING_STORED:
        raise AssertionError("stored login stderr notice mismatch")
    _assert_sequence(result, FULL_LOGIN_SEQUENCE)
    _assert_auth_method(result, "POST", "/common/SAS/BeginAuth", "PhoneAppOTP")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1:
        raise AssertionError("stored login did not submit exactly one EndAuth")
    code = payloads[0].get("AdditionalAuthData")
    if not isinstance(code, str) or not matches_rfc6238_window(SECRET, code, time.time()):
        raise AssertionError("stored login code does not match RFC 6238 window")
    assert_no_secret_text(result.stdout, {"otp": code}, "stdout")
    assert_no_secret_text(result.stderr, {"otp": code}, "stderr")
    new_step = _read_auth_step(tc)
    if new_step <= old_step or new_step not in {before_step_time, before_step_time + 1}:
        raise AssertionError("stored authenticator step did not advance to the current step")
    if (tc.config / "credentials.json").read_bytes() != before_credentials:
        raise AssertionError("stored login without --save-credentials rewrote credentials")
    if (tc.breaker_file).exists():
        raise AssertionError("successful stored login left breaker state")
    _assert_saved_session(tc, flow.cookies)
    _assert_config_private(tc, secrets)
    return {"requests": 11}


@case("AUTH09-stored-login-explicit-app", "explicit --mfa-method app still uses stored authenticator", "AUTH-09")
def stored_login_explicit_app(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9C")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    flow = make_flow("C9D")
    result = _stored_login(tc, flow, ["--mfa-method", "app", "--json"])
    _assert_login_success(result, flow_secrets(flow), requests=11, stderr=USING_STORED)
    if result.stderr.strip() != USING_STORED:
        raise AssertionError("explicit app stored login notice mismatch")
    if len(_end_auth_payloads(result)) != 1:
        raise AssertionError("explicit app stored login EndAuth count mismatch")
    return {"requests": 11}


@case("AUTH09-stored-login-explicit-sms-person-driven", "explicit SMS keeps the person-driven deferred flow", "AUTH-09")
def stored_login_explicit_sms(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9E")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    old_step = _read_auth_step(tc)
    flow = make_flow("C9F")
    result = _stored_login(tc, flow, ["--mfa-method", "sms", "--json"])
    _assert_deferred(
        result,
        "Verification code sent.",
        "lighthouse auth verify <code>",
        flow_secrets(flow),
        requests=4,
    )
    if USING_STORED in result.stderr:
        raise AssertionError("explicit SMS login used the stored authenticator")
    if _read_auth_step(tc) != old_step:
        raise AssertionError("explicit SMS login consumed an authenticator step")
    if not (tc.config / "mfa_pending.json").is_file():
        raise AssertionError("explicit SMS login did not save pending state")
    return {"requests": 4}


@case("AUTH09-stored-login-literal-totp-bypasses", "literal --totp bypasses the stored authenticator", "AUTH-09", "AUTH-07")
def stored_login_literal_totp(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9G")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    old_step = _read_auth_step(tc)
    flow = make_flow("C9H")
    result = _stored_login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"])
    _assert_login_success(result, flow_secrets(flow, {"otp": SYNTH_OTP}), requests=11)
    if USING_STORED in result.stderr:
        raise AssertionError("literal --totp login used the stored authenticator")
    payloads = _end_auth_payloads(result)
    if len(payloads) != 1 or payloads[0].get("AdditionalAuthData") != SYNTH_OTP:
        raise AssertionError("literal --totp EndAuth payload mismatch")
    if _read_auth_step(tc) != old_step:
        raise AssertionError("literal --totp login advanced the stored authenticator")
    return {"requests": 11}


@case("AUTH09-stored-login-username-mismatch", "stored authenticator is not used for a different username", "AUTH-09", "AUTH-04")
def stored_login_username_mismatch(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9I")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    old_step = _read_auth_step(tc)
    other = "other.student@manipal.edu"
    flow = make_flow("C9J", username=other, password=PASSWORD)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        ["auth", "login", "--user", other, "--mfa-method", "app", "--json"],
        extra_env={**cleared_auth_env(tc), tc.env_name("PASSWORD"): PASSWORD},
    )
    _assert_deferred(
        result,
        "Authenticator code required.",
        "lighthouse auth verify <current-app-code>",
        flow_secrets(flow),
        requests=4,
    )
    if USING_STORED in result.stderr:
        raise AssertionError("stored authenticator was used for a mismatched username")
    if _read_auth_step(tc) != old_step:
        raise AssertionError("mismatched username consumed the stored authenticator")
    return {"requests": 4}


@case("AUTH09-stored-login-unreadable-warning", "unreadable authenticator warns and falls back to person flow", "AUTH-09", "AUTH-19")
def stored_login_unreadable(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9K")
    auth_path = tc.config / "authenticator.json"
    corrupt = b'{"corrupt": true}'
    auth_path.write_bytes(corrupt)
    auth_path.chmod(0o600)
    flow = make_flow("C9L")
    result = _stored_login(tc, flow, ["--json"])
    _assert_deferred(
        result,
        "Verification code sent.",
        "lighthouse auth verify <code>",
        flow_secrets(flow),
        requests=4,
        stderr_prefix=UNREADABLE_AUTH_WARNING,
    )
    if USING_STORED in result.stderr:
        raise AssertionError("unreadable authenticator still attempted stored sign-in")
    if auth_path.read_bytes() != corrupt:
        raise AssertionError("unreadable authenticator file was modified")
    if (tc.breaker_file).exists():
        raise AssertionError("unreadable authenticator recorded breaker state")
    return {"requests": 4}


@case("AUTH09-stored-login-clears-pending", "successful stored login clears a stale two-step pending", "AUTH-09", "AUTH-08")
def stored_login_clears_pending(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9M")
    _setup_authenticator(tc)
    pending_flow = make_flow("C9N")
    result = _login(
        tc,
        pending_flow,
        ["--mfa-method", "sms", "--json"],
        env=cleared_auth_env(tc),
    )
    _assert_deferred(
        result,
        "Verification code sent.",
        "lighthouse auth verify <code>",
        flow_secrets(pending_flow),
        requests=4,
    )
    if not (tc.config / "mfa_pending.json").is_file():
        raise AssertionError("pending setup failed")
    _rewind_auth(tc)
    flow = make_flow("C9O")
    result = _stored_login(tc, flow, ["--json"])
    _assert_login_success(result, flow_secrets(flow), requests=11, stderr=USING_STORED)
    if result.stderr.strip() != USING_STORED:
        raise AssertionError("stored login clearing pending stderr mismatch")
    if (tc.config / "mfa_pending.json").exists():
        raise AssertionError("stored login did not clear stale pending")
    return {"requests": 11}


@case("AUTH09-stored-login-clock-skew", "stored authenticator clock skew blocks and is removable", "AUTH-09", "AUTH-21", "AUTH-22", "AUTH-27")
def stored_login_clock_skew(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9P")
    _setup_authenticator(tc)
    future = int(time.time() // 30) + 1000

    def set_future(secret: dict[str, Any]) -> None:
        secret["last_step"] = future

    auth_path = tc.config / "authenticator.json"
    _rewrite_auth_step(tc, set_future)
    auth_before = auth_path.read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    flow = make_flow("C9Q")
    result = _stored_login(tc, flow, ["--json"])
    _assert_reference_error(
        result,
        STORED_CLOCK_SKEW,
        secrets=flow_secrets(flow),
        stderr_prefixes=(USING_STORED,),
        requests=4,
    )
    if auth_path.read_bytes() != auth_before:
        raise AssertionError("clock skew changed the authenticator artifact")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("clock skew changed the saved cookies")
    state_path = tc.breaker_file
    if not state_path.is_file():
        raise AssertionError("clock skew did not record breaker state")
    doc = read_json_file(state_path)
    if (
        not isinstance(doc, dict)
        or set(doc) != {"v", "blocked", "category", "since", "last_attempt"}
        or doc.get("v") != 1
        or doc.get("blocked") is not True
        or doc.get("category") != "clock_skew"
    ):
        raise AssertionError("clock skew breaker state shape mismatch")
    assert_modes(state_path, 0o600)
    removal = tc.run(totp_args(tc, "remove"))
    _assert_success_payload(removal, {"removed": True})
    if state_path.exists() or auth_path.exists():
        raise AssertionError("totp-remove did not clear authenticator and breaker")
    assert_no_secret_text(removal.stdout, flow_secrets(flow), "stdout")
    _assert_clean(removal, flow_secrets(flow))
    return {"requests": 4}


@case("AUTH09-stored-login-failure-breaker", "stored login password failure records credentials_rejected", "AUTH-09", "AUTH-21")
def stored_login_failure_breaker(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9R")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    cookies_before = tc.cookie_file.read_bytes()
    flow = make_flow(
        "C9S",
        post_password="error",
        error_code=50126,
        error_text="upstream rejected SYNTHREJECT-119",
    )
    result = _stored_login(tc, flow, ["--json"])
    _assert_reference_error(
        result,
        "Microsoft rejected the username or password. Run: lighthouse auth login --save-credentials",
        secrets=flow_secrets(flow),
        stderr_prefixes=(USING_STORED,),
        requests=3,
    )
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("failed stored login rewrote cookies")
    state_path = tc.breaker_file
    if not state_path.is_file():
        raise AssertionError("failed stored login did not record breaker state")
    doc = read_json_file(state_path)
    if (
        not isinstance(doc, dict)
        or set(doc) != {"v", "blocked", "category", "since", "last_attempt"}
        or doc.get("v") != 1
        or doc.get("blocked") is not True
        or doc.get("category") != "credentials_rejected"
    ):
        raise AssertionError("stored login failure breaker shape mismatch")
    return {"requests": 3}


@case("AUTH09-stored-login-clears-breaker", "explicit stored login bypasses and clears a blocked breaker", "AUTH-09", "AUTH-21")
def stored_login_clears_breaker(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C9T")
    _setup_authenticator(tc)
    _rewind_auth(tc)
    state_path = tc.breaker_file
    now = _datetime.datetime.now(_datetime.timezone.utc).isoformat()
    state_path.write_text(
        json.dumps(
            {
                "v": 1,
                "blocked": True,
                "category": "credentials_rejected",
                "since": now,
                "last_attempt": now,
            }
        ),
        encoding="utf-8",
    )
    state_path.chmod(0o600)
    flow = make_flow("C9U")
    result = _stored_login(tc, flow, ["--json"])
    _assert_login_success(result, flow_secrets(flow), requests=11, stderr=USING_STORED)
    if result.stderr.strip() != USING_STORED:
        raise AssertionError("breaker-clearing stored login stderr mismatch")
    if state_path.exists():
        raise AssertionError("successful stored login did not clear breaker state")
    return {"requests": 11}


# ---------------------------------------------------------------------------
# AUTH-10 save ordering / lock / explicit relogin
# ---------------------------------------------------------------------------


@case("AUTH10-login-save-credentials-commit", "--save-credentials writes cookies then sealed credentials", "AUTH-10", "AUTH-05")
def login_save_credentials_commit(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C10A")
    secrets = flow_secrets(flow)
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--save-credentials", "--json"],
    )
    _assert_login_success(result, secrets, requests=11)
    expected_files = sorted([tc.cookie_file.name, "credentials.json", tc.lock_file.name])
    if tree_files(tc.config) != expected_files:
        raise AssertionError("save-credentials config file set mismatch")
    for name in expected_files:
        assert_modes(tc.config / name, 0o600)
    _assert_config_private(tc, secrets)
    _assert_saved_credentials(tc, flow.username, flow.password)
    _assert_saved_session(tc, flow.cookies)
    return {"requests": 11}


@case("AUTH10-login-invalid-session-no-credentials", "failed whoami keeps sealed cookies but never saves credentials", "AUTH-10", "AUTH-11")
def login_invalid_session_no_credentials(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C10B", whoami_valid=False)
    secrets = flow_secrets(flow)
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--save-credentials", "--json"],
    )
    _assert_reference_error(
        result,
        "Login completed but session verification failed. Try: lighthouse auth login",
        secrets=secrets,
        requests=11,
    )
    if not tc.cookie_file.is_file():
        raise AssertionError("failed verification expected sealed cookies to be written first")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("failed verification saved credentials")
    _assert_saved_session(tc, flow.cookies)
    _assert_config_private(tc, secrets)
    return {"requests": 11}


@case("AUTH10-login-symlink-lock-no-save", "unusable sign-in lock saves neither cookies nor credentials", "AUTH-10", "AUTH-23", "AUTH-19")
def login_symlink_lock_no_save(tc: TargetCase) -> dict[str, Any]:
    tc.config.mkdir(mode=0o700)
    victim = tc.root / "lock-victim.txt"
    victim.write_bytes(b"victim-lock-bytes-SYNTH-551")
    victim.chmod(0o600)
    lock = tc.lock_file
    lock.symlink_to(victim)
    flow = make_flow("C10C")
    secrets = flow_secrets(flow)
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--save-credentials", "--json"],
    )
    _assert_reference_error(result, SIGN_IN_STORE, secrets=secrets, requests=10)
    if victim.read_bytes() != b"victim-lock-bytes-SYNTH-551":
        raise AssertionError("symlink lock modified its victim file")
    if tree_files(tc.config) != [tc.lock_file.name]:
        raise AssertionError("lock failure created unexpected config files")
    if lock.is_symlink() is False:
        raise AssertionError("symlink lock was replaced")
    if _find_requests(result, "GET", WHOAMI_PATH, origin=D2L):
        raise AssertionError("lock failure still probed whoami")
    _assert_clean(result, secrets)
    return {"requests": 10}


@case("AUTH10-login-explicit-when-valid-cookies", "explicit login replaces previously valid cookies", "AUTH-10", "AUTH-01")
def login_explicit_when_valid_cookies(tc: TargetCase) -> dict[str, Any]:
    old_cookies = synthetic_cookies("C10OLD")
    _assert_import_ok(tc, old_cookies)
    flow = make_flow("C10D")
    result = _login(
        tc,
        flow,
        ["--mfa-method", "app", "--totp", SYNTH_OTP, "--json"],
    )
    _assert_login_success(result, flow_secrets(flow), requests=11)
    _assert_saved_session(tc, flow.cookies)
    if flow.cookies == old_cookies:
        raise AssertionError("explicit login kept old cookies")
    return {"requests": 11}


# ---------------------------------------------------------------------------
# AUTH-11 human output
# ---------------------------------------------------------------------------


@case("AUTH11-login-human-success", "human login prints concise success without cookie values", "AUTH-11")
def login_human_success(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C11A")
    secrets = flow_secrets(flow, {"otp": SYNTH_OTP})
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP])
    if result.exit_code != 0:
        raise AssertionError(f"human login exited {result.exit_code}")
    if result.stdout.strip() != "Login complete. Session saved and verified.":
        raise AssertionError("human login success output mismatch")
    if result.stderr.strip():
        raise AssertionError("human login success wrote stderr")
    _assert_clean(result, secrets)
    for name in COOKIE_NAMES:
        if name in result.stdout:
            raise AssertionError("human login printed cookie names")
    if len(result.requests) != 11:
        raise AssertionError("human login request count mismatch")
    return {"requests": 11}


@case("AUTH11-login-human-deferred", "human deferred login prints message and Fix hint", "AUTH-11", "AUTH-06")
def login_human_deferred(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow("C11B")
    result = _login(tc, flow, ["--mfa-method", "sms"])
    if result.exit_code != 0:
        raise AssertionError(f"human deferred login exited {result.exit_code}")
    expected = "Verification code sent.\nFix: lighthouse auth verify <code>"
    if canonical_message(result.stdout.strip()) != canonical_message(expected):
        raise AssertionError("human deferred output mismatch")
    if result.stderr.strip():
        raise AssertionError("human deferred login wrote stderr")
    _assert_clean(result, flow_secrets(flow))
    if not (tc.config / "mfa_pending.json").is_file():
        raise AssertionError("human deferred login did not save pending state")
    return {"requests": 4}


@case("AUTH11-login-human-failure", "human login failure is a single sanitized stderr line", "AUTH-11", "AUTH-05")
def login_human_failure(tc: TargetCase) -> dict[str, Any]:
    flow = make_flow(
        "C11C",
        post_password="error",
        error_code=50126,
        error_text="upstream human text SYNTHHUMAN-661 student@example.invalid",
    )
    result = _login(tc, flow, ["--mfa-method", "app", "--totp", SYNTH_OTP])
    if result.exit_code != 1:
        raise AssertionError("human failed login exit code mismatch")
    if result.stdout.strip():
        raise AssertionError("human failed login wrote stdout")
    if canonical_message(result.stderr.strip()) != canonical_message(f"Error: {AUTH_50126}"):
        raise AssertionError("human failed login stderr mismatch")
    _assert_clean(result, flow_secrets(flow, {"otp": SYNTH_OTP}))
    if len(result.requests) != 3:
        raise AssertionError("human failed login request count mismatch")
    return {"requests": 3}


# ---------------------------------------------------------------------------
# AUTH-14 TOTP setup
# ---------------------------------------------------------------------------


@case("AUTH14-totp-setup-success", "totp-setup seals bound secret, reserves step and clears breaker", "AUTH-14", "AUTH-27")
def totp_setup_success(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C14A")
    state_path = tc.breaker_file
    now = _datetime.datetime.now(_datetime.timezone.utc).isoformat()
    state_path.write_text(
        json.dumps(
            {
                "v": 1,
                "blocked": True,
                "category": "credentials_rejected",
                "since": now,
                "last_attempt": now,
            }
        ),
        encoding="utf-8",
    )
    state_path.chmod(0o600)
    before_step = int(time.time() // 30)
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    after_step = int(time.time() // 30)
    _assert_success_payload(result, {"configured": True})
    if result.requests:
        raise AssertionError("totp-setup contacted the network")
    _assert_clean(result, {"secret": SECRET})
    auth_path = tc.config / "authenticator.json"
    assert_modes(auth_path, 0o600)
    metadata, secret = _decrypt_artifact(tc, auth_path)
    if tc.is_native:
        if metadata.get("purpose") != "authenticator":
            raise AssertionError("native authenticator artifact purpose mismatch")
    elif metadata != {"kind": "totp", "algorithm": "SHA1", "digits": 6, "period": 30}:
        raise AssertionError("totp-setup metadata mismatch")
    if secret.get("username") != USER or secret.get("secret") != SECRET:
        raise AssertionError("totp-setup secret binding mismatch")
    step = secret.get("last_step")
    if type(step) is not int or step not in {before_step, after_step}:
        raise AssertionError("totp-setup did not reserve the current time step")
    if state_path.exists():
        raise AssertionError("totp-setup did not clear breaker state")
    _assert_config_private(tc, {"secret": SECRET})
    assert_no_secret_bytes(auth_path.read_bytes(), {"secret": SECRET}, "authenticator file")
    return {"reserved_step": step}


@case("AUTH14-totp-setup-otpauth-uri", "totp-setup accepts a valid SHA1/6/30 otpauth URI", "AUTH-14", "AUTH-27")
def totp_setup_otpauth_uri(tc: TargetCase) -> dict[str, Any]:
    uri = (
        "otpauth://totp/Lighthouse:student?secret="
        f"{SECRET}&issuer=Lighthouse&algorithm=SHA1&digits=6&period=30"
    )
    _setup_saved_credentials(tc, tag="C14B")
    result = tc.run(totp_args(tc, "setup"), stdin=uri + "\n")
    _assert_success_payload(result, {"configured": True})
    _assert_clean(result, {"secret": SECRET})
    metadata, secret = _decrypt_artifact(tc, tc.config / "authenticator.json")
    if tc.is_native:
        if metadata.get("purpose") != "authenticator":
            raise AssertionError("native authenticator artifact purpose mismatch")
    elif metadata.get("algorithm") != "SHA1":
        raise AssertionError("otpauth URI stored parameters mismatch")
    if secret.get("secret") != SECRET:
        raise AssertionError("otpauth URI stored secret mismatch")
    return {"configured": True}


@case("AUTH14-totp-setup-no-saved-credentials", "totp-setup requires saved credentials after preflight", "AUTH-14", "AUTH-11")
def totp_setup_no_saved_credentials(tc: TargetCase) -> dict[str, Any]:
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    _assert_reference_error(
        result,
        "No saved credentials. Run: lighthouse auth login --save-credentials",
        secrets={"secret": SECRET},
        requests=0,
    )
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("totp-setup without creds wrote an authenticator")
    return {"requests": 0}


@case("AUTH14-totp-setup-no-key-before-creds", "missing key source is reported before missing credentials", "AUTH-14", "AUTH-18")
def totp_setup_no_key_before_creds(tc: TargetCase) -> dict[str, Any]:
    result = tc.run(
        totp_args(tc, "setup"),
        stdin=SECRET + "\n",
        passphrase=None,
    )
    _assert_reference_error(
        result,
        NO_KEY_ERROR,
        secrets={"secret": SECRET},
        requests=0,
    )
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("totp-setup without key wrote an authenticator")
    return {"requests": 0}


@case("AUTH14-totp-setup-rejects-invalid-secrets", "totp-setup rejects bad base32 and URI parameters without echo", "AUTH-14", "AUTH-27")
def totp_setup_rejects_invalid_secrets(tc: TargetCase) -> dict[str, Any]:
    bad_inputs = [
        ("not-base32!SYNTHBAD-991", "The authenticator secret is not valid base32."),
        ("", "The authenticator secret is empty."),
        (
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
            "Only otpauth://totp URIs with SHA1, 6 digits and a 30-second period are supported.",
        ),
        (
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
            "The otpauth:// URI could not be read.",
        ),
    ]
    _setup_saved_credentials(tc, tag="C14C")
    credentials_before = (tc.config / "credentials.json").read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    for raw, expected in bad_inputs:
        result = tc.run(totp_args(tc, "setup"), stdin=raw + "\n")
        _assert_reference_error(
            result,
            expected,
            secrets={"secret": SECRET, "bad_input": raw} if raw else {"secret": SECRET},
            requests=0,
        )
        if (tc.config / "authenticator.json").exists():
            raise AssertionError("invalid secret created an authenticator file")
    if (tc.config / "credentials.json").read_bytes() != credentials_before:
        raise AssertionError("invalid totp-setup modified credentials")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("invalid totp-setup modified cookies")
    _assert_config_private(tc, {"secret": SECRET})
    return {"rejected": len(bad_inputs)}


@case("AUTH14-totp-setup-rejects-cli-secret", "totp-setup never accepts the secret as a CLI argument", "AUTH-14", "AUTH-27")
def totp_setup_rejects_cli_secret(tc: TargetCase) -> dict[str, Any]:
    argument_secret = "SYNTH-CLI-SECRET-ASSIGNMENT-554"  # pragma: allowlist secret
    _setup_saved_credentials(tc, tag="C14D")
    credentials_before = (tc.config / "credentials.json").read_bytes()
    result = tc.run([*totp_args(tc, "setup"), argument_secret])
    _assert_usage_error(result, json_output=True, secrets={"secret": argument_secret})
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("CLI secret argument created an authenticator")
    if (tc.config / "credentials.json").read_bytes() != credentials_before:
        raise AssertionError("CLI secret argument modified credentials")
    return {"requests": 0}


@case("AUTH14-totp-setup-unreadable-existing", "totp-setup refuses to replace an unreadable authenticator", "AUTH-14", "AUTH-19")
def totp_setup_unreadable_existing(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C14E")
    auth_path = tc.config / "authenticator.json"
    corrupt = b'{"corrupt": true}'
    auth_path.write_bytes(corrupt)
    auth_path.chmod(0o600)
    credentials_before = (tc.config / "credentials.json").read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    _assert_reference_error(
        result,
        TOTP_UNREADABLE,
        secrets={"secret": SECRET},
        requests=0,
    )
    if auth_path.read_bytes() != corrupt:
        raise AssertionError("totp-setup replaced an unreadable authenticator")
    if (tc.config / "credentials.json").read_bytes() != credentials_before:
        raise AssertionError("failed totp-setup modified credentials")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("failed totp-setup modified cookies")
    return {"requests": 0}


@case("AUTH14-totp-setup-keeps-newer-step", "re-storing the same key preserves the newer reserved step", "AUTH-14", "AUTH-27")
def totp_setup_keeps_newer_step(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C14F")
    _setup_authenticator(tc)
    future = int(time.time() // 30) + 1000

    def set_future(secret: dict[str, Any]) -> None:
        secret["last_step"] = future

    auth_path = tc.config / "authenticator.json"
    _rewrite_auth_step(tc, set_future)
    state_path = tc.breaker_file
    now = _datetime.datetime.now(_datetime.timezone.utc).isoformat()
    state_path.write_text(
        json.dumps(
            {
                "v": 1,
                "blocked": True,
                "category": "clock_skew",
                "since": now,
                "last_attempt": now,
            }
        ),
        encoding="utf-8",
    )
    state_path.chmod(0o600)
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    _assert_success_payload(result, {"configured": True})
    if result.requests:
        raise AssertionError("re-storing authenticator contacted the network")
    if _read_auth_step(tc) != future:
        raise AssertionError("re-storing same authenticator lost the newer step")
    if state_path.exists():
        raise AssertionError("re-storing authenticator did not clear breaker")
    _assert_clean(result, {"secret": SECRET})
    return {"kept_step": future}


@case("AUTH14-totp-setup-symlink-lock", "totp-setup rejects unusable sign-in lock without storing", "AUTH-14", "AUTH-23")
def totp_setup_symlink_lock(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C14G")
    lock = tc.lock_file
    victim = tc.root / "totp-lock-victim.txt"
    victim.write_bytes(b"totp-victim-bytes-SYNTH-227")
    victim.chmod(0o600)
    lock.unlink()
    lock.symlink_to(victim)
    credentials_before = (tc.config / "credentials.json").read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    result = tc.run(totp_args(tc, "setup"), stdin=SECRET + "\n")
    _assert_reference_error(result, SIGN_IN_STORE, secrets={"secret": SECRET}, requests=0)
    if victim.read_bytes() != b"totp-victim-bytes-SYNTH-227":
        raise AssertionError("totp-setup symlink lock modified victim")
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("totp-setup wrote authenticator despite lock failure")
    if (tc.config / "credentials.json").read_bytes() != credentials_before:
        raise AssertionError("failed totp-setup modified credentials")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("failed totp-setup modified cookies")
    return {"requests": 0}


# ---------------------------------------------------------------------------
# AUTH-15 TOTP removal
# ---------------------------------------------------------------------------


@case("AUTH15-totp-remove-absent-clears-breaker", "totp-remove is idempotent and clears breaker state", "AUTH-15", "AUTH-21")
def totp_remove_absent_clears_breaker(tc: TargetCase) -> dict[str, Any]:
    tc.config.mkdir(mode=0o700)
    state_path = tc.breaker_file
    now = _datetime.datetime.now(_datetime.timezone.utc).isoformat()
    state_path.write_text(
        json.dumps(
            {
                "v": 1,
                "blocked": True,
                "category": "credentials_rejected",
                "since": now,
                "last_attempt": now,
            }
        ),
        encoding="utf-8",
    )
    state_path.chmod(0o600)
    result = tc.run(totp_args(tc, "remove"))
    _assert_success_payload(result, {"removed": False})
    if result.requests:
        raise AssertionError("totp-remove contacted the network")
    if state_path.exists():
        raise AssertionError("totp-remove absent did not clear breaker state")
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("totp-remove absent created authenticator")
    assert_modes(tc.lock_file, 0o600)
    _assert_config_private(tc, {})
    return {"requests": 0}


@case("AUTH15-totp-remove-present-preserves", "totp-remove deletes only authenticator and preserves creds/cookies", "AUTH-15")
def totp_remove_present_preserves(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C15A")
    _setup_authenticator(tc)
    credentials_before = (tc.config / "credentials.json").read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    result = tc.run(totp_args(tc, "remove"))
    _assert_success_payload(result, {"removed": True})
    if result.requests:
        raise AssertionError("totp-remove contacted the network")
    if (tc.config / "authenticator.json").exists():
        raise AssertionError("totp-remove left authenticator file")
    if (tc.config / "credentials.json").read_bytes() != credentials_before:
        raise AssertionError("totp-remove modified credentials")
    if tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("totp-remove modified cookies")
    assert_modes(tc.lock_file, 0o600)
    _assert_clean(result, {})
    return {"requests": 0}


@case("AUTH15-totp-remove-human-texts", "human totp-remove distinguishes removed and absent", "AUTH-15", "AUTH-11")
def totp_remove_human_texts(tc: TargetCase) -> dict[str, Any]:
    _setup_saved_credentials(tc, tag="C15B")
    _setup_authenticator(tc)
    first = tc.run(totp_args(tc, "remove", json_output=False))
    if first.exit_code != 0 or first.stderr.strip():
        raise AssertionError("human totp-remove present failed")
    if first.stdout.strip() != "Stored authenticator removed.":
        raise AssertionError("human totp-remove present output mismatch")
    second = tc.run(totp_args(tc, "remove", json_output=False))
    if second.exit_code != 0 or second.stderr.strip():
        raise AssertionError("human totp-remove absent failed")
    if second.stdout.strip() != "No stored authenticator was configured.":
        raise AssertionError("human totp-remove absent output mismatch")
    return {"removed": True}


@case("AUTH15-totp-remove-help", "help documents revocation and security-info cleanup", "AUTH-15", "AUTH-14")
def totp_remove_help(tc: TargetCase) -> dict[str, Any]:
    result = tc.run([*totp_args(tc, "remove", json_output=False), "--help"])
    if result.exit_code != 0 or result.stderr.strip():
        raise AssertionError("totp-remove --help failed")
    if "Saved credentials and cookies stay." not in result.stdout:
        raise AssertionError("totp-remove help lacks preservation note")
    if "Microsoft security info" not in result.stdout:
        raise AssertionError("totp-remove help lacks revocation guidance")
    group = tc.run(["auth", "--help"])
    if group.exit_code != 0 or group.stderr.strip():
        raise AssertionError("auth --help failed")
    if tc.is_native:
        if "totp-setup" in group.stdout or "totp-remove" in group.stdout:
            raise AssertionError("native auth help still uses reference TOTP spellings")
        if "totp" not in group.stdout:
            raise AssertionError("native auth help omits the totp commands")
    elif "totp-setup" not in group.stdout or "totp-remove" not in group.stdout:
        raise AssertionError("reference auth help omits TOTP commands")
    return {"help": True}


# ---------------------------------------------------------------------------
# AUTH-16 browser refresh / CDP discovery
# ---------------------------------------------------------------------------


class _DiscoveryServer:
    """Local HTTP /json/version listener inside the private namespace."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.hits: list[str] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                server: ThreadingHTTPServer = self.server  # type: ignore[assignment]
                port = server.server_address[1]
                server_self.hits.append(self.path)
                status, headers, body = server_self._reply(port)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = __import__("threading").Thread(
            target=self._httpd.serve_forever, daemon=True
        )

    def _reply(self, port: int) -> tuple[int, dict[str, str], bytes]:
        if self.mode == "redirect":
            return 302, {"Location": f"http://127.0.0.1:{port}/elsewhere"}, b""
        if self.mode == "not_found":
            return 404, {"Content-Type": "application/json"}, b"{}"
        if self.mode == "bad_json":
            return 200, {"Content-Type": "application/json"}, b"not-json"
        if self.mode == "missing_ws":
            return 200, {"Content-Type": "application/json"}, b'{"Browser":"synthetic"}'
        if self.mode == "non_loopback_ws":
            body = json.dumps(
                {"webSocketDebuggerUrl": f"ws://example.invalid:{port}/devtools/browser/1"}
            ).encode()
            return 200, {"Content-Type": "application/json"}, body
        if self.mode == "wrong_port_ws":
            other = port + 1 if port < 65535 else port - 1
            body = json.dumps(
                {"webSocketDebuggerUrl": f"ws://127.0.0.1:{other}/devtools/browser/1"}
            ).encode()
            return 200, {"Content-Type": "application/json"}, body
        if self.mode == "bad_scheme_ws":
            body = json.dumps(
                {"webSocketDebuggerUrl": f"http://127.0.0.1:{port}/devtools/browser/1"}
            ).encode()
            return 200, {"Content-Type": "application/json"}, body
        if self.mode == "valid_ws":
            body = json.dumps(
                {"webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/browser/1"}
            ).encode()
            return 200, {"Content-Type": "application/json"}, body
        raise AssertionError(f"unknown discovery mode {self.mode}")

    def __enter__(self) -> "_DiscoveryServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


@case("AUTH16-refresh-port-validation-json", "refresh validates CLI and env CDP ports before use", "AUTH-16", "AUTH-11")
def refresh_port_validation_json(tc: TargetCase) -> dict[str, Any]:
    for value in ("0", "abc", "70000"):
        result = tc.run(
            ["auth", "refresh", "--cdp-port", value, "--json"],
            passphrase=None,
        )
        _assert_reference_error(result, PORT_ERROR, requests=0)
        if tc.config.exists():
            raise AssertionError("CLI port validation created config directory")
    result = tc.run(
        ["auth", "refresh", "--json"],
        extra_env={tc.env_name("CDP_PORT"): "abc"},
    )
    _assert_reference_error(result, PORT_ERROR, requests=0)
    return {"rejected": 4}


@case("AUTH16-refresh-port-validation-human", "human refresh port error writes stderr only", "AUTH-16", "AUTH-11")
def refresh_port_validation_human(tc: TargetCase) -> dict[str, Any]:
    result = tc.run(["auth", "refresh", "--cdp-port", "0"], passphrase=None)
    if result.exit_code != 1 or result.stdout.strip():
        raise AssertionError("human refresh port failure output mismatch")
    if canonical_message(result.stderr.strip()) != canonical_message(f"Error: {PORT_ERROR}"):
        raise AssertionError("human refresh port failure stderr mismatch")
    if result.requests or tc.config.exists():
        raise AssertionError("human refresh port failure contacted network or created config")
    return {"requests": 0}


@case("AUTH16-refresh-no-key-preflight", "refresh fails on missing key before browser discovery", "AUTH-16", "AUTH-18")
def refresh_no_key_preflight(tc: TargetCase) -> dict[str, Any]:
    tc.fixture.reset(build_sso_scenario(make_flow("C16A")))
    with _DiscoveryServer("valid_ws") as server:
        result = tc.run(
            ["auth", "refresh", "--cdp-port", str(server.port), "--json"],
            passphrase=None,
        )
        hits = list(server.hits)
    _assert_reference_error(result, NO_KEY_ERROR, requests=0)
    if hits:
        raise AssertionError("refresh queried discovery before key preflight")
    if tc.cookie_file.exists():
        raise AssertionError("refresh preflight wrote session cookies")
    return {"discovery_hits": 0}


@case("AUTH16-refresh-discovery-failures", "unsafe or unusable CDP discovery fails closed preserving state", "AUTH-16", "AUTH-19", "AUTH-24")
def refresh_discovery_failures(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("C16B")
    _assert_import_ok(tc, cookies)
    pending_flow = make_flow("C16P")
    pending_result = _login(tc, pending_flow, ["--mfa-method", "sms", "--json"])
    _assert_deferred(
        pending_result,
        "Verification code sent.",
        "lighthouse auth verify <code>",
        flow_secrets(pending_flow),
    )
    pending_path = tc.config / "mfa_pending.json"
    pending_before = pending_path.read_bytes()
    cookies_before = tc.cookie_file.read_bytes()
    modes = [
        "redirect",
        "not_found",
        "bad_json",
        "missing_ws",
        "non_loopback_ws",
        "wrong_port_ws",
        "bad_scheme_ws",
        "valid_ws",
    ]
    for mode in modes:
        with _DiscoveryServer(mode) as server:
            result = tc.run(
                ["auth", "refresh", "--cdp-port", str(server.port), "--json"],
                extra_env=flow_env(tc, pending_flow),
            )
            hits = list(server.hits)
        _assert_reference_error(
            result,
            GENERIC_AUTH_ERROR,
            secrets=flow_secrets(pending_flow),
            requests=0,
        )
        expected_hits = (
            ["/json/version", "/devtools/browser/1"]
            if mode == "valid_ws"
            else ["/json/version"]
        )
        if hits != expected_hits:
            raise AssertionError(f"refresh discovery endpoint path mismatch for {mode}")
        if tc.cookie_file.read_bytes() != cookies_before:
            raise AssertionError("failed refresh altered existing cookies")
        if pending_path.read_bytes() != pending_before:
            raise AssertionError("failed refresh altered pending checkpoint")
    if (tc.config / "credentials.json").exists():
        raise AssertionError("failed refresh created credentials")
    _assert_config_private(tc, flow_secrets(pending_flow))
    return {"modes": len(modes)}


@case("AUTH16-refresh-discovery-failure-human", "human refresh discovery failure is a fixed stderr error", "AUTH-16", "AUTH-11")
def refresh_discovery_failure_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("C16C")
    _assert_import_ok(tc, cookies)
    cookies_before = tc.cookie_file.read_bytes()
    with _DiscoveryServer("not_found") as server:
        result = tc.run(["auth", "refresh", "--cdp-port", str(server.port)])
        hits = list(server.hits)
    if result.exit_code != 1 or result.stdout.strip():
        raise AssertionError("human refresh discovery failure output mismatch")
    if canonical_message(result.stderr.strip()) != canonical_message(f"Error: {GENERIC_AUTH_ERROR}"):
        raise AssertionError("human refresh discovery failure stderr mismatch")
    if hits != ["/json/version"]:
        raise AssertionError("human refresh discovery endpoint path mismatch")
    if result.requests or tc.cookie_file.read_bytes() != cookies_before:
        raise AssertionError("human failed refresh changed network or cookie state")
    return {"discovery_hits": 1}
