"""Scripted synthetic Microsoft Entra + D2L SSO fixture.

The fixture speaks the same wire protocol to both the Python reference CLI
and the native fixture binary.  All URLs stay on the four canonical origins or
are relative paths; the harness' loopback mapping is handled below HTTP.
"""
from __future__ import annotations

import html
import base64
import json
import threading
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .harness import (
    WHOAMI_PATH,
    RecordedRequest,
    Reply,
    synthetic_cookies,
)

D2L = "https://lighthouse.manipal.edu"
MS = "https://login.microsoftonline.com"
LIVE = "https://login.live.com"
AUTOLOGON = "https://autologon.microsoftazuread-sso.com"
LOGIN_PATH = "/d2l/lp/auth/saml/login"
ACS_PATH = "/d2l/lp/auth/saml/consume"

DEFAULT_PROOFS: list[dict[str, Any]] = [
    {
        "authMethodId": "OneWaySMS",
        "display": "Text code (SMS or WhatsApp) +91 90000 11111",
        "data": "+91 90000 11111",
        "isDefault": False,
    },
    {
        "authMethodId": "PhoneAppOTP",
        "display": "Microsoft Authenticator code",
        "data": "",
        "isDefault": False,
    },
    {
        "authMethodId": "PhoneAppNotification",
        "display": "Microsoft Authenticator approval",
        "data": "",
        "isDefault": False,
    },
    {
        "authMethodId": "TwoWayVoiceMobile",
        "display": "Voice call +91 90000 11111",
        "data": "+91 90000 11111",
        "isDefault": False,
    },
]


def parse_form(body: bytes) -> dict[str, str]:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    parsed = urllib.parse.parse_qs(text, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def parse_json_body(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@dataclass
class SsoFlow:
    tag: str = "A"
    username: str = "student@manipal.edu"
    password: str = ""
    proofs: list[dict[str, Any]] = field(default_factory=lambda: [dict(p) for p in DEFAULT_PROOFS])
    cookies: dict[str, str] = field(default_factory=dict)

    # Response after POST credentials: mfa | legacy_mfa | saml | sso_reload |
    # kmsi | error | password_expired | server_error | unexpected
    post_password: str = "mfa"
    reload_next: str = "mfa"
    kmsi_next: str = "mfa"
    # Response after SAS ProcessAuth: saml | hiddenform | kmsi | samlrequest |
    # redirect | reject_mfa | password_expired | server_error | unexpected
    process_auth: str = "saml"
    hiddenform_next: str = "saml"
    legacy_mfa_next: str = "saml"
    redirect_next: str = "saml"

    error_code: int = 50126
    error_text: str = "Invalid username or password."
    include_prep: bool = False
    initial_ms_page: str = "config"  # config | form | hydrate
    password_path: str = "/common/login"
    hydrate_path: str = "/common/flow"

    begin_auth_ok: bool = True
    begin_auth_message: str = "synthetic begin failure"
    # Sequence of EndAuth replies; the last item repeats.
    end_auth_responses: list[dict[str, Any]] = field(default_factory=list)

    # cookies | no_cookies | unsafe_redirect
    acs_mode: str = "cookies"
    acs_redirect: str = "https://evil.example/d2l/consume"
    whoami_valid: bool = True
    whoami_identifier: int = 900001

    # Logical operation -> HTTP status override (for 5xx tests).
    status_overrides: dict[str, int] = field(default_factory=dict)

    flow_token: str = ""
    ctx: str = ""
    canary: str = ""
    session_id: str = ""
    correlation_id: str = ""
    api_canary: str = ""
    prep_flow_token: str = ""
    prep_api_canary: str = ""
    mfa_flow_token: str = ""
    mfa_ctx: str = ""
    mfa_canary: str = ""
    begin_session: str = ""
    begin_flow: str = ""
    begin_ctx: str = ""
    end_flow: str = ""
    end_ctx: str = ""
    saml_response: str = ""
    relay_state: str = ""

    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _end_index: int = field(default=0, repr=False)
    _reload_posts: int = field(default=0, repr=False)
    _last_password_form: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        t = self.tag
        self.password = self.password or f"SYNTHPW-{t}-90!x"
        self.cookies = self.cookies or synthetic_cookies(t)
        self.flow_token = self.flow_token or f"SYNTHFT1-{t}"
        self.ctx = self.ctx or f"SYNTHCTX1-{t}"
        self.canary = self.canary or f"SYNTHCANARY-{t}"
        self.session_id = self.session_id or f"SYNTHSESSION-{t}"
        self.correlation_id = self.correlation_id or f"SYNTHCORR-{t}"
        self.api_canary = self.api_canary or f"SYNTHAPICANARY-{t}"
        self.prep_flow_token = self.prep_flow_token or f"SYNTHFT2-{t}"
        self.prep_api_canary = self.prep_api_canary or f"SYNTHAPICANARY2-{t}"
        self.mfa_flow_token = self.mfa_flow_token or f"SYNTHMFAFLOW-{t}"
        self.mfa_ctx = self.mfa_ctx or f"SYNTHMFACTX-{t}"
        self.mfa_canary = self.mfa_canary or f"SYNTHMFACANARY-{t}"
        self.begin_session = self.begin_session or f"SYNTHBEGINSESSION-{t}"
        self.begin_flow = self.begin_flow or f"SYNTHBEGINFLOW-{t}"
        self.begin_ctx = self.begin_ctx or f"SYNTHBEGINCTX-{t}"
        self.end_flow = self.end_flow or f"SYNTHENDFLOW-{t}"
        self.end_ctx = self.end_ctx or f"SYNTHENDCTX-{t}"
        self.saml_response = self.saml_response or base64.b64encode(
            f"SYNTH-SAML-ASSERTION-{t}-".encode() * 5
        ).decode()
        self.relay_state = self.relay_state or f"SYNTHRELAY-{t}"
        if not self.end_auth_responses:
            self.end_auth_responses = [
                {"Success": True, "FlowToken": self.end_flow, "Ctx": self.end_ctx}
            ]

    def sensitive(self) -> dict[str, str]:
        values: dict[str, str] = {
            "password": self.password,
            "flow_token": self.flow_token,
            "ctx": self.ctx,
            "canary": self.canary,
            "api_canary": self.api_canary,
            "mfa_flow_token": self.mfa_flow_token,
            "mfa_ctx": self.mfa_ctx,
            "mfa_canary": self.mfa_canary,
            "saml_response": self.saml_response,
        }
        for name, value in self.cookies.items():
            values[f"cookie:{name}"] = value
        return values

    def next_end_auth(self) -> dict[str, Any]:
        with self._lock:
            index = min(self._end_index, len(self.end_auth_responses) - 1)
            self._end_index += 1
            return dict(self.end_auth_responses[index])


def _html_page(body: str, title: str = "Sign in") -> Reply:
    html = f"<!doctype html><html><head><title>{title}</title></head><body>{body}</body></html>"
    return Reply(status=200, headers={"Content-Type": "text/html; charset=utf-8"}, body=html.encode())


def _config_page(config: dict[str, Any], marker: str = "ConvergedSignIn") -> Reply:
    return _html_page(
        f"<script>var $Config = {json.dumps(config)};</script>"
        f"<div id='login'>{marker}</div>"
    )


def ms_login_config(flow: SsoFlow) -> dict[str, Any]:
    config: dict[str, Any] = {
        "urlPost": f"{MS}{flow.password_path}",
        "sFT": flow.flow_token,
        "sCtx": flow.ctx,
        "canary": flow.canary,
        "apiCanary": flow.api_canary,
        "sessionId": flow.session_id,
        "correlationId": flow.correlation_id,
        "pgid": "ConvergedSignIn",
        "fIsRemoteNGCSupported": True,
        "fIsFidoSupported": True,
        "fIsAccessPassSupported": False,
        "fIsQrCodePinSupported": False,
    }
    if flow.include_prep:
        config["urlGetCredentialType"] = f"{MS}/common/GetCredentialType"
    return config


def ms_form_page(flow: SsoFlow) -> Reply:
    body = (
        f"<form method='post' action='{MS}{flow.password_path}'>"
        f"<input type='hidden' name='sFT' value='{_attr(flow.flow_token)}'>"
        f"<input type='hidden' name='sCtx' value='{_attr(flow.ctx)}'>"
        f"<input type='hidden' name='canary' value='{_attr(flow.canary)}'>"
        "<input type='hidden' name='sessionId' value='synthetic-form-session'>"
        "</form>"
    )
    return _html_page(body)


def hydrate_page(flow: SsoFlow) -> Reply:
    config = ms_login_config(flow)
    return _config_page(config)


def reload_page(flow: SsoFlow, echoed: dict[str, str]) -> Reply:
    config = {
        "urlPost": f"{MS}{flow.password_path}?sso_reload=True",
        "oPostParams": echoed,
        "sFT": flow.flow_token,
        "sCtx": flow.ctx,
        "pgid": "ConvergedSignIn",
    }
    return _config_page(config, marker="Redirecting")


def kmsi_page(flow: SsoFlow) -> Reply:
    config = {
        "pgid": "KmsiInterrupt",
        "urlPost": f"{MS}/common/kmsi",
        "sFT": flow.flow_token,
        "sCtx": flow.ctx,
        "sFTName": "flowToken",
        "canary": flow.canary,
        "sessionId": flow.session_id,
        "sPOST_Username": flow.username,
    }
    return _config_page(config, marker="Stay signed in?")


def mfa_page(flow: SsoFlow, *, legacy: bool = False) -> Reply:
    config: dict[str, Any] = {
        "pgid": "ConvergedTFA",
        "sFT": flow.mfa_flow_token,
        "sCtx": flow.mfa_ctx,
        "canary": flow.mfa_canary,
        "apiCanary": flow.mfa_canary,
        "sessionId": flow.session_id,
        "sPOST_Username": flow.username,
        "sFTName": "flowToken",
        "urlBeginAuth": f"{MS}/common/SAS/BeginAuth",
        "urlEndAuth": f"{MS}/common/SAS/EndAuth",
        "urlPost": f"{MS}/common/SAS/ProcessAuth",
        "oPerAuthPollingInterval": {
            str(p.get("authMethodId") or ""): 0.5 for p in flow.proofs
        },
    }
    if not legacy:
        config["arrUserProofs"] = flow.proofs
        return _config_page(config, marker="ConvergedTFA verification")
    body = (
        "<div>ConvergedTFA legacy verification: Enter code</div>"
        f"<form method='post' action='{MS}/common/legacy-mfa'>"
        f"<input type='hidden' name='sFT' value='{_attr(flow.mfa_flow_token)}'>"
        f"<input type='hidden' name='sCtx' value='{_attr(flow.mfa_ctx)}'>"
        f"<input type='hidden' name='canary' value='{_attr(flow.mfa_canary)}'>"
        f"<input type='hidden' name='hpgrequestid' value='{_attr(flow.session_id)}'>"
        "<input type='text' name='otc' value=''>"
        "</form>"
    )
    # No arrUserProofs; is_mfa_page still detects ConvergedTFA.
    return _html_page(body + f"<script>var $Config = {json.dumps(config)};</script>")


def _attr(value: str) -> str:
    """An attribute value with every ``+``, ``=`` and ``&`` as a character reference."""
    escaped = html.escape(value, quote=True)
    return escaped.replace("+", "&#x2b;").replace("=", "&#61;")


def saml_page(flow: SsoFlow) -> Reply:
    body = (
        "<form method='post' action='https://lighthouse.manipal.edu/d2l/lp/auth/saml/consume'>"
        f"<input type='hidden' name='SAMLResponse' value='{_attr(flow.saml_response)}'>"
        f"<input type='hidden' name='RelayState' value='{_attr(flow.relay_state)}'>"
        "</form>"
    )
    return _html_page(body, title="SAML")


def hiddenform_page(flow: SsoFlow) -> Reply:
    body = (
        "<div>Working...</div>"
        f"<form name='hiddenform' method='post' action='{MS}/common/hiddenform'>"
        f"<input type='hidden' name='flowToken' value='{_attr(flow.end_flow)}'>"
        f"<input type='hidden' name='request' value='{_attr(flow.end_ctx)}'>"
        "</form>"
    )
    return _html_page(body)


def samlrequest_page(flow: SsoFlow) -> Reply:
    body = (
        "<script>window.location = "
        f"'https://login.microsoftonline.com/common/samlrequest?SAMLRequest=SYNTH{flow.tag}';"
        "</script>"
    )
    return _html_page(body)


def error_page(flow: SsoFlow) -> Reply:
    config = {
        "pgid": "ConvergedError",
        "sErrorCode": str(flow.error_code),
        "sErrTxt": flow.error_text,
        "strServiceExceptionMessage": flow.error_text,
    }
    return _config_page(config, marker="error")


def password_change_page(flow: SsoFlow) -> Reply:
    config = {
        "pgid": "ConvergedChangePassword",
        "stsErrorCode": "50055",
    }
    return _config_page(config, marker="Change your password")


def _response_for(kind: str, flow: SsoFlow, request: RecordedRequest) -> Reply:
    if kind == "mfa":
        return mfa_page(flow)
    if kind == "legacy_mfa":
        return mfa_page(flow, legacy=True)
    if kind == "saml":
        return saml_page(flow)
    if kind == "sso_reload":
        echoed = parse_form(request.body) or dict(flow._last_password_form)
        if not echoed:
            echoed = {"loginfmt": flow.username, "passwd": flow.password}
        return reload_page(flow, echoed)
    if kind == "kmsi":
        return kmsi_page(flow)
    if kind == "hiddenform":
        return hiddenform_page(flow)
    if kind == "samlrequest":
        return samlrequest_page(flow)
    if kind == "redirect":
        return Reply(status=302, headers={"Location": f"{MS}/common/redirected"})
    if kind == "reject_mfa":
        return mfa_page(flow)
    if kind == "error":
        return error_page(flow)
    if kind == "password_expired":
        return password_change_page(flow)
    if kind == "server_error":
        return Reply.json(503, {"Message": "synthetic service unavailable"})
    if kind == "unexpected":
        return _html_page("<div>unexpected page without markers</div>", title="Mystery")
    raise AssertionError(f"unknown synthetic response kind {kind}")


def _override(flow: SsoFlow, op: str, default_status: int = 200) -> Reply | None:
    status = flow.status_overrides.get(op)
    if status is None:
        return None
    if op == "whoami" and status == 200:
        return None
    return Reply.json(status, {"Message": "synthetic status override"})


def build_sso_scenario(flow: SsoFlow):
    """Return a Scenario function dispatching the scripted SSO protocol."""

    def handler(request: RecordedRequest) -> Reply:
        origin = request.canonical_origin
        path = request.path
        query = request.query
        method = request.method

        if origin == D2L:
            if path == LOGIN_PATH and method == "GET":
                if (reply := _override(flow, "initiate")) is not None:
                    return reply
                return Reply(
                    status=302,
                    headers={"Location": f"{MS}/common/oauth2/authorize?client_id=synthetic"},
                )
            if path == WHOAMI_PATH and method == "GET":
                if (reply := _override(flow, "whoami")) is not None:
                    return reply
                if request.cookies == flow.cookies and flow.whoami_valid:
                    return Reply.json(200, {"Identifier": flow.whoami_identifier})
                return Reply.json(403, {"Message": "signed out"})
            if path == ACS_PATH and method == "POST":
                if (reply := _override(flow, "acs")) is not None:
                    return reply
                if flow.acs_mode == "unsafe_redirect":
                    return Reply(status=302, headers={"Location": flow.acs_redirect})
                if flow.acs_mode == "no_cookies":
                    return _html_page("<div>ACS complete without cookies</div>")
                # Redirect chain sets one cookie per response.
                first_name = next(iter(flow.cookies))
                return Reply(
                    status=302,
                    headers={
                        "Location": f"{ACS_PATH}/1",
                        "Set-Cookie": (
                            f"{first_name}={flow.cookies[first_name]}; Path=/; Secure; HttpOnly"
                        ),
                    },
                )
            if path.startswith(f"{ACS_PATH}/") and method == "GET":
                try:
                    step = int(path.rsplit("/", 1)[1])
                except ValueError:
                    return Reply.json(404, {"Message": "bad acs step"})
                names = list(flow.cookies)
                if step < len(names):
                    name = names[step]
                    cookie_header = (
                        f"{name}={flow.cookies[name]}; Path=/; Secure; HttpOnly"
                    )
                    if step < len(names) - 1:
                        return Reply(
                            status=302,
                            headers={
                                "Location": f"{ACS_PATH}/{step + 1}",
                                "Set-Cookie": cookie_header,
                            },
                        )
                    return Reply(
                        status=200,
                        headers={"Set-Cookie": cookie_header},
                        body=b"<html><body>ACS complete</body></html>",
                    )
                return Reply.json(404, {"Message": "bad acs step"})
            if path == "/d2l/home" and method == "GET":
                if (reply := _override(flow, "home")) is not None:
                    return reply
                return _html_page("<div>Home</div>")
            return Reply.json(404, {"Message": "unexpected D2L route"})

        if origin == MS:
            if path in ("/common/oauth2/authorize", "/common/saml2", "/common/redirected"):
                if method != "GET":
                    return Reply.json(404, {"Message": "unexpected method"})
                if path == "/common/redirected":
                    return saml_page(flow)
                if (reply := _override(flow, "ms_config")) is not None:
                    return reply
                if flow.initial_ms_page == "form":
                    return ms_form_page(flow)
                if flow.initial_ms_page == "hydrate":
                    config = {
                        "urlPost": f"{MS}{flow.hydrate_path}",
                        "pgid": "ConvergedSignIn",
                        "correlationId": flow.correlation_id,
                        "sessionId": flow.session_id,
                    }
                    return _config_page(config)
                return _config_page(ms_login_config(flow))
            if path in (flow.hydrate_path, flow.password_path):
                if method == "GET":
                    if (reply := _override(flow, "hydrate")) is not None:
                        return reply
                    return _config_page(ms_login_config(flow))
                if method == "POST":
                    if "sso_reload=True" in query:
                        if (reply := _override(flow, "reload")) is not None:
                            return reply
                        with flow._lock:
                            flow._reload_posts += 1
                        return _response_for(flow.reload_next, flow, request)
                    if (reply := _override(flow, "password")) is not None:
                        return reply
                    form = parse_form(request.body)
                    flow._last_password_form = dict(form)
                    return _response_for(flow.post_password, flow, request)
                return Reply.json(404, {"Message": "unexpected method"})
            if path == "/common/GetCredentialType" and method == "POST":
                if (reply := _override(flow, "prep_gct")) is not None:
                    return reply
                return Reply.json(
                    200, {"FlowToken": flow.prep_flow_token, "apiCanary": flow.prep_api_canary}
                )
            if path == "/common/instrumentation/dssostatus" and method == "POST":
                if (reply := _override(flow, "prep_dsso")) is not None:
                    return reply
                return Reply.json(200, {"ok": True})
            if path == "/common/SAS/BeginAuth" and method == "POST":
                if (reply := _override(flow, "begin")) is not None:
                    return reply
                if not flow.begin_auth_ok:
                    return Reply.json(
                        200, {"Success": False, "Message": flow.begin_auth_message}
                    )
                return Reply.json(
                    200,
                    {
                        "Success": True,
                        "SessionId": flow.begin_session,
                        "FlowToken": flow.begin_flow,
                        "Ctx": flow.begin_ctx,
                    },
                )
            if path == "/common/SAS/EndAuth" and method == "POST":
                if (reply := _override(flow, "end")) is not None:
                    return reply
                return Reply.json(200, flow.next_end_auth())
            if path == "/common/SAS/ProcessAuth" and method == "POST":
                if (reply := _override(flow, "process")) is not None:
                    return reply
                return _response_for(flow.process_auth, flow, request)
            if path == "/common/kmsi" and method == "POST":
                if (reply := _override(flow, "kmsi")) is not None:
                    return reply
                return _response_for(flow.kmsi_next, flow, request)
            if path == "/common/hiddenform" and method == "POST":
                if (reply := _override(flow, "hiddenform")) is not None:
                    return reply
                return _response_for(flow.hiddenform_next, flow, request)
            if path == "/common/legacy-mfa" and method == "POST":
                if (reply := _override(flow, "legacy_mfa")) is not None:
                    return reply
                return _response_for(flow.legacy_mfa_next, flow, request)
            if path == "/common/samlrequest" and method == "GET":
                if (reply := _override(flow, "samlrequest")) is not None:
                    return reply
                return saml_page(flow)
            return Reply.json(404, {"Message": "unexpected Microsoft route"})

        if origin == LIVE:
            if path == "/Me.htm" and method == "GET":
                if (reply := _override(flow, "prep_live")) is not None:
                    return reply
                return Reply(status=200, body=b"")
            return Reply.json(404, {"Message": "unexpected live route"})

        if origin == AUTOLOGON:
            if path.endswith("/winauth/ssoprobe") and method == "GET":
                if (reply := _override(flow, "prep_sso")) is not None:
                    return reply
                return Reply(status=200, body=b"")
            return Reply.json(404, {"Message": "unexpected autologon route"})

        return Reply.json(404, {"Message": "unexpected origin"})

    return handler


def request_json(request: RecordedRequest) -> dict[str, Any]:
    return parse_json_body(request.body)


def request_form(request: RecordedRequest) -> dict[str, str]:
    return parse_form(request.body)
