"""Reference/native comparison cases for AUTH status/import and local store.

Each case runs through ``TargetCase`` so it can be executed against the real
reference CLI and, when supplied, the real native fixture CLI.  Assertions are
semantic: cookie names and requests, persisted-state invariants, exit codes,
JSON envelope safety and secret absence.  Envelope spelling differs between
the Python reference and the Blood CLI (DECISIONS D-06), so normalization
happens here rather than in the assertions.
"""
from __future__ import annotations

import base64
import datetime as _datetime
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .harness import (
    CANONICAL_ORIGINS,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    WHOAMI_PATH,
    Fixture,
    RecordedRequest,
    Reply,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    hold_flock,
    parse_json_document,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
    tree_files,
    whoami_scenario,
)

ORIGIN = "https://lighthouse.manipal.edu"
REF_IMPORT_FAILED = (
    "Session import failed. Check the input origin, required cookies and encryption key source."
)
REF_NO_COOKIES = "No cookies found. Run: lighthouse auth login"
REF_EXPIRED = "Session expired. Run: lighthouse auth login"
REF_UNEXPECTED_REDIRECT = "The server returned an unexpected redirect."
REF_USAGE = "Invalid command arguments. See --help."
REF_SIGN_IN_BUSY = "Another sign-in is in progress. Run the command again."
UNATTENDED_OFF = {"configured": False, "blocked": False}


@dataclass
class Case:
    id: str
    title: str
    auth_rows: tuple[str, ...]
    fn: Callable[[TargetCase], dict[str, Any]]
    native_supported: bool = True
    native_note: str = ""


CASES: list[Case] = []


def case(
    case_id: str,
    title: str,
    *auth_rows: str,
    native_supported: bool = True,
    native_note: str = "",
):
    def decorate(fn: Callable[[TargetCase], dict[str, Any]]) -> Callable[[TargetCase], dict[str, Any]]:
        CASES.append(
            Case(
                id=case_id,
                title=title,
                auth_rows=tuple(auth_rows),
                fn=fn,
                native_supported=native_supported,
                native_note=native_note,
            )
        )
        return fn

    return decorate


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _import_document(cookies: dict[str, str], origin: str = ORIGIN) -> str:
    return json.dumps({"origin": origin, "cookies": cookies})


def _run_import(
    tc: TargetCase,
    cookies: dict[str, str],
    *,
    origin: str = ORIGIN,
    passphrase: str | None = DEFAULT_PASSPHRASE,
    json_output: bool = True,
    doc: str | None = None,
) -> Result:
    args = ["auth", "import-session"] + (["--json"] if json_output else [])
    stdin = doc if doc is not None else _import_document(cookies, origin)
    return tc.run(args, stdin=stdin, passphrase=passphrase)


def _assert_import_success(
    tc: TargetCase, result: Result, cookies: dict[str, str], secrets: dict[str, str]
) -> None:
    if result.exit_code != 0:
        raise AssertionError(f"import exited {result.exit_code}")
    doc = parse_json_document(result.stdout)
    if not isinstance(doc, dict):
        raise AssertionError("import JSON is not an object")
    if tc.is_native:
        if doc.get("ok") is not True:
            raise AssertionError("native import envelope ok is not true")
        data = doc.get("data")
        if not isinstance(data, dict):
            raise AssertionError("native import data is missing")
        if data.get("imported") is not True or data.get("verified") is not False:
            raise AssertionError("native import data lacks imported=true/verified=false")
    else:
        if doc != {"imported": True, "verified": False}:
            raise AssertionError("reference import JSON shape mismatch")
    if result.stderr.strip():
        raise AssertionError("import success wrote unexpected stderr")
    assert_no_secret_text(result.stdout, secrets, "import stdout")
    assert_no_secret_text(result.stderr, secrets, "import stderr")
    if result.requests:
        raise AssertionError("import-session contacted the network")


def _assert_import_failure(
    tc: TargetCase, result: Result, secrets: dict[str, str]
) -> dict[str, Any]:
    if result.exit_code != 1:
        raise AssertionError(f"import failure exited {result.exit_code}, expected 1")
    doc = parse_json_document(result.stdout)
    if not isinstance(doc, dict):
        raise AssertionError("import failure JSON is not an object")
    assert_no_secret_text(result.stdout, secrets, "import failure stdout")
    assert_no_secret_text(result.stderr, secrets, "import failure stderr")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError("import failure leaked a traceback")
    if result.requests:
        raise AssertionError("rejected import contacted the network")
    if tc.is_native:
        if doc.get("ok") is not False:
            raise AssertionError("native import failure envelope ok is not false")
        err = doc.get("error")
        if not isinstance(err, dict):
            raise AssertionError("native import failure error is missing")
        if not isinstance(err.get("code"), str) or not err["code"]:
            raise AssertionError("native import failure error code is missing")
        if not isinstance(err.get("message"), str) or not err["message"]:
            raise AssertionError("native import failure error message is missing")
        if not result.stderr.strip():
            raise AssertionError("native import failure wrote no stderr diagnostic")
        return doc
    if doc != {"imported": False, "error": REF_IMPORT_FAILED}:
        raise AssertionError("reference import failure JSON shape mismatch")
    if result.stderr.strip() != REF_IMPORT_FAILED:
        raise AssertionError("reference import failure stderr mismatch")
    return doc


def _status_fields(tc: TargetCase, result: Result) -> dict[str, Any]:
    doc = parse_json_document(result.stdout)
    if not isinstance(doc, dict):
        raise AssertionError("status JSON is not an object")
    if tc.is_native:
        ok = doc.get("ok")
        if not isinstance(ok, bool):
            raise AssertionError("native status envelope lacks boolean ok")
        error = doc.get("error")
        if ok:
            if result.exit_code != 0:
                raise AssertionError("native status ok=true but exit is nonzero")
            data = doc.get("data")
            if not isinstance(data, dict):
                raise AssertionError("native status data is missing")
            fields = data
            error_message = None
            error_code = None
        else:
            if result.exit_code != 1:
                raise AssertionError("native status failure exit is not 1")
            if not isinstance(error, dict):
                raise AssertionError("native status failure lacks error object")
            error_message = error.get("message")
            error_code = error.get("code")
            if not isinstance(error_message, str) or not error_message:
                raise AssertionError("native status error message is missing")
            if not isinstance(error_code, str) or not error_code:
                raise AssertionError("native status error code is missing")
            fields = {}
            for candidate in (doc.get("details"), error.get("details"), doc.get("data")):
                if isinstance(candidate, dict):
                    fields.update(candidate)
    else:
        ok = result.exit_code == 0 and doc.get("valid") is True
        fields = doc
        error_message = doc.get("error")
        error_code = None
    return {
        "doc": doc,
        "ok": ok,
        "valid": fields.get("valid"),
        "cookies": fields.get("cookies"),
        "renewed": fields.get("renewed"),
        "unattended_login": fields.get("unattended_login"),
        "category": fields.get("category"),
        "error": error_message,
        "error_code": error_code,
        "fields": fields,
    }


def _assert_no_secret_result(result: Result, secrets: dict[str, str]) -> None:
    assert_no_secret_text(result.stdout, secrets, "stdout")
    assert_no_secret_text(result.stderr, secrets, "stderr")
    if "Traceback" in result.stderr or "Traceback" in result.stdout:
        raise AssertionError("CLI output contained a traceback")


def _assert_status_request_sequence(result: Result, expected_count: int | None = 1) -> list[RecordedRequest]:
    if expected_count is not None and len(result.requests) != expected_count:
        raise AssertionError(
            f"expected {expected_count} fixture requests, saw {len(result.requests)}"
        )
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError("request was not sent to the canonical Lighthouse origin")
        if request.method != "GET" or request.path != WHOAMI_PATH or request.query:
            raise AssertionError("status made an unexpected HTTP request")
    return result.requests


def _assert_reference_envelope(tc: TargetCase, crypto_secrets: dict[str, str]) -> dict[str, Any]:
    path = tc.cookie_file
    if not path.is_file():
        raise AssertionError("sealed cookie file is missing")
    assert_modes(path, 0o600)
    blob = path.read_bytes()
    for label, value in crypto_secrets.items():
        if value.encode() in blob:
            raise AssertionError(f"sealed file exposed synthetic secret {label}")
    if ORIGIN.encode() in blob:
        raise AssertionError("sealed cookie file exposed origin in plaintext")
    doc = read_json_file(path)
    if not isinstance(doc, dict):
        raise AssertionError("sealed envelope is not an object")
    expected_keys = {"v", "key_source", "kdf_salt", "kdf_iterations", "ciphertext", "extracted_at"}
    if set(doc) != expected_keys:
        raise AssertionError("sealed cookie envelope keys are not the metadata allowlist")
    if doc["v"] != 2 or doc["key_source"] != "passphrase":
        raise AssertionError("sealed envelope version/key source mismatch")
    if doc["kdf_iterations"] != 600_000:
        raise AssertionError("sealed envelope KDF iterations mismatch")
    try:
        salt = base64.b64decode(doc["kdf_salt"], validate=True)
    except Exception:
        raise AssertionError("sealed envelope KDF salt is not base64") from None
    if len(salt) < 16:
        raise AssertionError("sealed envelope KDF salt is too short")
    if not isinstance(doc["ciphertext"], str) or len(doc["ciphertext"]) < 40:
        raise AssertionError("sealed envelope ciphertext is missing")
    try:
        timestamp = _datetime.datetime.fromisoformat(doc["extracted_at"])
    except Exception:
        raise AssertionError("sealed envelope extracted_at is not ISO") from None
    if timestamp.tzinfo is None:
        raise AssertionError("sealed envelope extracted_at lacks a timezone")
    return doc


def _setup_import(
    tc: TargetCase,
    cookies: dict[str, str],
    *,
    passphrase: str | None = DEFAULT_PASSPHRASE,
) -> Result:
    result = _run_import(tc, cookies, passphrase=passphrase)
    _assert_import_success(tc, result, cookies, synthetic_secret_map(cookies))
    return result


# ---------------------------------------------------------------------------
# AUTH-01 / AUTH-02 / AUTH-03 status
# ---------------------------------------------------------------------------

@case("AUTH01-status-valid-json", "status valid cookies, JSON + request/state checks", "AUTH-01")
def status_valid_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("S1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    before = tc.cookie_file.read_bytes()
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 0:
        raise AssertionError(f"status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    requests = _assert_status_request_sequence(result, 1)
    request = requests[0]
    if request.cookies != cookies:
        raise AssertionError("status request did not carry the imported cookies")
    if request.host_header != "lighthouse.manipal.edu":
        if not tc.is_native:
            raise AssertionError("reference request Host header mismatch")
        if not re.fullmatch(r"127\.0\.0\.1:\d+", request.host_header):
            raise AssertionError("native fixture request did not use loopback Host")
    fields = _status_fields(tc, result)
    if not fields["ok"] or fields["valid"] is not True:
        raise AssertionError("status JSON did not report valid=true")
    names = fields["cookies"]
    if not isinstance(names, list) or set(names) != set(COOKIE_NAMES) or len(names) != 4:
        raise AssertionError("status JSON cookie names mismatch")
    if fields["renewed"] is not False:
        raise AssertionError("fresh status should not report renewal")
    if fields["unattended_login"] != UNATTENDED_OFF:
        raise AssertionError("fresh status unattended_login mismatch")
    if tc.is_native:
        if passthrough := fields["fields"].get("error"):
            raise AssertionError("native success payload carried error")
    else:
        if fields["doc"].get("valid") is not True or "error" in fields["doc"]:
            raise AssertionError("reference status success JSON shape mismatch")
    if not tc.is_native:
        _assert_reference_envelope(tc, secrets)
    else:
        assert_no_secret_tree(tc.config, secrets)
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("status rewrote the sealed cookie file")
    return {"requests": len(requests), "cookies": len(names)}


@case("AUTH01-status-valid-human", "status valid cookies, human output", "AUTH-01")
def status_valid_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("H1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    result = tc.run(["auth", "status"])
    if result.exit_code != 0:
        raise AssertionError(f"status human exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    if "Session valid" not in result.stdout:
        raise AssertionError("human status did not report a valid session")
    for name in COOKIE_NAMES:
        if name not in result.stdout:
            raise AssertionError("human status omitted a cookie name")
    if result.stderr.strip():
        raise AssertionError("fresh human status wrote unexpected stderr")
    return {"requests": 1}


@case("AUTH01-status-expired-json", "status expired cookies, JSON error fields", "AUTH-01")
def status_expired_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("E1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies, valid=False))
    _setup_import(tc, cookies)
    before = tc.cookie_file.read_bytes()
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"expired status exited {result.exit_code}, expected 1")
    _assert_no_secret_result(result, secrets)
    requests = _assert_status_request_sequence(result, 1)
    fields = _status_fields(tc, result)
    if fields["ok"]:
        raise AssertionError("expired status reported ok")
    if fields["valid"] is not False:
        raise AssertionError("expired status valid field is not false")
    names = fields["cookies"]
    if not isinstance(names, list) or set(names) != set(COOKIE_NAMES):
        raise AssertionError("expired status cookie names mismatch")
    if fields["renewed"] is not False:
        raise AssertionError("expired status reported renewal")
    if fields["category"] is not None:
        raise AssertionError("expired status reported an unexpected renewal category")
    if fields["unattended_login"] != UNATTENDED_OFF:
        raise AssertionError("expired status unattended_login mismatch")
    if not tc.is_native:
        if fields["error"] != REF_EXPIRED:
            raise AssertionError("reference expired status error message mismatch")
        if REF_EXPIRED not in result.stderr:
            raise AssertionError("reference expired status stderr missing error")
    else:
        if not isinstance(fields["error"], str) or not fields["error"]:
            raise AssertionError("native expired status error message missing")
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("expired status rewrote cookies")
    return {"requests": len(requests)}


@case("AUTH01-status-expired-human", "status expired cookies, human error", "AUTH-01")
def status_expired_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("E2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies, valid=False))
    _setup_import(tc, cookies)
    result = tc.run(["auth", "status"])
    if result.exit_code != 1:
        raise AssertionError(f"expired human status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    if result.stdout.strip():
        raise AssertionError("expired human status wrote stdout")
    if "Session expired" not in result.stderr:
        raise AssertionError("expired human status stderr lacks expiration message")
    return {"requests": 1}


@case("AUTH02-status-no-cookies-json", "status no cookies/no unattended, no network", "AUTH-02")
def status_no_cookies_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("N1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"no-cookie status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("no-cookie status contacted the network")
    fields = _status_fields(tc, result)
    if fields["ok"] or fields["valid"] is not False:
        raise AssertionError("no-cookie status did not report valid=false")
    if fields["unattended_login"] != UNATTENDED_OFF:
        raise AssertionError("no-cookie status unattended_login mismatch")
    if not tc.is_native:
        expected = {
            "valid": False,
            "unattended_login": UNATTENDED_OFF,
            "error": REF_NO_COOKIES,
        }
        if fields["doc"] != expected:
            raise AssertionError("reference no-cookie status JSON mismatch")
        if result.stderr.strip() != f"Error: {REF_NO_COOKIES}":
            raise AssertionError("reference no-cookie status stderr mismatch")
        if tc.config.exists():
            raise AssertionError("reference status created a config directory")
    else:
        if not isinstance(fields["error"], str) or not fields["error"]:
            raise AssertionError("native no-cookie status error message missing")
        if tc.cookie_file.exists():
            raise AssertionError("native no-cookie status created session state")
    return {"requests": 0}


@case("AUTH02-status-no-cookies-human", "status no cookies/no unattended, human", "AUTH-02")
def status_no_cookies_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("N2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(["auth", "status"])
    if result.exit_code != 1:
        raise AssertionError(f"no-cookie human status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("no-cookie human status contacted the network")
    if result.stdout.strip():
        raise AssertionError("no-cookie human status wrote stdout")
    if "No cookies found" not in result.stderr:
        raise AssertionError("no-cookie human status stderr lacks message")
    return {"requests": 0}


@case("AUTH03-status-transport-failure-json", "status preserves renewal fields on transport failure", "AUTH-03")
def status_transport_failure_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("T1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)

    def redirect_scenario(_request: RecordedRequest) -> Reply:
        return Reply(status=302, headers={"Location": "https://example.invalid/unexpected"})

    tc.fixture.reset(redirect_scenario)
    result = tc.run(["auth", "status", "--json"], timeout=15)
    if result.exit_code != 1:
        raise AssertionError(f"transport-failure status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if not result.requests:
        raise AssertionError("transport-failure status made no request")
    for request in result.requests:
        if request.method != "GET" or request.path != WHOAMI_PATH or request.canonical_origin != ORIGIN:
            raise AssertionError("transport-failure status made an unexpected request")
    if not tc.is_native and len(result.requests) != 1:
        raise AssertionError(f"reference request count mismatch: {len(result.requests)}")
    fields = _status_fields(tc, result)
    if fields["ok"] or fields["valid"] is not False:
        raise AssertionError("transport failure did not report valid=false")
    if fields["renewed"] is not False or fields["category"] is not None:
        raise AssertionError("transport failure lost renewal fields")
    if fields["unattended_login"] != UNATTENDED_OFF:
        raise AssertionError("transport failure lost unattended_login")
    if not tc.is_native:
        if fields["error"] != REF_UNEXPECTED_REDIRECT:
            raise AssertionError("reference transport failure error message mismatch")
        if "cookies" in fields["doc"]:
            raise AssertionError("reference transport failure unexpectedly included cookies")
    return {"requests": len(result.requests)}


@case("AUTH01-status-stale-human", "status stale cookie age warning (human)", "AUTH-01", "AUTH-20", native_supported=False, native_note="native session metadata layout pending fixture")
def status_stale_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("G1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    doc = read_json_file(tc.cookie_file)
    old = _datetime.datetime.now(_datetime.timezone.utc) - _datetime.timedelta(days=5)
    doc["extracted_at"] = old.isoformat()
    tc.cookie_file.write_text(json.dumps(doc), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    result = tc.run(["auth", "status"])
    if result.exit_code != 0:
        raise AssertionError(f"stale human status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    if "Session valid" not in result.stdout:
        raise AssertionError("stale human status did not report session valid")
    if not re.search(r"stored cookies are 5\.\d days old", result.stderr):
        raise AssertionError("stale human status did not warn with cookie age")
    if "lighthouse auth login" not in result.stderr:
        raise AssertionError("stale warning lacks login hint")
    return {"warning": True}


@case("AUTH01-status-stale-json-silent", "status stale cookies JSON emits no warning", "AUTH-01", "AUTH-20", native_supported=False, native_note="native session metadata layout pending fixture")
def status_stale_json_silent(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("G2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    doc = read_json_file(tc.cookie_file)
    old = _datetime.datetime.now(_datetime.timezone.utc) - _datetime.timedelta(days=5)
    doc["extracted_at"] = old.isoformat()
    tc.cookie_file.write_text(json.dumps(doc), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 0:
        raise AssertionError(f"stale JSON status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    if result.stderr.strip():
        raise AssertionError("stale JSON status wrote stderr warning")
    return {"requests": 1}


@case("AUTH20-status-untrusted-metadata", "status ignores untrusted cookie metadata", "AUTH-20", native_supported=False, native_note="native session metadata layout pending fixture")
def status_untrusted_metadata(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("M1")
    secrets = synthetic_secret_map(cookies, {"metadata": "SENTINEL-META-VALUE-771"})
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    doc = read_json_file(tc.cookie_file)
    doc["extracted_at"] = "not-a-timestamp"
    doc["unexpected_metadata"] = secrets["metadata"]
    tc.cookie_file.write_text(json.dumps(doc), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 0:
        raise AssertionError(f"untrusted-metadata status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    fields = _status_fields(tc, result)
    if not fields["ok"] or fields["valid"] is not True:
        raise AssertionError("untrusted metadata broke valid status")
    return {"requests": 1}


# ---------------------------------------------------------------------------
# AUTH-17 import-session
# ---------------------------------------------------------------------------

@case("AUTH17-import-valid-json", "import-session valid JSON seals and status works", "AUTH-17")
def import_valid_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("I1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = _run_import(tc, cookies)
    _assert_import_success(tc, result, cookies, secrets)
    if not tc.cookie_file.is_file():
        raise AssertionError("import did not create the sealed cookie artifact")
    if tc.config.stat().st_mode & 0o777 != 0o700:
        raise AssertionError("import did not create a 0700 config directory")
    assert_modes(tc.cookie_file, 0o600)
    assert_no_secret_tree(tc.config, secrets)
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)
    if not tc.is_native:
        _assert_reference_envelope(tc, secrets)
    # A real status call must decrypt the imported state and probe whoami.
    status = tc.run(["auth", "status", "--json"])
    if status.exit_code != 0:
        raise AssertionError(f"status after import exited {status.exit_code}")
    _assert_no_secret_result(status, secrets)
    requests = _assert_status_request_sequence(status, 1)
    if requests[0].cookies != cookies:
        raise AssertionError("status after import did not send imported cookies")
    fields = _status_fields(tc, status)
    if not fields["ok"] or fields["valid"] is not True:
        raise AssertionError("status after import did not report valid=true")
    return {"requests": 1, "files": tree_files(tc.config)}


@case("AUTH17-import-valid-human", "import-session valid human output", "AUTH-17")
def import_valid_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("I2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = _run_import(tc, cookies, json_output=False)
    if result.exit_code != 0:
        raise AssertionError(f"human import exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("human import contacted the network")
    if result.stderr.strip():
        raise AssertionError("human import wrote stderr")
    if "Session sealed" not in result.stdout:
        raise AssertionError("human import did not confirm sealed session")
    if not tc.cookie_file.is_file():
        raise AssertionError("human import did not write sealed state")
    assert_no_secret_tree(tc.config, secrets)
    return {"requests": 0}


@case("AUTH17-import-rejects-foreign-origin", "import rejects non-exact origins", "AUTH-17", "AUTH-25")
def import_rejects_foreign_origin(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("O1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    bad_origins = [
        "https://wrong.invalid",
        "http://lighthouse.manipal.edu",
        "https://lighthouse.manipal.edu/",
        "https://lighthouse.manipal.edu:443",
        "https://lighthouse.manipal.edu/d2l/home",
        "https://LIGHTHOUSE.MANIPAL.EDU",
        "https://user@lighthouse.manipal.edu",
        "https://lighthouse.manipal.edu?x=1",
        "https://lighthouse.manipal.edu#frag",
    ]
    for origin in bad_origins:
        tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
        result = _run_import(tc, cookies, origin=origin)
        _assert_import_failure(tc, result, secrets)
        if tc.cookie_file.exists():
            raise AssertionError("rejected origin still wrote cookie state")
    return {"rejected": len(bad_origins)}


@case("AUTH17-import-rejects-cookie-shapes", "import rejects malformed cookie documents", "AUTH-17", "AUTH-19")
def import_rejects_cookie_shapes(tc: TargetCase) -> dict[str, Any]:
    base = synthetic_cookies("C1")
    secrets = synthetic_secret_map(base)
    tc.fixture.reset(whoami_scenario(base))
    invalid_cookies: list[dict[str, Any] | Any] = []
    for name in COOKIE_NAMES:
        missing = dict(base)
        missing.pop(name)
        invalid_cookies.append(missing)
    extra = dict(base)
    extra["d2lExtra"] = "SENTINEL-EXTRA-VAL"
    invalid_cookies.append(extra)
    lower = {name.lower(): value for name, value in base.items()}
    invalid_cookies.append(lower)
    for bad_value in ("", "   ", "bad\nvalue", "bad\rvalue", "bad\x00value", "bad\x1fvalue", "bad\x7fvalue", 123, None, ["x"], True):
        bad = dict(base)
        bad["d2lSessionVal"] = bad_value
        invalid_cookies.append(bad)
    invalid_cookies.extend([None, [], "not-an-object"])

    for bad in invalid_cookies:
        doc = json.dumps({"origin": ORIGIN, "cookies": bad})
        result = _run_import(tc, base, doc=doc)
        _assert_import_failure(tc, result, secrets)
        if tc.cookie_file.exists():
            raise AssertionError("malformed cookies still wrote state")

    bad_docs = [
        "",
        "{",
        "[]",
        json.dumps({"origin": ORIGIN}),
        json.dumps({"cookies": base}),
        json.dumps({"origin": ORIGIN, "cookies": base}) + " trailing",
        '{"origin": "' + ORIGIN + '", "cookies": {"d2lSameSiteCanaryA": "x", "d2lSameSiteCanaryB": "x", "d2lSecureSessionVal": "x", "d2lSessionVal": "x"}, "extra": NaN}',
        '{"origin": "' + ORIGIN + '", "cookies": {"d2lSameSiteCanaryA": "x", "d2lSameSiteCanaryB": "x", "d2lSecureSessionVal": "x", "d2lSessionVal": "x"}, "extra": Infinity}',
    ]
    for doc in bad_docs:
        result = _run_import(tc, base, doc=doc)
        _assert_import_failure(tc, result, secrets)
        if tc.cookie_file.exists():
            raise AssertionError("malformed JSON still wrote state")

    # Size cap: a valid-looking document one byte over 65536 must be rejected.
    oversized_padding = "x" * (65536 + 1)
    doc = json.dumps({"origin": ORIGIN, "cookies": base, "padding": oversized_padding})
    result = _run_import(tc, base, doc=doc)
    _assert_import_failure(tc, result, secrets)
    if tc.cookie_file.exists():
        raise AssertionError("oversized import still wrote state")
    return {"rejected_cookie_shapes": len(invalid_cookies), "rejected_documents": len(bad_docs) + 1}


@case("AUTH17-import-preserves-existing-on-reject", "rejected import leaves an existing valid session intact", "AUTH-17")
def import_preserves_existing(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("P1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    before = tc.cookie_file.read_bytes()
    bad = dict(cookies)
    bad.pop("d2lSessionVal")
    result = _run_import(tc, cookies, doc=json.dumps({"origin": ORIGIN, "cookies": bad}))
    _assert_import_failure(tc, result, secrets)
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("rejected import modified the existing sealed session")
    status = tc.run(["auth", "status", "--json"])
    if status.exit_code != 0:
        raise AssertionError("existing session stopped working after rejected import")
    _assert_status_request_sequence(status, 1)
    return {"requests": 0}


@case("AUTH17-import-replaces-session", "new valid import replaces the sealed session", "AUTH-17")
def import_replaces_session(tc: TargetCase) -> dict[str, Any]:
    old = synthetic_cookies("R1")
    new = synthetic_cookies("R2")
    secrets = synthetic_secret_map({**old, **new})
    tc.fixture.reset(whoami_scenario(old))
    _setup_import(tc, old)
    tc.fixture.reset(whoami_scenario(new))
    result = _run_import(tc, new)
    _assert_import_success(tc, result, new, secrets)
    if tc.cookie_file.exists():
        blob = tc.cookie_file.read_bytes()
        for label, value in synthetic_secret_map(old).items():
            if value.encode() in blob:
                raise AssertionError(f"old synthetic secret {label} survived replacement")
    assert_no_secret_tree(tc.config, secrets)
    status = tc.run(["auth", "status", "--json"])
    if status.exit_code != 0:
        raise AssertionError(f"status after replacement exited {status.exit_code}")
    _assert_no_secret_result(status, secrets)
    requests = _assert_status_request_sequence(status, 1)
    if requests[0].cookies != new:
        raise AssertionError("status did not use the replacement cookies")
    return {"requests": 1}


@case("AUTH17-import-usage-site-json", "import rejects old --site with safe JSON usage", "AUTH-17", "AUTH-11")
def import_usage_site_json(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("U1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(
        ["auth", "import-session", "--site", "lighthouse", "--json"],
        stdin=_import_document(cookies),
    )
    if result.exit_code != 1:
        raise AssertionError(f"JSON usage error exited {result.exit_code}, expected 1")
    doc = parse_json_document(result.stdout)
    _assert_no_secret_result(result, secrets)
    if "lighthouse" in result.stdout or "lighthouse" in result.stderr:
        raise AssertionError("JSON usage error echoed the rejected value")
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError("native usage error envelope mismatch")
        err = doc.get("error")
        if not isinstance(err, dict) or not isinstance(err.get("code"), str) or not isinstance(err.get("message"), str):
            raise AssertionError("native usage error lacks error object")
    else:
        if doc != {"error": REF_USAGE}:
            raise AssertionError("reference JSON usage error shape mismatch")
        if "Invalid command arguments" not in result.stderr:
            raise AssertionError("reference usage stderr lacks generic message")
    if tc.cookie_file.exists() or result.requests:
        raise AssertionError("usage failure wrote state or contacted network")
    return {"exit": 1}


@case("AUTH17-import-usage-site-human", "import rejects old --site with human usage exit 2", "AUTH-17", "AUTH-11")
def import_usage_site_human(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("U2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(
        ["auth", "import-session", "--site", "lighthouse"],
        stdin=_import_document(cookies),
    )
    if result.exit_code != 2:
        raise AssertionError(f"human usage error exited {result.exit_code}, expected 2")
    _assert_no_secret_result(result, secrets)
    if result.stdout.strip():
        raise AssertionError("human usage error wrote stdout")
    if "lighthouse" in result.stderr:
        raise AssertionError("human usage error echoed the rejected value")
    if "Invalid command arguments" not in result.stderr:
        raise AssertionError("human usage stderr lacks generic message")
    if tc.cookie_file.exists() or result.requests:
        raise AssertionError("usage failure wrote state or contacted network")
    return {"exit": 2}


@case("AUTH17-import-rejects-tty-stdin", "import rejects a TTY stdin without reading it", "AUTH-17")
def import_rejects_tty(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("Y1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run_tty(["auth", "import-session", "--json"])
    _assert_import_failure(tc, result, secrets)
    if tc.cookie_file.exists():
        raise AssertionError("TTY import wrote state")
    return {"rejected": True}


@case("AUTH17-import-lock-waits", "built-in import waits on the sign-in lock", "AUTH-17", "AUTH-23", native_supported=False, native_note="native lock filename to confirm from fixture")
def import_lock_waits(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("L1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    stdin_path = tc.root / "import.json"
    stdin_path.write_text(_import_document(cookies), encoding="utf-8")
    stdin_path.chmod(0o600)
    with hold_flock(tc.lock_file):
        proc, mark, started = tc.start_import_waiting(
            ["auth", "import-session", "--json"], stdin_path
        )
        try:
            time.sleep(0.6)
            if proc.poll() is not None:
                raise AssertionError("import did not wait for the held sign-in lock")
            if tc.cookie_file.exists():
                raise AssertionError("import wrote cookies while the sign-in lock was held")
        finally:
            pass
        # Exiting the context releases the flock; the waiting import completes.
        pass
    result = tc.finish_waiting(proc, mark, started, ["auth", "import-session", "--json"])
    _assert_import_success(tc, result, cookies, secrets)
    if not tc.lock_file.exists():
        raise AssertionError("sign-in lock file was not left in place")
    assert_modes(tc.lock_file, 0o600)
    return {"waited": True}


@case("AUTH17-import-lock-symlink", "import rejects a symlinked lock target", "AUTH-17", "AUTH-19", "AUTH-23", native_supported=False, native_note="native lock filename to confirm from fixture")
def import_lock_symlink(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("L2")
    secrets = synthetic_secret_map(cookies, {"outside": "SENTINEL-OUTSIDE-LOCK-55"})
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    outside = tc.root / "outside_lock_target"
    outside.write_text(secrets["outside"], encoding="utf-8")
    outside.chmod(0o600)
    before = outside.read_bytes()
    tc.lock_file.symlink_to(outside)
    result = _run_import(tc, cookies)
    _assert_import_failure(tc, result, secrets)
    if outside.read_bytes() != before:
        raise AssertionError("symlink target was modified")
    if not tc.lock_file.is_symlink():
        raise AssertionError("lock symlink was replaced")
    if tc.cookie_file.exists():
        raise AssertionError("symlinked lock still allowed cookie write")
    return {"rejected": True}


@case("AUTH17-import-override-no-wait", "override import does not wait for built-in sign-in lock", "AUTH-17", "AUTH-25", native_supported=False, native_note="override connection is reference-only")
def import_override_no_wait(tc: TargetCase) -> dict[str, Any]:
    if tc.is_native:
        raise AssertionError("override connection is not a native seam")
    override_origin = "https://sandbox.invalid"
    cookies = synthetic_cookies("V1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    override_dir = tc.root / "override-config"
    override_dir.mkdir(mode=0o700)
    document = json.dumps({"origin": override_origin, "cookies": cookies})
    with hold_flock(tc.lock_file):
        started = time.monotonic()
        result = tc.run(
            ["auth", "import-session", "--json"],
            stdin=document,
            override_origin=override_origin,
            override_cookie_dir=override_dir,
            timeout=10,
        )
        elapsed = time.monotonic() - started
    _assert_import_success(tc, result, cookies, secrets)
    if elapsed > 6:
        raise AssertionError("override import waited for the built-in sign-in lock")
    sealed = override_dir / "cookies.json"
    if not sealed.is_file():
        raise AssertionError("override import did not seal into its own cookie directory")
    assert_no_secret_tree(override_dir, secrets)
    return {"elapsed": round(elapsed, 2)}


@case("AUTH17-origin-artifact-isolation", "foreign-origin sealed artifact is not used by built-in session", "AUTH-17", "AUTH-25", native_supported=False, native_note="foreign sealed artifact requires reference-only override seam")
def origin_artifact_isolation(tc: TargetCase) -> dict[str, Any]:
    if tc.is_native:
        raise AssertionError("override connection is not a native seam")
    override_origin = "https://sandbox.invalid"
    cookies = synthetic_cookies("F1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    override_dir = tc.root / "override-config"
    override_dir.mkdir(mode=0o700)
    document = json.dumps({"origin": override_origin, "cookies": cookies})
    result = tc.run(
        ["auth", "import-session", "--json"],
        stdin=document,
        override_origin=override_origin,
        override_cookie_dir=override_dir,
    )
    _assert_import_success(tc, result, cookies, secrets)
    foreign_file = override_dir / "cookies.json"
    if not foreign_file.is_file():
        raise AssertionError("override import did not seal cookies")
    # Copy the genuinely sealed foreign-origin artifact into the built-in path.
    tc.cookie_file.parent.mkdir(mode=0o700, exist_ok=True)
    tc.cookie_file.write_bytes(foreign_file.read_bytes())
    tc.cookie_file.chmod(0o600)
    status = tc.run(["auth", "status", "--json"])
    if status.exit_code != 1:
        raise AssertionError("foreign-origin artifact was accepted as a built-in session")
    _assert_no_secret_result(status, secrets)
    if status.requests:
        raise AssertionError("foreign-origin artifact triggered a network probe")
    fields = _status_fields(tc, status)
    if fields["valid"] is not False:
        raise AssertionError("foreign-origin artifact did not fail closed")
    if not tc.is_native:
        expected = {
            "valid": False,
            "unattended_login": UNATTENDED_OFF,
            "error": REF_NO_COOKIES,
        }
        if fields["doc"] != expected:
            raise AssertionError("reference foreign-origin artifact error shape mismatch")
    return {"requests": 0}


@case("AUTH17-import-rejects-foreign-origin-existing", "foreign origin rejection preserves existing sealed session", "AUTH-17")
def import_rejects_foreign_existing(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("Q1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    before = tc.cookie_file.read_bytes()
    result = _run_import(tc, cookies, origin="https://wrong.invalid")
    _assert_import_failure(tc, result, secrets)
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("rejected origin modified existing session artifact")
    return {"rejected": True}


# ---------------------------------------------------------------------------
# AUTH-18 passphrase / key source
# ---------------------------------------------------------------------------

@case("AUTH18-wrong-passphrase-status", "wrong passphrase fails safe without network", "AUTH-18", "AUTH-01")
def status_wrong_passphrase(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("W1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies, passphrase="correct-passphrase")
    before = tc.cookie_file.read_bytes()
    tc.fixture.reset(whoami_scenario(cookies))
    wrong = tc.run(["auth", "status", "--json"], passphrase="wrong-passphrase")
    if wrong.exit_code != 1:
        raise AssertionError(f"wrong-passphrase status exited {wrong.exit_code}")
    _assert_no_secret_result(wrong, secrets)
    if wrong.requests:
        raise AssertionError("wrong-passphrase status contacted the network")
    fields = _status_fields(tc, wrong)
    if fields["valid"] is not False:
        raise AssertionError("wrong passphrase reported a valid session")
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("wrong passphrase modified sealed cookies")
    if not tc.is_native:
        if "could not be unlocked" not in wrong.stderr:
            raise AssertionError("reference wrong-passphrase stderr lacks unlock warning")
        if "No cookies found" not in wrong.stdout:
            raise AssertionError("reference wrong-passphrase did not report no cookies")
    # Correct passphrase still works afterwards (recorded provider survives env).
    tc.fixture.reset(whoami_scenario(cookies))
    good = tc.run(["auth", "status", "--json"], passphrase="correct-passphrase")
    if good.exit_code != 0:
        raise AssertionError(f"correct-passphrase status exited {good.exit_code}")
    _assert_no_secret_result(good, secrets)
    _assert_status_request_sequence(good, 1)
    return {"wrong_requests": 0, "good_requests": 1}


@case("AUTH18-import-no-key-source", "import fails cleanly with no key source", "AUTH-18", "AUTH-17")
def import_no_key_source(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("K1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    result = _run_import(tc, cookies, passphrase=None)
    _assert_import_failure(tc, result, secrets)
    if tc.cookie_file.exists():
        raise AssertionError("import without key source wrote a cookie artifact")
    assert_no_secret_tree(tc.root, secrets)
    return {"rejected": True}


@case("AUTH18-import-kdf-envelope", "import seals v2 passphrase envelope with fresh salt", "AUTH-18", "AUTH-17", native_supported=False, native_note="reference envelope fields are format-specific")
def import_kdf_envelope(tc: TargetCase) -> dict[str, Any]:
    first = synthetic_cookies("K2")
    second = synthetic_cookies("K3")
    secrets = synthetic_secret_map({**first, **second})
    tc.fixture.reset(whoami_scenario(first))
    _setup_import(tc, first)
    envelope1 = _assert_reference_envelope(tc, synthetic_secret_map(first))
    contents1 = tc.cookie_file.read_bytes()
    tc.fixture.reset(whoami_scenario(second))
    _setup_import(tc, second)
    envelope2 = _assert_reference_envelope(tc, synthetic_secret_map(second))
    contents2 = tc.cookie_file.read_bytes()
    if envelope1["kdf_salt"] == envelope2["kdf_salt"]:
        raise AssertionError("import reused the same KDF salt")
    if contents1 == contents2:
        raise AssertionError("import did not reseal with a fresh envelope")
    assert_no_secret_tree(tc.config, secrets)
    return {"fresh_salt": True}


@case("AUTH18-corrupt-envelope-status", "corrupt sealed envelope fails safe on status", "AUTH-18", "AUTH-19", native_supported=False, native_note="native envelope ciphertext field layout pending fixture")
def status_corrupt_envelope(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("X1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    doc = read_json_file(tc.cookie_file)
    ciphertext = doc["ciphertext"]
    flipped = ("A" if ciphertext[-1] != "A" else "B")
    doc["ciphertext"] = ciphertext[:-1] + flipped
    tc.cookie_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    before = tc.cookie_file.read_bytes()
    tc.fixture.reset(whoami_scenario(cookies))
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"corrupt-envelope status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("corrupt-envelope status contacted the network")
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("corrupt-envelope status modified sealed file")
    if "could not be unlocked" not in result.stderr:
        raise AssertionError("corrupt-envelope status lacks sanitized unlock warning")
    return {"requests": 0}


@case("AUTH18-unsupported-kdf-iterations", "unsupported KDF iteration count is rejected safely", "AUTH-18", "AUTH-19", native_supported=False, native_note="native envelope KDF field layout pending fixture")
def status_bad_kdf_iterations(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("X2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    _setup_import(tc, cookies)
    for bad_value in (10, 999_999_999, "600000", True):
        doc = read_json_file(tc.cookie_file)
        if bad_value == 10:
            # start from the original valid envelope for each variant
            pass
        doc["kdf_iterations"] = bad_value
        tc.cookie_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        tc.cookie_file.chmod(0o600)
        before = tc.cookie_file.read_bytes()
        tc.fixture.reset(whoami_scenario(cookies))
        result = tc.run(["auth", "status", "--json"])
        if result.exit_code != 1:
            raise AssertionError(f"bad-iterations status exited {result.exit_code}")
        _assert_no_secret_result(result, secrets)
        if result.requests:
            raise AssertionError("bad-iterations status contacted the network")
        if tc.cookie_file.read_bytes() != before:
            raise AssertionError("bad-iterations status modified sealed file")
        if "could not be unlocked" not in result.stderr:
            raise AssertionError("bad-iterations status lacks unlock warning")
        # restore a valid envelope for the next variant by re-importing
        tc.fixture.reset(whoami_scenario(cookies))
        _setup_import(tc, cookies)
    return {"variants": 4}


# ---------------------------------------------------------------------------
# AUTH-19 / AUTH-20 storage and path safety
# ---------------------------------------------------------------------------

@case("AUTH19-config-dir-symlink", "symlinked config directory is rejected without reading target", "AUTH-19")
def config_dir_symlink(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("S2")
    secrets = synthetic_secret_map(cookies, {"target": "SENTINEL-TARGET-CFG-91"})
    tc.fixture.reset(whoami_scenario(cookies))
    outside = tc.root / "outside_config"
    outside.mkdir(mode=0o700)
    target_cookie = outside / tc.cookie_file_name
    target_cookie.write_text(
        json.dumps({"origin": ORIGIN, "cookies": {"d2lSessionVal": secrets["target"]}}),
        encoding="utf-8",
    )
    target_cookie.chmod(0o600)
    before = target_cookie.read_bytes()
    tc.config.symlink_to(outside, target_is_directory=True)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"symlinked config status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("symlinked config status contacted the network")
    fields = _status_fields(tc, result)
    if fields["valid"] is not False:
        raise AssertionError("symlinked config did not fail closed")
    if not tc.is_native:
        expected = {
            "valid": False,
            "unattended_login": {"configured": False, "blocked": True},
            "error": "Command failed.",
        }
        if fields["doc"] != expected:
            raise AssertionError("reference symlinked config error shape mismatch")
        if result.stderr.strip() != "Error: Command failed.":
            raise AssertionError("reference symlinked config stderr mismatch")
    if target_cookie.read_bytes() != before:
        raise AssertionError("symlinked config directory target was modified")
    if not tc.config.is_symlink():
        raise AssertionError("config symlink was replaced")
    return {"rejected": True}


@case("AUTH19-cookie-file-symlink-status", "symlinked cookie file is rejected without reading target", "AUTH-19")
def cookie_file_symlink_status(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("S3")
    secrets = synthetic_secret_map(cookies, {"outside": "SENTINEL-OUTSIDE-COOKIE-92"})
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    outside = tc.root / "outside_cookies"
    outside.write_text(
        json.dumps({"origin": ORIGIN, "cookies": {"d2lSessionVal": secrets["outside"]}}),
        encoding="utf-8",
    )
    outside.chmod(0o600)
    before = outside.read_bytes()
    tc.cookie_file.symlink_to(outside)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"symlinked cookie status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("symlinked cookie status contacted the network")
    if outside.read_bytes() != before:
        raise AssertionError("symlink target was modified")
    if not tc.cookie_file.is_symlink():
        raise AssertionError("cookie symlink was replaced")
    return {"rejected": True}


@case("AUTH19-import-cookie-symlink", "import rejects a symlinked cookie target without touching it", "AUTH-19", "AUTH-17")
def import_cookie_symlink(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("S4")
    secrets = synthetic_secret_map(cookies, {"outside": "SENTINEL-OUTSIDE-IMPORT-93"})
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    outside = tc.root / "outside_import_target"
    outside.write_text(secrets["outside"], encoding="utf-8")
    outside.chmod(0o600)
    before = outside.read_bytes()
    tc.cookie_file.symlink_to(outside)
    result = _run_import(tc, cookies)
    _assert_import_failure(tc, result, secrets)
    if outside.read_bytes() != before:
        raise AssertionError("import modified symlink target")
    if not tc.cookie_file.is_symlink():
        raise AssertionError("import replaced cookie symlink")
    return {"rejected": True}


@case("AUTH19-import-config-symlink", "import rejects a symlinked config directory without writes", "AUTH-19", "AUTH-17")
def import_config_symlink(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("S5")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    outside = tc.root / "outside_import_cfg"
    outside.mkdir(mode=0o700)
    tc.config.symlink_to(outside, target_is_directory=True)
    result = _run_import(tc, cookies)
    _assert_import_failure(tc, result, secrets)
    if any(outside.iterdir()):
        raise AssertionError("import wrote into the symlinked config directory target")
    if not tc.config.is_symlink():
        raise AssertionError("config symlink was replaced")
    return {"rejected": True}


@case("AUTH19-malformed-cookie-file", "malformed cookie JSON is ignored safely", "AUTH-19", "AUTH-20")
def malformed_cookie_file(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("B1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    tc.cookie_file.write_text("{ this is not valid json", encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    before = tc.cookie_file.read_bytes()
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"malformed cookie status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("malformed cookie file triggered network")
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("malformed cookie file was modified")
    fields = _status_fields(tc, result)
    if fields["valid"] is not False:
        raise AssertionError("malformed cookie file did not fail closed")
    return {"requests": 0}


@case("AUTH19-import-loose-perms-normalized", "import leaves config directory and files private", "AUTH-19", "AUTH-17")
def import_loose_perms_normalized(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("M2")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o755, parents=True, exist_ok=True)
    tc.config.chmod(0o755)
    result = _run_import(tc, cookies)
    _assert_import_success(tc, result, cookies, secrets)
    if tc.config.stat().st_mode & 0o777 != 0o700:
        raise AssertionError("import did not make existing config directory 0700")
    assert_modes(tc.cookie_file, 0o600)
    assert_private_tree(tc.config)
    assert_no_secret_tree(tc.config, secrets)
    return {"private": True}


@case("AUTH19-legacy-plaintext-upgrade", "normal status upgrades legacy plaintext cookies sealed", "AUTH-19", "AUTH-20", native_supported=False, native_note="legacy plaintext policy in new CLI needs fixture confirmation")
def legacy_plaintext_upgrade(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("L3")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    old = (_datetime.datetime.now(_datetime.timezone.utc) - _datetime.timedelta(days=2)).isoformat()
    legacy = {"cookies": cookies, "extracted_at": old}
    tc.cookie_file.write_text(json.dumps(legacy), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 0:
        raise AssertionError(f"legacy upgrade status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    _assert_status_request_sequence(result, 1)
    if tc.cookie_file.read_text(encoding="utf-8").find('"ciphertext"') < 0:
        raise AssertionError("legacy plaintext cookies were not upgraded to a sealed envelope")
    assert_no_secret_tree(tc.config, secrets)
    doc = _assert_reference_envelope(tc, secrets)
    if doc["extracted_at"] != old:
        raise AssertionError("legacy extracted_at was not preserved during upgrade")
    return {"upgraded": True}


@case("AUTH19-legacy-no-key-unchanged", "legacy plaintext is not used or rewritten without a key source", "AUTH-19", "AUTH-18", native_supported=False, native_note="legacy plaintext policy in new CLI needs fixture confirmation")
def legacy_no_key_unchanged(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("L4")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    legacy = {"cookies": cookies, "extracted_at": _datetime.datetime.now(_datetime.timezone.utc).isoformat()}
    tc.cookie_file.write_text(json.dumps(legacy), encoding="utf-8")
    tc.cookie_file.chmod(0o600)
    before = tc.cookie_file.read_bytes()
    result = tc.run(["auth", "status", "--json"], passphrase=None)
    if result.exit_code != 1:
        raise AssertionError(f"legacy no-key status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("legacy no-key status contacted the network")
    if tc.cookie_file.read_bytes() != before:
        raise AssertionError("legacy file was modified without key source")
    if "legacy plaintext cookies were not used" not in result.stderr:
        raise AssertionError("legacy no-key stderr lacks sanitized warning")
    return {"unchanged": True}


@case("AUTH21-status-corrupt-breaker-state", "corrupt breaker state fails closed as blocked", "AUTH-03", "AUTH-21")
def status_corrupt_breaker_state(tc: TargetCase) -> dict[str, Any]:
    cookies = synthetic_cookies("R1")
    secrets = synthetic_secret_map(cookies)
    tc.fixture.reset(whoami_scenario(cookies))
    tc.config.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_file = tc.config / ("renewal.json" if tc.is_native else "relogin_state.json")
    state_file.write_text("{broken state", encoding="utf-8")
    state_file.chmod(0o600)
    result = tc.run(["auth", "status", "--json"])
    if result.exit_code != 1:
        raise AssertionError(f"corrupt breaker status exited {result.exit_code}")
    _assert_no_secret_result(result, secrets)
    if result.requests:
        raise AssertionError("corrupt breaker status contacted the network")
    fields = _status_fields(tc, result)
    if tc.is_native:
        if "blocked" in fields:
            if fields["blocked"] is not True:
                raise AssertionError("native corrupt breaker state was not reported blocked")
        elif isinstance(fields.get("fields"), dict) and "blocked" in fields["fields"]:
            if fields["fields"]["blocked"] is not True:
                raise AssertionError("native corrupt breaker detail was not reported blocked")
    else:
        expected = {
            "valid": False,
            "unattended_login": {"configured": False, "blocked": True},
            "error": REF_NO_COOKIES,
        }
        if fields["doc"] != expected:
            raise AssertionError("reference corrupt breaker status JSON mismatch")
    return {"requests": 0}
