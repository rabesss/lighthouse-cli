"""Shared offline fixture helpers for read-command reference comparisons.

This package reuses the isolated sandbox, synthetic HTTPS listener and CLI
adapters from ``auth_parity.harness`` without importing or modifying any auth
case module.  Synthetic routes model the documented D2L endpoints; assertions
check projections, request paths, cookies, local course-config state, exit codes
and secret absence.  Native success/failure envelopes are normalized only for
the approved D-04/D-05/D-06 interface differences.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# Allow importing the sibling auth_parity package whether this module is
# imported through the read_parity package or executed from a script.
_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from auth_parity.harness import (  # noqa: E402
    CANONICAL_ORIGINS,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    Reply,
    RecordedRequest,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    parse_json_document,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
)

ORIGIN = "https://lighthouse.manipal.edu"
API_LE = f"{ORIGIN}/d2l/api/le/1.93"
ENROLLMENTS_PATH = "/d2l/api/lp/1.47/enrollments/myenrollments/"
SEMESTERS_PATH = "/d2l/le/manageCourses/api/mysemesters"
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"

D06_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

Route = Reply | Callable[[RecordedRequest], Reply]
Routes = dict[tuple[str, str], Route]


@dataclass
class Case:
    id: str
    title: str
    rows: tuple[str, ...]
    fn: Callable[[TargetCase], dict[str, Any]]


def case_registry() -> tuple[list[Case], Callable[..., Callable[[Callable[[TargetCase], dict[str, Any]]], Callable[[TargetCase], dict[str, Any]]]]]:
    cases: list[Case] = []

    def case(case_id: str, title: str, *rows: str):
        def decorate(fn: Callable[[TargetCase], dict[str, Any]]) -> Callable[[TargetCase], dict[str, Any]]:
            cases.append(Case(id=case_id, title=title, rows=tuple(rows), fn=fn))
            return fn

        return decorate

    return cases, case


# ---------------------------------------------------------------------------
# Synthetic fixture routes
# ---------------------------------------------------------------------------

def routes_handler(routes: Routes, *, fallback: Reply | None = None) -> Callable[[RecordedRequest], Reply]:
    default = fallback or Reply.json(404, {"Message": "unexpected fixture request"})

    def handler(request: RecordedRequest) -> Reply:
        route = routes.get((request.method, request.path))
        if route is None:
            return default
        if callable(route):
            return route(request)
        return route

    return handler


def install_routes(tc: TargetCase, routes: Routes, *, fallback: Reply | None = None) -> None:
    tc.fixture.reset(routes_handler(routes, fallback=fallback))


def json_reply(data: Any, status: int = 200, headers: dict[str, str] | None = None) -> Reply:
    return Reply.json(status, data, headers=headers)


def text_reply(body: str, status: int = 200, content_type: str = "text/plain; charset=utf-8") -> Reply:
    return Reply(status=status, headers={"Content-Type": content_type}, body=body.encode("utf-8"))


def enrollment(
    course_id: Any,
    name: Any = "",
    code: Any = "",
    *,
    active: Any = True,
    type_code: Any = "Course Offering",
    include_access: bool = True,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "OrgUnit": {
            "Id": course_id,
            "Name": name,
            "Code": code,
            "Type": {"Code": type_code, "Id": 3},
        }
    }
    if include_access:
        record["Access"] = {"IsActive": active}
    return record


def enrollment_page(items: list[Any], next_url: str | None = None) -> dict[str, Any]:
    page: dict[str, Any] = {"Items": items}
    if next_url is not None:
        page["Next"] = next_url
    return page


def objects_page(items: list[Any], next_url: str | None = None) -> dict[str, Any]:
    page: dict[str, Any] = {"Objects": items}
    if next_url is not None:
        page["Next"] = next_url
    return page


# ---------------------------------------------------------------------------
# CLI invocation with reference/native command-name translation
# ---------------------------------------------------------------------------

def run_raw(
    tc: TargetCase,
    reference_argv: list[str],
    native_argv: list[str] | None = None,
    **kwargs: Any,
) -> Result:
    if tc.is_native:
        if native_argv is None:
            raise AssertionError("native argv mapping is missing for this invocation")
        argv = native_argv
    else:
        argv = reference_argv
    return tc.run(argv, **kwargs)


def run_semester_list(tc: TargetCase, *, json_output: bool = False, **kwargs: Any) -> Result:
    opts = ["--json"] if json_output else []
    return run_raw(tc, ["semesters", *opts], ["semester", "list", *opts], **kwargs)


def run_course_list(
    tc: TargetCase,
    *,
    semester: str | None = None,
    tracked: bool = False,
    json_output: bool = False,
    **kwargs: Any,
) -> Result:
    opts: list[str] = []
    if semester is not None:
        opts += ["--semester", semester]
    if tracked:
        opts += ["--tracked"]
    if json_output:
        opts += ["--json"]
    return run_raw(tc, ["courses", *opts], ["course", "list", *opts], **kwargs)


def run_content(tc: TargetCase, course_id: str, *, json_output: bool = False, **kwargs: Any) -> Result:
    opts = ["--json"] if json_output else []
    return run_raw(
        tc,
        ["content", course_id, *opts],
        ["content", "show", course_id, *opts],
        **kwargs,
    )


def run_quiz_show(
    tc: TargetCase,
    course_id: str,
    quiz_id: str,
    *,
    json_output: bool = False,
    **kwargs: Any,
) -> Result:
    opts = ["--json"] if json_output else []
    return run_raw(
        tc,
        ["quiz", course_id, quiz_id, *opts],
        ["quiz", "show", course_id, quiz_id, *opts],
        **kwargs,
    )


def _listing_argv(
    tc: TargetCase,
    reference_name: str,
    native_name: list[str],
    course_id: str | None,
    json_output: bool,
) -> tuple[list[str], list[str]]:
    opts = ["--json"] if json_output else []
    pos = [course_id] if course_id is not None else []
    return [reference_name, *pos, *opts], [*native_name, *pos, *opts]


def run_grade_list(tc: TargetCase, course_id: str | None = None, *, json_output: bool = False, **kwargs: Any) -> Result:
    ref, nat = _listing_argv(tc, "grades", ["grade", "list"], course_id, json_output)
    return run_raw(tc, ref, nat, **kwargs)


def run_announcement_list(tc: TargetCase, course_id: str | None = None, *, json_output: bool = False, **kwargs: Any) -> Result:
    ref, nat = _listing_argv(tc, "announcements", ["announcement", "list"], course_id, json_output)
    return run_raw(tc, ref, nat, **kwargs)


def run_calendar_list(tc: TargetCase, course_id: str | None = None, *, json_output: bool = False, **kwargs: Any) -> Result:
    ref, nat = _listing_argv(tc, "calendar", ["calendar", "list"], course_id, json_output)
    return run_raw(tc, ref, nat, **kwargs)


def run_quiz_list(tc: TargetCase, course_id: str | None = None, *, json_output: bool = False, **kwargs: Any) -> Result:
    ref, nat = _listing_argv(tc, "quizzes", ["quiz", "list"], course_id, json_output)
    return run_raw(tc, ref, nat, **kwargs)


def run_assignment_list(tc: TargetCase, course_id: str | None = None, *, json_output: bool = False, **kwargs: Any) -> Result:
    ref, nat = _listing_argv(tc, "assignments", ["assignment", "list"], course_id, json_output)
    return run_raw(tc, ref, nat, **kwargs)


def config_argv(
    tc: TargetCase,
    action: str,
    *,
    course: str | None = None,
    semester: str | None = None,
    json_output: bool = False,
    reference_list_flag: bool = False,
) -> tuple[list[str], list[str]]:
    """Return (reference_argv, native_argv) for the config course commands."""
    if action == "setup":
        # The Python CLI has no --json for the interactive setup.
        return ["config", "courses"], ["config", "course", "setup"] + (["--json"] if json_output else [])
    if action == "list":
        if json_output:
            ref = ["config", "courses"] + (["--list"] if reference_list_flag else []) + ["--json"]
            nat = ["config", "course", "list", "--json"]
        else:
            ref = ["config", "courses", "--list"]
            nat = ["config", "course", "list"]
        return ref, nat
    if action == "add":
        if course is None:
            raise ValueError("config add requires a course argument")
        ref = ["config", "courses", "--add", course]
        nat = ["config", "course", "add", course]
        if semester is not None:
            ref += ["--semester", semester]
            nat += ["--semester", semester]
        if json_output:
            ref += ["--json"]
            nat += ["--json"]
        return ref, nat
    if action == "remove":
        if course is None:
            raise ValueError("config remove requires a course argument")
        ref = ["config", "courses", "--remove", course]
        nat = ["config", "course", "remove", course]
        if json_output:
            ref += ["--json"]
            nat += ["--json"]
        return ref, nat
    if action == "reset":
        ref = ["config", "courses", "--reset"]
        nat = ["config", "course", "reset"]
        if json_output:
            ref += ["--json"]
            nat += ["--json"]
        return ref, nat
    raise ValueError(f"unknown config action: {action}")


def run_config(
    tc: TargetCase,
    action: str,
    *,
    course: str | None = None,
    semester: str | None = None,
    json_output: bool = False,
    reference_list_flag: bool = False,
    **kwargs: Any,
) -> Result:
    ref, nat = config_argv(
        tc,
        action,
        course=course,
        semester=semester,
        json_output=json_output,
        reference_list_flag=reference_list_flag,
    )
    return run_raw(tc, ref, nat, **kwargs)


# ---------------------------------------------------------------------------
# Cookie seeding and config state
# ---------------------------------------------------------------------------

def seed_cookies(
    tc: TargetCase,
    cookies: dict[str, str] | None = None,
    *,
    passphrase: str | None = DEFAULT_PASSPHRASE,
) -> tuple[dict[str, str], dict[str, str]]:
    """Seal four synthetic cookies through the target's import-session command."""
    selected = dict(cookies or synthetic_cookies("RP"))
    result = tc.run(
        ["auth", "import-session", "--json"],
        stdin=json.dumps({"origin": ORIGIN, "cookies": selected}),
        passphrase=passphrase,
        timeout=30.0,
    )
    if result.exit_code != 0:
        raise AssertionError(
            f"cookie import exited {result.exit_code}: {result.stderr[:400]!r} {result.stdout[:400]!r}"
        )
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"imported": True, "verified": False}}:
            raise AssertionError(f"native import-session JSON shape mismatch: {doc!r}")
    elif doc != {"imported": True, "verified": False}:
        raise AssertionError(f"reference import-session JSON shape mismatch: {doc!r}")
    if result.stderr.strip():
        raise AssertionError(f"cookie import wrote unexpected stderr: {result.stderr[:400]!r}")
    if result.requests:
        raise AssertionError("cookie import unexpectedly contacted the fixture")
    secrets = synthetic_secret_map(selected)
    assert_no_secret_text(result.stdout, secrets, "import stdout")
    assert_no_secret_text(result.stderr, secrets, "import stderr")
    return selected, secrets


def config_path(tc: TargetCase) -> Path:
    return tc.config / "course-config.json"


def ensure_private_config_dir(tc: TargetCase) -> Path:
    tc.config.mkdir(parents=True, exist_ok=True, mode=0o700)
    tc.config.chmod(0o700)
    return tc.config


def write_course_config(tc: TargetCase, tracked: Any) -> Path:
    path = config_path(tc)
    ensure_private_config_dir(tc)
    path.write_text(json.dumps({"tracked_courses": tracked}, indent=2, ensure_ascii=False), encoding="utf-8")
    path.chmod(0o600)
    return path


def write_raw_config(tc: TargetCase, text: str | bytes) -> Path:
    path = config_path(tc)
    ensure_private_config_dir(tc)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def read_course_config(tc: TargetCase) -> Any:
    return read_json_file(config_path(tc))


def assert_config_saved(tc: TargetCase, tracked: dict[str, Any]) -> None:
    path = config_path(tc)
    if not path.is_file():
        raise AssertionError("course-config.json was not created")
    assert_modes(tc.config, 0o700)
    assert_modes(path, 0o600)
    assert_no_tmp_files(tc.config)
    saved = read_json_file(path)
    if saved != {"tracked_courses": tracked}:
        raise AssertionError(f"course-config.json contents mismatch: {saved!r}")


def assert_private_config(tc: TargetCase) -> None:
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)


# ---------------------------------------------------------------------------
# Result assertions
# ---------------------------------------------------------------------------

def canonical_message(message: str) -> str:
    """Normalize the approved D-04/D-05 interface renames in fixed messages."""
    text = message
    for old, new in (
        ("LIGHTHOUSE_CONFIG_DIR", "LH_CONFIG_DIR"),
        ("LIGHTHOUSE_SECRETS_PASSPHRASE", "LH_SECRETS_PASSPHRASE"),
        ("LIGHTHOUSE_USERNAME", "LH_USERNAME"),
        ("LIGHTHOUSE_PASSWORD", "LH_PASSWORD"),
        ("LIGHTHOUSE_MFA_METHOD", "LH_MFA_METHOD"),
        ("LIGHTHOUSE_CDP_PORT", "LH_CDP_PORT"),
        ("lighthouse auth totp-setup", "lh auth totp setup"),
        ("lighthouse auth totp-remove", "lh auth totp remove"),
        ("lighthouse auth ", "lh auth "),
        ("lighthouse ", "lh "),
    ):
        text = text.replace(old, new)
    # D-04 maps old Click recovery commands to the planned `lh` command names.
    for old, new in (
        ("lh config courses (without flags) to set up.", "lh config course setup"),
        ("lh config courses --list", "lh config course list"),
        ("lh config courses", "lh config course setup"),
        ("lh courses", "lh course list"),
        ("lh semesters", "lh semester list"),
        ("lh assignments", "lh assignment list"),
    ):
        text = text.replace(old, new)
    return text


_DOCUMENTED_CODES = frozenset({
    "usage",
    "validation",
    "storage",
    "auth_failed",
    "session_expired",
    "permission",
    "permission_denied",
    "network",
    "network_error",
    "not_found",
    "rate_limited",
    "invalid_response",
    "refused",
    "cancelled",
    "unknown_outcome",
})


def _allowed_native_codes(message: str) -> tuple[str, ...]:
    """Return the D-06 stable-code categories allowed for a fixed message."""
    if message.startswith("Invalid command arguments."):
        return ("usage",)
    if message.startswith(("Session expired.", "No cookies found.")):
        return ("session_expired",)
    if message.startswith("Permission denied (HTTP 403)"):
        return ("permission", "permission_denied")
    if message.startswith(
        (
            "Remote server error",
            "Rate limited (HTTP",
            "Network error.",
            "The server returned an unexpected redirect.",
        )
    ):
        return ("network", "network_error", "rate_limited")
    if message.startswith("Not found (HTTP"):
        return ("network", "network_error", "not_found")
    if message.endswith("has an invalid shape."):
        return ("validation", "network", "network_error", "invalid_response")
    if message.startswith(
        (
            "Course not found",
            "Ambiguous course",
            "Course is not in your tracked courses",
            "No course config",
            "No tracked courses",
            "No matching semester",
            "Command failed. Run:",
        )
    ):
        return ("validation",)
    if message == "Command failed.":
        return ("storage", "validation")
    return tuple(sorted(_DOCUMENTED_CODES))


def assert_failure_payload(
    tc: TargetCase,
    raw_doc: Any,
    expected_fields: dict[str, Any],
    label: str,
) -> None:
    """Check the preserved non-secret failure payload on both targets.

    The reference puts structured fields beside the raw ``error`` string; the
    native D-06 envelope preserves those same fields under ``details``.
    """
    if tc.is_native:
        actual = raw_doc.get("details")
        if expected_fields:
            if actual != expected_fields:
                raise AssertionError(
                    f"{label}: native failure details mismatch: {actual!r} != {expected_fields!r}"
                )
        elif actual not in (None, {}):
            raise AssertionError(
                f"{label}: native failure unexpectedly carried details: {actual!r}"
            )
        return
    actual = {key: value for key, value in raw_doc.items() if key != "error"}
    if actual != expected_fields:
        raise AssertionError(f"{label}: failure payload mismatch: {actual!r} != {expected_fields!r}")


def parse_usage_failure(tc: TargetCase, result: Result, label: str) -> Any:
    """Parse the one-document usage failure for reference and native."""
    raw_doc, message = parse_failure(tc, result, label)
    if message != "Invalid command arguments. See --help.":
        raise AssertionError(f"{label}: usage message mismatch: {message!r}")
    assert_failure_payload(tc, raw_doc, {}, label)
    return raw_doc


def _debug_result(result: Result) -> str:
    return (
        f"exit={result.exit_code} requests={request_targets(result)} "
        f"stdout={result.stdout[:1000]!r} stderr={result.stderr[:1000]!r}"
    )


def expect_exit(result: Result, code: int, label: str) -> None:
    if result.exit_code != code:
        raise AssertionError(f"{label}: expected exit {code}, got {_debug_result(result)}")


def expect_no_stderr(result: Result, label: str) -> None:
    if result.stderr.strip():
        raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:800]!r}")


def expect_stdout_empty(result: Result, label: str) -> None:
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty stdout, got {result.stdout[:800]!r}")


def parse_success(tc: TargetCase, result: Result, label: str, *, exit_code: int = 0) -> Any:
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or set(doc) != {"ok", "data"} or doc.get("ok") is not True:
            raise AssertionError(f"{label}: native success lacks the D-06 ok=true envelope")
        return doc["data"]
    return doc


def parse_failure(tc: TargetCase, result: Result, label: str, *, exit_code: int = 1) -> tuple[Any, str]:
    """Parse a failure JSON document; return (raw_doc, canonical_message)."""
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"{label}: native failure lacks the D-06 ok=false envelope")
        keys = set(doc)
        if not {"ok", "error"} <= keys <= {"ok", "error", "details"}:
            raise AssertionError(f"{label}: native failure envelope keys mismatch")
        err = doc.get("error")
        if not isinstance(err, dict) or set(err) != {"code", "message"}:
            raise AssertionError(f"{label}: native failure error object keys mismatch")
        code = err.get("code")
        message = err.get("message")
        if not isinstance(code, str) or not D06_CODE_RE.fullmatch(code):
            raise AssertionError(f"{label}: native failure lacks a stable error code")
        if not isinstance(message, str) or not message:
            raise AssertionError(f"{label}: native failure lacks an error message")
        if "details" in doc and not isinstance(doc["details"], dict):
            raise AssertionError(f"{label}: native failure details is not an object")
        canonical = canonical_message(message)
        allowed = _allowed_native_codes(canonical)
        if code not in allowed:
            raise AssertionError(
                f"{label}: native failure code {code!r} is not in the expected "
                f"category {allowed!r} for message {canonical!r}"
            )
        return doc, canonical
    if not isinstance(doc, dict) or "error" not in doc:
        raise AssertionError(f"{label}: reference failure JSON lacks an error field")
    message = doc.get("error")
    if not isinstance(message, str) or not message:
        raise AssertionError(f"{label}: reference failure JSON lacks a message")
    return doc, canonical_message(message)


def assert_no_secrets_in_result(result: Result, secrets: dict[str, str], label: str) -> None:
    assert_no_secret_text(result.stdout, secrets, f"{label} stdout")
    assert_no_secret_text(result.stderr, secrets, f"{label} stderr")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: output leaked a traceback")


def assert_no_secrets_in_config(tc: TargetCase, secrets: dict[str, str]) -> None:
    assert_no_secret_tree(tc.config, secrets)


def request_targets(result: Result) -> list[str]:
    return [
        f"{request.path}{('?' + request.query) if request.query else ''}"
        for request in result.requests
    ]


def assert_requests(
    result: Result,
    expected: list[tuple[str, str]],
    label: str = "",
    *,
    cookies: dict[str, str] | None = None,
) -> None:
    """Assert exact (method, path[?query]) sequence and authenticated origin."""
    actual: list[tuple[str, str]] = []
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError(
                f"{label}: request used unexpected origin {request.canonical_origin!r}"
            )
        target = f"{request.path}{('?' + request.query) if request.query else ''}"
        actual.append((request.method, target))
        if cookies is not None:
            if request.cookies != cookies:
                raise AssertionError(f"{label}: request did not carry the imported cookies")
        elif set(request.cookies) != set(COOKIE_NAMES):
            raise AssertionError(
                f"{label}: request cookie names changed: {sorted(request.cookies)}"
            )
    if actual != expected:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r} != {expected!r}")


def assert_requests_unordered(
    result: Result,
    expected: list[tuple[str, str]],
    label: str = "",
    *,
    cookies: dict[str, str] | None = None,
) -> None:
    """Assert exact request multiset (for concurrent all-course fanout)."""
    actual: Counter[tuple[str, str]] = Counter()
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError(
                f"{label}: request used unexpected origin {request.canonical_origin!r}"
            )
        if cookies is not None:
            if request.cookies != cookies:
                raise AssertionError(f"{label}: request did not carry the imported cookies")
        elif set(request.cookies) != set(COOKIE_NAMES):
            raise AssertionError(
                f"{label}: request cookie names changed: {sorted(request.cookies)}"
            )
        target = f"{request.path}{('?' + request.query) if request.query else ''}"
        actual[(request.method, target)] += 1
    wanted = Counter(expected)
    if actual != wanted:
        raise AssertionError(f"{label}: request multiset mismatch: {actual!r} != {wanted!r}")


def assert_human_contains(
    result: Result, fragments: list[str], label: str, *, exit_code: int = 0
) -> None:
    expect_exit(result, exit_code, label)
    for fragment in fragments:
        if fragment not in result.stdout:
            raise AssertionError(f"{label}: stdout missing {fragment!r}")
    if result.stdout == "":
        raise AssertionError(f"{label}: expected human output, got empty stdout")


def assert_human_canonical_contains(
    result: Result, fragments: list[str], label: str, *, exit_code: int = 0
) -> None:
    """Like assert_human_contains but applies only the approved D-04 renames."""
    expect_exit(result, exit_code, label)
    text = canonical_message(result.stdout)
    for fragment in fragments:
        if canonical_message(fragment) not in text:
            raise AssertionError(f"{label}: stdout missing {fragment!r}")
    if result.stdout == "":
        raise AssertionError(f"{label}: expected human output, got empty stdout")


def assert_error_line(result: Result, expected: str, label: str) -> None:
    actual = canonical_message(stderr_error_line(result))
    wanted = canonical_message(expected)
    if actual != wanted:
        raise AssertionError(f"{label}: stderr error line mismatch: {actual!r} != {wanted!r}")


def assert_human_omits(result: Result, fragments: list[str], label: str) -> None:
    for fragment in fragments:
        if fragment in result.stdout or fragment in result.stderr:
            raise AssertionError(f"{label}: output unexpectedly contained {fragment!r}")


def stderr_error_line(result: Result) -> str:
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    if not lines:
        return ""
    return lines[-1] if len(lines) > 1 else lines[0]


def assert_error_stdout_empty(result: Result, label: str) -> None:
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty stdout on human failure, got {result.stdout[:800]!r}")


def assert_json_doc_equals(tc: TargetCase, result: Result, expected: Any, label: str) -> Any:
    doc = parse_success(tc, result, label)
    if doc != expected:
        raise AssertionError(f"{label}: JSON document mismatch: {doc!r} != {expected!r}")
    return doc


__all__ = [
    "API_LE",
    "CANONICAL_ORIGINS",
    "COOKIE_NAMES",
    "DEFAULT_PASSPHRASE",
    "ENROLLMENTS_PATH",
    "ORIGIN",
    "SEMESTERS_PATH",
    "WHOAMI_PATH",
    "Case",
    "Reply",
    "RecordedRequest",
    "Result",
    "TargetCase",
    "assert_config_saved",
    "assert_error_stdout_empty",
    "assert_error_line",
    "assert_failure_payload",
    "assert_human_canonical_contains",
    "assert_human_contains",
    "assert_human_omits",
    "assert_json_doc_equals",
    "assert_no_secrets_in_config",
    "assert_no_secrets_in_result",
    "assert_private_config",
    "assert_private_tree",
    "assert_requests",
    "assert_requests_unordered",
    "canonical_message",
    "case_registry",
    "config_argv",
    "config_path",
    "enrollment",
    "enrollment_page",
    "ensure_private_config_dir",
    "expect_exit",
    "expect_no_stderr",
    "expect_stdout_empty",
    "install_routes",
    "json_reply",
    "objects_page",
    "parse_failure",
    "parse_success",
    "parse_usage_failure",
    "read_course_config",
    "request_targets",
    "routes_handler",
    "run_announcement_list",
    "run_assignment_list",
    "run_calendar_list",
    "run_config",
    "run_content",
    "run_course_list",
    "run_grade_list",
    "run_quiz_list",
    "run_quiz_show",
    "run_raw",
    "run_semester_list",
    "seed_cookies",
    "stderr_error_line",
    "text_reply",
    "write_course_config",
    "write_raw_config",
]
